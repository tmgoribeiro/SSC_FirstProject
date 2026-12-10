import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.Cipher;
import java.io.*;
import java.net.*;
import java.nio.file.*;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;

/**
 * Authentication Server: registry management API (REGISTER, MODIFY, DELETE) over TCP.
 * Use: java AuthServer
 */
public class AuthServer {
    private static final Base64.Encoder B64E = Base64.getEncoder();
    private static PrivateKey asKey;                                          // WA2: signs answers, decrypts ECIES
    private static final Map<String, Long> seenNonces = new HashMap<>();      // WA2: nonces of the last FRESHNESS_MS

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        asKey = KeyFactory.getInstance("EC").generatePrivate(
                new PKCS8EncodedKeySpec(Files.readAllBytes(Path.of(Common.AS_KEY))));
        try (ServerSocket ss = new ServerSocket(Common.PORT)) {
            System.out.println("Authentication Server listening on port " + Common.PORT);
            while (true) {
                Socket s = ss.accept();
                s.setSoTimeout(15_000);
                new Thread(() -> handle(s)).start();
            }
        }
    }

    static void handle(Socket socket) {
        try (socket;
             DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
             DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()))) {

            String op = in.readUTF();                                         // WA2: requested operation
            byte[] request = Common.readBytes(in);                            // ECIES ciphertext
            byte[] signature = Common.readBytes(in);

            byte[] plain = decrypt(request);
            boolean ok = false;
            if (plain != null) {
                if (op.equals("REGISTER")) ok = register(plain, signature);
                else if (op.equals("MODIFY")) ok = modify(plain, signature);
                else if (op.equals("DELETE")) ok = delete(plain, signature);
                else reject("unknown operation " + op);
            }
            String status = ok ? "OK" : "FAIL";

            // Answer signed by the AS and bound to the request
            Signature signer = Signature.getInstance("SHA256withECDSA");
            signer.initSign(asKey);
            signer.update(Common.answer(status, request));
            out.writeUTF(status);
            Common.writeBytes(out, signer.sign());
            out.flush();
            System.out.println(">>> " + op + ": " + status);

        } catch (Exception e) {
            System.out.println("Connection error: " + e);
        }
    }

    /** WA2: ECIES decryption with the AS private key; null if it fails */
    static byte[] decrypt(byte[] request) {
        try {
            Cipher cipher = Cipher.getInstance("ECIES", "BC");
            cipher.init(Cipher.DECRYPT_MODE, asKey);
            return cipher.doFinal(request);
        } catch (Exception e) {
            reject("cannot decrypt: " + e);
            return null;
        }
    }

    /** WA2: checks a REGISTER request and adds the user; the new key must sign the request */
    static synchronized boolean register(byte[] plain, byte[] signature) {
        try {
            DataInputStream d = new DataInputStream(new ByteArrayInputStream(plain));
            if (!d.readUTF().equals("3S-REGISTER-v1")) return reject("bad message type");
            String email = d.readUTF();
            String username = d.readUTF();
            String attributes = d.readUTF();
            int maxFailed = d.readInt();
            byte[] pwHash = Common.readBytes(d);
            byte[] salt = Common.readBytes(d);
            byte[] publicKey = Common.readBytes(d);
            byte[] nonce = Common.readBytes(d);
            long time = d.readLong();

            // a) Proof of possession: ECDSA signature with the private key of the new user
            PublicKey pub = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(publicKey));
            Signature sv = Signature.getInstance("SHA256withECDSA");
            sv.initVerify(pub);
            sv.update(plain);
            if (!sv.verify(signature)) return reject("bad signature");

            // b) Fresh request: recent timestamp and nonce never seen (no replay)
            if (!fresh(nonce, time)) return reject("replayed or old request");

            // c) Fields that can be stored in users.txt
            if ((email + username + attributes).contains(";") || email.isEmpty() || username.isEmpty())
                return reject("invalid fields");
            if (!attributes.matches("[^=,;]+=[^=,;]+(,[^=,;]+=[^=,;]+)*"))
                return reject("at least one attribute k=v is required");
            if (maxFailed < 1) return reject("invalid maxFailed");
            if (pwHash.length != 32 || salt.length != 16) return reject("invalid password verifier");

            // d) Email not registered yet
            if (Common.findUser(email) != null) return reject("'" + email + "' already enrolled");

            String[] user = new String[Common.FIELDS];
            user[Common.EMAIL] = email;
            user[Common.USERNAME] = username;
            user[Common.ATTRIBUTES] = attributes;
            user[Common.STATUS] = "ACTIVE";
            user[Common.FAILED] = "0";
            user[Common.MAX_FAILED] = Integer.toString(maxFailed);
            user[Common.KDF] = Common.KDF_NAME;
            user[Common.HASH] = B64E.encodeToString(pwHash);
            user[Common.SALT] = B64E.encodeToString(salt);
            user[Common.PUBKEY] = B64E.encodeToString(publicKey);
            user[Common.COUNTER] = "0";
            Common.saveUser(user);
            System.out.println("  registered '" + email + "'");
            return true;
        } catch (Exception e) {
            return reject("exception: " + e);
        }
    }

    /** WA2: checks a MODIFY request, signed with the key registered for the user */
    static synchronized boolean modify(byte[] plain, byte[] signature) {
        try {
            DataInputStream d = new DataInputStream(new ByteArrayInputStream(plain));
            if (!d.readUTF().equals("3S-MODIFY-v1")) return reject("bad message type");
            String email = d.readUTF();
            String username = d.readUTF();
            String attributes = d.readUTF();
            byte[] pwHash = Common.readBytes(d);
            byte[] salt = Common.readBytes(d);
            byte[] nonce = Common.readBytes(d);
            long time = d.readLong();

            String[] user = Common.findUser(email);
            if (user == null) return reject("unknown user");
            if (!user[Common.STATUS].equals("ACTIVE")) return reject("account blocked");
            if (!signedByUser(user, plain, signature)) return reject("bad signature");
            if (!fresh(nonce, time)) return reject("replayed or old request");
            if (username.contains(";")) return reject("invalid fields");
            if (!attributes.isEmpty() && !attributes.matches("[^=,;]+=[^=,;]+(,[^=,;]+=[^=,;]+)*"))
                return reject("invalid attributes");
            if (pwHash.length != 0 && (pwHash.length != 32 || salt.length != 16))
                return reject("invalid password verifier");

            if (!username.isEmpty()) user[Common.USERNAME] = username;          // empty = not changed
            if (!attributes.isEmpty()) user[Common.ATTRIBUTES] = attributes;
            if (pwHash.length != 0) {
                user[Common.HASH] = B64E.encodeToString(pwHash);
                user[Common.SALT] = B64E.encodeToString(salt);
                user[Common.KDF] = Common.KDF_NAME;
            }
            Common.saveUser(user);
            System.out.println("  modified '" + email + "'");
            return true;
        } catch (Exception e) {
            return reject("exception: " + e);
        }
    }

    /** WA2: checks a DELETE request, signed with the key registered for the user */
    static synchronized boolean delete(byte[] plain, byte[] signature) {
        try {
            DataInputStream d = new DataInputStream(new ByteArrayInputStream(plain));
            if (!d.readUTF().equals("3S-DELETE-v1")) return reject("bad message type");
            String email = d.readUTF();
            byte[] nonce = Common.readBytes(d);
            long time = d.readLong();

            String[] user = Common.findUser(email);
            if (user == null) return reject("unknown user");
            if (!signedByUser(user, plain, signature)) return reject("bad signature");
            if (!fresh(nonce, time)) return reject("replayed or old request");

            Common.deleteUser(email);
            System.out.println("  deleted '" + email + "'");
            return true;
        } catch (Exception e) {
            return reject("exception: " + e);
        }
    }

    /** WA2: ECDSA signature checked with the public key stored for the user */
    static boolean signedByUser(String[] user, byte[] plain, byte[] signature) throws GeneralSecurityException {
        PublicKey pub = KeyFactory.getInstance("EC")
                .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(user[Common.PUBKEY])));
        Signature sv = Signature.getInstance("SHA256withECDSA");
        sv.initVerify(pub);
        sv.update(plain);
        return sv.verify(signature);
    }

    /** WA2: true if the timestamp is recent and the nonce was not used before */
    static synchronized boolean fresh(byte[] nonce, long time) {
        long now = System.currentTimeMillis();
        if (nonce.length != 16 || Math.abs(now - time) > Common.FRESHNESS_MS) return false;
        List<String> old = new ArrayList<>();                                  // forget nonces that expired
        for (Map.Entry<String, Long> e : seenNonces.entrySet())
            if (now - e.getValue() > 2 * Common.FRESHNESS_MS) old.add(e.getKey());
        for (String k : old) seenNonces.remove(k);
        String key = B64E.encodeToString(nonce);
        if (seenNonces.containsKey(key)) return false;
        seenNonces.put(key, now);
        return true;
    }

    private static boolean reject(String reason) {
        System.out.println("  rejected: " + reason);   // reason is only logged on the server
        return false;
    }
}