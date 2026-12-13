import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.Cipher;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;

/**
 * Authentication Server: management (REGISTER, MODIFY, DELETE) and authentication (AUTH) over TCP.
 */
public class AuthServer {
    private static final Base64.Encoder B64E = Base64.getEncoder();
    private static PrivateKey asKey;                                          // signs answers, decrypts ECIES
    private static final Map<String, Long> seenNonces = new HashMap<>();      // nonces of the last FRESHNESS_MS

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

           
            String op = in.readUTF();                                         // requested operation
            byte[] request = Common.readBytes(in);                            // ECIES ciphertext
            byte[] signature = Common.readBytes(in);

            byte[] plain = decrypt(request);
            boolean ok = false;
            String token = "";                                                // Authentication-Proof Credential
            
            if (plain != null) {
                if (op.equals("REGISTER")) ok = register(plain, signature);
                else if (op.equals("MODIFY")) ok = modify(plain, signature);
                else if (op.equals("DELETE")) ok = delete(plain, signature);
                else if (op.equals("AUTH")) {
                    token = authenticate(plain);
                    ok = token != null;
                    if (!ok) token = "";
                }
                else reject("unknown operation " + op);
            }

            String status = ok ? "OK" : "FAIL";

            // Answer signed by the AS and bound to the request
            Signature signer = Signature.getInstance("SHA256withECDSA");
            signer.initSign(asKey);
            signer.update(Common.answer(status, request));
            out.writeUTF(status);
            Common.writeBytes(out, signer.sign());
            out.writeUTF(token);
            out.flush();
            System.out.println(">>> " + op + ": " + status);

        } catch (Exception e) {
            System.out.println("Connection error: " + e);
        }
    }

    /** ECIES decryption with the AS private key; null if it fails */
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

    /** Checks a REGISTER request and adds the user; the new key must sign the request */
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

    /** Checks a MODIFY request, signed with the key registered for the user */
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

            if (!username.isEmpty()) user[Common.USERNAME] = username;  
            
            // empty = not changed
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

    /** Checks a DELETE request, signed with the key registered for the user */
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

    /** Validates a Claiming Credential and returns the Authentication-Proof Credential, or null */
    static synchronized String authenticate(byte[] plain) {
        
        try {
            DataInputStream d = new DataInputStream(new ByteArrayInputStream(plain));
            String cc = d.readUTF();                                          // Claiming Credential (signed)
            byte[] upk = Common.readBytes(d);                                 // user public key (not signed)

            Map<String, String> claim = Jws.peek(cc);
            if (claim == null || claim.get("sub") == null) return rejectAuth(null, "malformed credential");
            
            String[] user = Common.findUser(claim.get("sub"));
            if (user == null) return rejectAuth(null, "unknown user");
            
            if (!user[Common.STATUS].equals("ACTIVE")) return rejectAuth(null, "account blocked");

            // Public key as registered, and signature checked with the registered key
            byte[] registered = Base64.getDecoder().decode(user[Common.PUBKEY]);
            
            // (failures before a valid signature are not counted: anyone could cause them and block the user)
            if (!MessageDigest.isEqual(upk, registered)) return rejectAuth(null, "public key not registered");
            
            PublicKey pub = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(registered));
            claim = Jws.verify(cc, pub, "3S-CC");
            
            if (claim == null) return rejectAuth(null, "bad signature");

            // Freshness: recent request and nonce never seen (a replay is not counted as a failure)
            long now = System.currentTimeMillis() / 1000;
            long iat = Long.parseLong(claim.get("iat"));
           
            if (!fresh(Jws.unb64u(claim.get("nonce")), iat * 1000)) return rejectAuth(null, "replayed or old request");

            // Secondary identifier and attributes registered for the user
            if (!user[Common.USERNAME].equals(claim.get("uid"))) return rejectAuth(user, "bad username");
           
            List<String> attributes = Arrays.asList(user[Common.ATTRIBUTES].split(","));
            String attr = claim.get("attr");
            
            if (attr == null || attr.isEmpty()) return rejectAuth(user, "no attributes");
            
            for (String a : attr.split(","))
                if (!attributes.contains(a)) return rejectAuth(user, "attribute not registered: " + a);

            // Known audience and Proxy identification
            if (!Common.AUDIENCE.equals(claim.get("aud"))) return rejectAuth(user, "unknown audience");
            
            String proxy = claim.get("proxy");
            
            if (proxy == null || proxy.isEmpty()) return rejectAuth(user, "no proxy identification");

            // Requested validity: starts now, 30 to 150 seconds
            long nbf = Long.parseLong(claim.get("nbf"));
            long exp = Long.parseLong(claim.get("exp"));
            
            if (Math.abs(nbf - now) > Common.FRESHNESS_MS / 1000) return rejectAuth(user, "bad start time");
            
            if (exp - nbf < 30 || exp - nbf > 150) return rejectAuth(user, "validity must be 30 to 150 s");

            // Counter must increase (signature counter)
            long cnt = Long.parseLong(claim.get("cnt"));

            if (cnt <= Long.parseLong(user[Common.COUNTER])) return rejectAuth(user, "counter not increased");

            // Password-derived value: constant-time compare
            byte[] stored = Base64.getDecoder().decode(user[Common.HASH]);

            if (!MessageDigest.isEqual(Jws.unb64u(claim.get("pwd")), stored)) return rejectAuth(user, "wrong password");

            // Success: reset failures, store the counter
            user[Common.FAILED] = "0";
            user[Common.COUNTER] = Long.toString(cnt);
            Common.saveUser(user);

            byte[] jti = new byte[16];
            new SecureRandom().nextBytes(jti);
            Map<String, Object> proof = new LinkedHashMap<>();
            proof.put("iss", "3S-AS");
            proof.put("sub", user[Common.EMAIL]);
            proof.put("uid", user[Common.USERNAME]);
            proof.put("proxy", proxy);
            proof.put("pkid", Jws.b64u(MessageDigest.getInstance("SHA-256").digest(upk)));
            proof.put("upk", Jws.b64u(upk));
            proof.put("aud", Common.AUDIENCE);
            proof.put("nbf", nbf);
            proof.put("exp", exp);
            proof.put("iat", now);
            proof.put("nonce", claim.get("nonce"));
            proof.put("cch", Jws.b64u(MessageDigest.getInstance("SHA-256").digest(cc.getBytes(StandardCharsets.US_ASCII))));
            proof.put("jti", Jws.b64u(jti));
            
            System.out.println("  authenticated '" + user[Common.EMAIL] + "' (proxy " + proxy + ")");
            return Jws.sign(proof, asKey, "3S-APC");

        } catch (Exception e) {
            return rejectAuth(null, "exception: " + e);
        }
    }

    /** Failed authentication: counts the failure and blocks the account at the threshold */
    private static String rejectAuth(String[] user, String reason) {
        
        reject(reason);
        if (user == null) return null;

        try {
            int failed = Integer.parseInt(user[Common.FAILED]) + 1;
            user[Common.FAILED] = Integer.toString(failed);
            if (failed >= Integer.parseInt(user[Common.MAX_FAILED])) {
                user[Common.STATUS] = "BLOCKED";
                System.out.println("  account '" + user[Common.EMAIL] + "' BLOCKED after " + failed + " failures");
            }

            Common.saveUser(user);
        } catch (IOException e) {
            System.out.println("  cannot update failures: " + e);
        }
        return null;
    }

    /** ECDSA signature checked with the public key stored for the user */
    static boolean signedByUser(String[] user, byte[] plain, byte[] signature) throws GeneralSecurityException {
        
        PublicKey pub = KeyFactory.getInstance("EC")
                .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(user[Common.PUBKEY])));
        
        Signature sv = Signature.getInstance("SHA256withECDSA");

        sv.initVerify(pub);
        sv.update(plain);
        return sv.verify(signature);
    }

    /** True if the timestamp is recent and the nonce was not used before */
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
