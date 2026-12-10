import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

import javax.crypto.Cipher;
import java.io.*;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;

/**
 * Constants and helpers shared by the Authentication Server and its clients.
 * Use: Common.argon2(password, salt), Common.findUser(email)
 */
public final class Common {
    public static final int PORT = 5555;
    public static final String USERS_FILE = "authserver/users.txt";   // WA2: run from WA1-Materials
    public static final String AS_KEY = "authserver/as.key";          // WA2: private key of the AS
    public static final long FRESHNESS_MS = 60_000;                   // WA2: max age of a request
    public static final String AS_PUB = "streamproxy/as.pub";         // WA2: public key of the AS (client side)
    public static final String AUDIENCE = "3S-StreamServer";          // WA2: the only audience of the tokens

    // WA2: fields of one line of users.txt
    // email;username;attributes;status;failed;maxFailed;kdf;hash;salt;publicKey;counter
    public static final int EMAIL = 0;
    public static final int USERNAME = 1;
    public static final int ATTRIBUTES = 2;
    public static final int STATUS = 3;
    public static final int FAILED = 4;
    public static final int MAX_FAILED = 5;
    public static final int KDF = 6;
    public static final int HASH = 7;
    public static final int SALT = 8;
    public static final int PUBKEY = 9;
    public static final int COUNTER = 10;
    public static final int FIELDS = 11;
    public static final String KDF_NAME = "argon2id:v19:t3:m65536:p2";   // WA2: parameters of argon2()

    /** Argon2id; parameters must be identical at enrollment and at login. */
    public static byte[] argon2(char[] password, byte[] salt) {
        Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withIterations(3)
                .withMemoryAsKB(64 * 1024)
                .withParallelism(2)
                .withSalt(salt)
                .build();
        Argon2BytesGenerator gen = new Argon2BytesGenerator();
        gen.init(params);
        byte[] out = new byte[32];
        gen.generateBytes(password, out);
        return out;
    }

    public static void writeBytes(DataOutputStream out, byte[] b) throws IOException {
        out.writeInt(b.length);
        out.write(b);
    }

    public static byte[] readBytes(DataInputStream in) throws IOException {
        int len = in.readInt();
        if (len < 0 || len > 16 * 1024) throw new IOException("Invalid length");
        byte[] b = new byte[len];
        in.readFully(b);
        return b;
    }

    /** WA2: REGISTER request (signed by the new user and encrypted with ECIES for the AS) */
    public static byte[] registration(String email, String username, String attributes, int maxFailed,
                                      byte[] pwHash, byte[] salt, byte[] publicKey,
                                      byte[] nonce, long time) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        DataOutputStream d = new DataOutputStream(bos);
        d.writeUTF("3S-REGISTER-v1");          // domain separation
        d.writeUTF(email);
        d.writeUTF(username);
        d.writeUTF(attributes);
        d.writeInt(maxFailed);
        writeBytes(d, pwHash);
        writeBytes(d, salt);
        writeBytes(d, publicKey);
        writeBytes(d, nonce);                  // freshness: nonce + timestamp
        d.writeLong(time);
        d.flush();
        return bos.toByteArray();
    }

    /** WA2: MODIFY request (signed with the registered key); empty values are not changed */
    public static byte[] modification(String email, String username, String attributes,
                                      byte[] pwHash, byte[] salt, byte[] nonce, long time) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        DataOutputStream d = new DataOutputStream(bos);
        d.writeUTF("3S-MODIFY-v1");            // domain separation
        d.writeUTF(email);
        d.writeUTF(username);
        d.writeUTF(attributes);
        writeBytes(d, pwHash);
        writeBytes(d, salt);
        writeBytes(d, nonce);                  // freshness: nonce + timestamp
        d.writeLong(time);
        d.flush();
        return bos.toByteArray();
    }

    /** WA2: DELETE request (signed with the registered key) */
    public static byte[] deletion(String email, byte[] nonce, long time) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        DataOutputStream d = new DataOutputStream(bos);
        d.writeUTF("3S-DELETE-v1");            // domain separation
        d.writeUTF(email);
        writeBytes(d, nonce);                  // freshness: nonce + timestamp
        d.writeLong(time);
        d.flush();
        return bos.toByteArray();
    }

    /** WA2: answer of the AS to a request, signed by the AS */
    public static byte[] answer(String status, byte[] request) throws IOException, GeneralSecurityException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        DataOutputStream d = new DataOutputStream(bos);
        d.writeUTF("3S-ANSWER-v1");            // domain separation
        d.writeUTF(status);
        writeBytes(d, MessageDigest.getInstance("SHA-256").digest(request));   // binds the answer to the request
        d.flush();
        return bos.toByteArray();
    }

    /** WA2: signs the request, encrypts it with ECIES for the AS, sends it and checks the AS answer.
     *  Returns OK, FAIL, or INVALID ANSWER if the answer is not signed by the AS. */
    public static String sendRequest(String op, byte[] request, PrivateKey key, String host) throws Exception {
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(key);
        signer.update(request);
        byte[] signature = signer.sign();

        PublicKey asPub = KeyFactory.getInstance("EC").generatePublic(
                new X509EncodedKeySpec(Files.readAllBytes(Path.of(AS_PUB))));
        Cipher cipher = Cipher.getInstance("ECIES", "BC");
        cipher.init(Cipher.ENCRYPT_MODE, asPub);
        byte[] encrypted = cipher.doFinal(request);

        try (Socket socket = new Socket(host, PORT)) {
            socket.setSoTimeout(60_000);
            DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
            DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
            out.writeUTF(op);
            writeBytes(out, encrypted);
            writeBytes(out, signature);
            out.flush();

            String status = in.readUTF();
            byte[] asSignature = readBytes(in);
            in.readUTF();                                                     // token (only in AUTH answers)
            Signature sv = Signature.getInstance("SHA256withECDSA");
            sv.initVerify(asPub);
            sv.update(answer(status, encrypted));
            return sv.verify(asSignature) ? status : "INVALID ANSWER";
        }
    }

    /** WA2: 16 random bytes for the freshness of a request */
    public static byte[] nonce() {
        byte[] nonce = new byte[16];
        new SecureRandom().nextBytes(nonce);
        return nonce;
    }

    /** Returns the fields of the user's line, or null. */
    public static synchronized String[] findUser(String email) throws IOException {
        Path p = Path.of(USERS_FILE);
        if (!Files.exists(p)) return null;
        for (String line : Files.readAllLines(p, StandardCharsets.UTF_8)) {
            String[] f = line.split(";", -1);
            if (f.length == FIELDS && f[EMAIL].equalsIgnoreCase(email)) return f;
        }
        return null;
    }

    /** WA2: adds the user's line, or replaces the line with the same email */
    public static synchronized void saveUser(String[] user) throws IOException {
        Path p = Path.of(USERS_FILE);
        List<String> lines = new ArrayList<>();
        if (Files.exists(p)) lines.addAll(Files.readAllLines(p, StandardCharsets.UTF_8));
        boolean found = false;
        for (int i = 0; i < lines.size(); i++) {
            String[] f = lines.get(i).split(";", -1);
            if (f.length == FIELDS && f[EMAIL].equalsIgnoreCase(user[EMAIL])) {
                lines.set(i, String.join(";", user));
                found = true;
            }
        }
        if (!found) lines.add(String.join(";", user));
        Files.write(p, lines, StandardCharsets.UTF_8);
    }

    /** WA2: removes the user's line; true if it existed */
    public static synchronized boolean deleteUser(String email) throws IOException {
        Path p = Path.of(USERS_FILE);
        if (!Files.exists(p)) return false;
        List<String> lines = new ArrayList<>(Files.readAllLines(p, StandardCharsets.UTF_8));
        boolean removed = false;
        for (int i = 0; i < lines.size(); i++) {
            String[] f = lines.get(i).split(";", -1);
            if (f.length == FIELDS && f[EMAIL].equalsIgnoreCase(email)) {
                lines.remove(i);
                removed = true;
                i--;
            }
        }
        if (removed) Files.write(p, lines, StandardCharsets.UTF_8);
        return removed;
    }
}
