import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.bouncycastle.crypto.params.Argon2Parameters;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/**
 * Constants and helpers shared by the Authentication Server and its clients.
 * Use: Common.argon2(password, salt), Common.findUser(email)
 */
public final class Common {
    public static final int PORT = 5555;
    public static final String USERS_FILE = "authserver/users.txt";   // run from WA1-Materials
    public static final String AS_KEY = "authserver/as.key";          // private key of the AS

    // fields of one line of users.txt
    // email;username;attributes;status;failed;maxFailed;kdf;hash;salt;publicKey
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
    public static final int FIELDS = 10;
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