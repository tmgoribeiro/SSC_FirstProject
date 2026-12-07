import java.nio.file.*;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;

/**
 * Enrolls a user in the Authentication Server registry (users.txt).
 * Use: java Enroll <email> <username> <password> [k1=v1,k2=v2 | -] [maxFailed]
 */
public class Enroll {
    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.out.println("Usage: java Enroll <email> <username> <password> [k1=v1,k2=v2 | -] [maxFailed]");
            return;
        }
        String email = args[0];
        String username = args[1];
        char[] password = args[2].toCharArray();
        String attributes = args.length > 3 ? args[3] : "-";                   // WA2: "-" = no attributes
        if (attributes.equals("-")) attributes = "";
        String maxFailed = args.length > 4 ? args[4] : "3";                    // WA2

        if (!attributes.matches("([^=,]+=[^=,]+(,[^=,]+=[^=,]+)*)?")) {          // WA2: k1=v1,k2=v2
            System.out.println("Attributes must be k1=v1,k2=v2 (or - for none)");
            return;
        }
        if (!maxFailed.matches("[1-9][0-9]*")) {                               // WA2
            System.out.println("maxFailed must be a positive number");
            return;
        }

        if ((email + username + attributes).contains(";")) {                   // WA2: ';' separates the fields
            System.out.println("Fields cannot contain ';'");
            return;
        }
        if (Common.findUser(email) != null) {                                  // WA2
            System.out.println("User '" + email + "' is already enrolled");
            return;
        }

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();

        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        byte[] hash = Common.argon2(password, salt);

        Base64.Encoder b64 = Base64.getEncoder();
        String[] user = new String[Common.FIELDS];                             // WA2: fields of users.txt
        user[Common.EMAIL] = email;
        user[Common.USERNAME] = username;
        user[Common.ATTRIBUTES] = attributes;
        user[Common.STATUS] = "ACTIVE";
        user[Common.FAILED] = "0";
        user[Common.MAX_FAILED] = maxFailed;
        user[Common.KDF] = Common.KDF_NAME;
        user[Common.HASH] = b64.encodeToString(hash);
        user[Common.SALT] = b64.encodeToString(salt);
        user[Common.PUBKEY] = b64.encodeToString(kp.getPublic().getEncoded());
        Common.saveUser(user);

        // Private key stays with the client (PKCS#8). Protect this file in real use.
        Files.write(Path.of("streamproxy", username + ".key"), kp.getPrivate().getEncoded());
        Files.write(Path.of("streamproxy", username + ".salt"), salt);         // WA2: the Proxy needs it to compute the hash
        System.out.println("User '" + email + "' enrolled: streamproxy/" + username + ".key and .salt created, entry added to "
                + Common.USERS_FILE);
    }
}