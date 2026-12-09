import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.nio.file.*;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;

/**
 * Changes the username, attributes and/or password of an enrolled user ("-" keeps the current value).
 * Use: java Modify <email> <username> <newUsername | -> <k1=v1,k2=v2 | - | none> <newPassword | -> [host]
 */
public class Modify {
    public static void main(String[] args) throws Exception {
        if (args.length < 5) {
            System.out.println("Usage: java Modify <email> <username> <newUsername | -> <k1=v1,k2=v2 | - | none> <newPassword | -> [host]");
            return;
        }
        Security.addProvider(new BouncyCastleProvider());
        String email = args[0];
        String username = args[1];
        String newUsername = args[2].equals("-") ? "" : args[2];
        String attributes = args[3].equals("-") ? "" : args[3];
        if (attributes.equals("none")) attributes = "=";                       // "=" asks the AS to clear the attributes
        String host = args.length > 5 ? args[5] : "localhost";

        if (!attributes.isEmpty() && !attributes.equals("=")
                && !attributes.matches("[^=,;]+=[^=,;]+(,[^=,;]+=[^=,;]+)*")) {
            System.out.println("Attributes must be k1=v1,k2=v2, - (keep) or none (clear)");
            return;
        }
        if (newUsername.contains(";")) {
            System.out.println("Username cannot contain ';'");
            return;
        }

        PrivateKey privateKey = KeyFactory.getInstance("EC").generatePrivate(
                new PKCS8EncodedKeySpec(Files.readAllBytes(Path.of("streamproxy", username + ".key"))));

        byte[] hash = new byte[0];
        byte[] salt = new byte[0];
        if (!args[4].equals("-")) {                                            // new password: new salt and hash
            salt = new byte[16];
            new SecureRandom().nextBytes(salt);
            hash = Common.argon2(args[4].toCharArray(), salt);
        }

        byte[] request = Common.modification(email, newUsername, attributes, hash, salt,
                Common.nonce(), System.currentTimeMillis());
        String status = Common.sendRequest("MODIFY", request, privateKey, host);
        System.out.println("Server response: " + status);
        if (!status.equals("OK")) return;

        if (salt.length > 0)
            Files.write(Path.of("streamproxy", username + ".salt"), salt);
        if (!newUsername.isEmpty()) {                                          // local files follow the new username
            Files.move(Path.of("streamproxy", username + ".key"), Path.of("streamproxy", newUsername + ".key"));
            Files.move(Path.of("streamproxy", username + ".salt"), Path.of("streamproxy", newUsername + ".salt"));
        }
        System.out.println("User '" + email + "' modified");
    }
}