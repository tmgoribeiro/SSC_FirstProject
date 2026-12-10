import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.nio.file.*;
import java.security.*;
import java.security.spec.ECGenParameterSpec;

/**
 * Enrolls a user: creates the user's keys and sends a REGISTER request to the Authentication Server.
 * Use: java Enroll <email> <username> <password> <k1=v1,k2=v2> [maxFailed] [host]
 */
public class Enroll {
    public static void main(String[] args) throws Exception {
        if (args.length < 4) {
            System.out.println("Usage: java Enroll <email> <username> <password> <k1=v1,k2=v2> [maxFailed] [host]");
            return;
        }
        Security.addProvider(new BouncyCastleProvider());
        String email = args[0];
        String username = args[1];
        char[] password = args[2].toCharArray();
        String attributes = args[3];                                           // WA2: one or more attributes
        String maxFailed = args.length > 4 ? args[4] : "3";                    // WA2
        String host = args.length > 5 ? args[5] : "localhost";                 // WA2

        if (!attributes.matches("[^=,;]+=[^=,;]+(,[^=,;]+=[^=,;]+)*")) {         // WA2: k1=v1,k2=v2
            System.out.println("Attributes must be k1=v1,k2=v2 (at least one)");
            return;
        }
        if (!maxFailed.matches("[1-9][0-9]*")) {                               // WA2
            System.out.println("maxFailed must be a positive number");
            return;
        }

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();

        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(salt);
        byte[] hash = Common.argon2(password, salt);

        // WA2: signed with the new private key (proof of possession) and encrypted with ECIES for the AS
        byte[] request = Common.registration(email, username, attributes, Integer.parseInt(maxFailed),
                hash, salt, kp.getPublic().getEncoded(), Common.nonce(), System.currentTimeMillis());
        String status = Common.sendRequest("REGISTER", request, kp.getPrivate(), host);
        System.out.println("Server response: " + status);
        if (!status.equals("OK")) return;

        // Private key stays with the client (PKCS#8). Protect this file in real use.
        Files.write(Path.of("streamproxy", username + ".key"), kp.getPrivate().getEncoded());
        Files.write(Path.of("streamproxy", username + ".salt"), salt);         // WA2: the Proxy needs it to compute the hash
        Files.write(Path.of("streamproxy", username + ".pub"), kp.getPublic().getEncoded());   // WA2: sent in the Claiming Credential
        System.out.println("User '" + email + "' enrolled: streamproxy/" + username + ".key, .salt and .pub created");
    }
}
