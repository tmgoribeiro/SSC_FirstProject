import org.bouncycastle.jce.provider.BouncyCastleProvider;

import java.nio.file.*;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;

/**
 * Removes an enrolled user from the Authentication Server and deletes the user's local key files.
 * Use: java Delete <email> <username> [host]
 */
public class Delete {
    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.out.println("Usage: java Delete <email> <username> [host]");
            return;
        }
        Security.addProvider(new BouncyCastleProvider());
        String email = args[0];
        String username = args[1];
        String host = args.length > 2 ? args[2] : "localhost";

        PrivateKey privateKey = KeyFactory.getInstance("EC").generatePrivate(
                new PKCS8EncodedKeySpec(Files.readAllBytes(Path.of("streamproxy", username + ".key"))));

        byte[] request = Common.deletion(email, Common.nonce(), System.currentTimeMillis());
        String status = Common.sendRequest("DELETE", request, privateKey, host);
        System.out.println("Server response: " + status);
        if (!status.equals("OK")) return;

        for (String ext : new String[] { ".key", ".salt", ".pub", ".cnt" })
            Files.deleteIfExists(Path.of("streamproxy", username + ext));
        System.out.println("User '" + email + "' deleted");
    }
}
