import java.nio.file.*;
import java.security.*;
import java.security.spec.ECGenParameterSpec;

/**
 * Generates the long-term ECDSA key pair of the Authentication Server.
 * Use: java ASKeys
 */
public class ASKeys {
    public static void main(String[] args) throws Exception {
        if (Files.exists(Path.of(Common.AS_KEY))) {                            // WA2: never overwrite the AS identity
            System.out.println(Common.AS_KEY + " already exists (delete it to create a new key pair)");
            return;
        }

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();

        // Private key stays with the Authentication Server (PKCS#8). Protect this file in real use.
        Files.write(Path.of(Common.AS_KEY), kp.getPrivate().getEncoded());

        // Public key (X.509) for whoever verifies the AS signatures
        for (String dir : new String[] { "authserver", "streamproxy", "streamserver" })
            Files.write(Path.of(dir, "as.pub"), kp.getPublic().getEncoded());

        System.out.println("Authentication Server keys created: " + Common.AS_KEY
                + " and as.pub in authserver/, streamproxy/ and streamserver/");
    }
}
