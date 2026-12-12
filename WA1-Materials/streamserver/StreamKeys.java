import java.nio.file.*;
import java.security.*;
import java.security.spec.ECGenParameterSpec;

/**
 * WA2: generates the long-term ECDSA key pair of the Stream Server (identity in the handshake).
 * Use: java StreamKeys
 */
public class StreamKeys {
    public static void main(String[] args) throws Exception {
        if (Files.exists(Path.of(OriginSocketServer.SS_KEY))) {                // WA2: never overwrite the server identity
            System.out.println(OriginSocketServer.SS_KEY + " already exists (delete it to create a new key pair)");
            return;
        }

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair kp = kpg.generateKeyPair();

        // Private key stays with the Stream Server (PKCS#8). Protect this file in real use.
        Files.write(Path.of(OriginSocketServer.SS_KEY), kp.getPrivate().getEncoded());

        // Public key (X.509) for the Proxies, which verify the server signature in the handshake
        for (String dir : new String[] { "streamserver", "streamproxy" })
            Files.write(Path.of(dir, "ss.pub"), kp.getPublic().getEncoded());

        System.out.println("Stream Server keys created: " + OriginSocketServer.SS_KEY + " and ss.pub in streamserver/ and streamproxy/");
    }
}