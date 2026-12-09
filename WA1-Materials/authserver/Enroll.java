import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.Cipher;
import java.io.*;
import java.net.Socket;
import java.nio.file.*;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;

/**
 * Enrolls a user: creates the user's keys and sends a REGISTER request to the Authentication Server.
 * Use: java Enroll <email> <username> <password> [k1=v1,k2=v2 | -] [maxFailed] [host]
 */
public class Enroll {
    public static void main(String[] args) throws Exception {
        if (args.length < 3) {
            System.out.println("Usage: java Enroll <email> <username> <password> [k1=v1,k2=v2 | -] [maxFailed] [host]");
            return;
        }
        Security.addProvider(new BouncyCastleProvider());
        String email = args[0];
        String username = args[1];
        char[] password = args[2].toCharArray();
        String attributes = args.length > 3 ? args[3] : "-";                   // WA2: "-" = no attributes
        if (attributes.equals("-")) attributes = "";
        String maxFailed = args.length > 4 ? args[4] : "3";                    // WA2
        String host = args.length > 5 ? args[5] : "localhost";                 // WA2

        if (!attributes.matches("([^=,;]+=[^=,;]+(,[^=,;]+=[^=,;]+)*)?")) {     // WA2: k1=v1,k2=v2
            System.out.println("Attributes must be k1=v1,k2=v2 (or - for none)");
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

        byte[] nonce = new byte[16];                                           // WA2: freshness of the request
        new SecureRandom().nextBytes(nonce);

        // WA2: request signed with the new private key (proof of possession)
        byte[] request = Common.registration(email, username, attributes, Integer.parseInt(maxFailed),
                hash, salt, kp.getPublic().getEncoded(), nonce, System.currentTimeMillis());
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(kp.getPrivate());
        signer.update(request);
        byte[] signature = signer.sign();

        // WA2: request encrypted with ECIES for the AS, so the password hash never travels in clear
        PublicKey asPub = KeyFactory.getInstance("EC").generatePublic(
                new X509EncodedKeySpec(Files.readAllBytes(Path.of("streamproxy", "as.pub"))));
        Cipher cipher = Cipher.getInstance("ECIES", "BC");
        cipher.init(Cipher.ENCRYPT_MODE, asPub);
        byte[] encrypted = cipher.doFinal(request);

        String status;
        try (Socket socket = new Socket(host, Common.PORT)) {
            socket.setSoTimeout(60_000);
            DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
            DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
            out.writeUTF("REGISTER");
            Common.writeBytes(out, encrypted);
            Common.writeBytes(out, signature);
            out.flush();

            status = in.readUTF();
            byte[] asSignature = Common.readBytes(in);

            // WA2: the answer must be signed by the AS
            Signature sv = Signature.getInstance("SHA256withECDSA");
            sv.initVerify(asPub);
            sv.update(Common.answer(status, encrypted));
            if (!sv.verify(asSignature)) {
                System.out.println("Answer is not signed by the Authentication Server");
                return;
            }
        }
        System.out.println("Server response: " + status);
        if (!status.equals("OK")) return;

        // Private key stays with the client (PKCS#8). Protect this file in real use.
        Files.write(Path.of("streamproxy", username + ".key"), kp.getPrivate().getEncoded());
        Files.write(Path.of("streamproxy", username + ".salt"), salt);         // WA2: the Proxy needs it to compute the hash
        System.out.println("User '" + email + "' enrolled: streamproxy/" + username + ".key and .salt created");
    }
}