import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.crypto.Cipher;
import java.io.*;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;

/**
 * Authentication of a user and Proxy with the Authentication Server (two messages).
 * Use: java Login <email> <username> <k1=v1,...> <proxyName> [seconds 30..150] [host]
 */
public class Login {
    public static void main(String[] args) throws Exception {
        if (args.length < 4) {
            System.out.println("Usage: java Login <email> <username> <k1=v1,...> <proxyName> [seconds 30..150] [host]");
            return;
        }
        Security.addProvider(new BouncyCastleProvider());
        int seconds = args.length > 4 ? Integer.parseInt(args[4]) : 120;
        String host = args.length > 5 ? args[5] : "localhost";
        if (seconds < 30 || seconds > 150) {                                   // checked before signing: a refused
            System.out.println("Validity must be 30 to 150 seconds");           // request counts as a failure in the AS
            return;
        }
        if (!args[2].matches("[^=,;]+=[^=,;]+(,[^=,;]+=[^=,;]+)*")) {
            System.out.println("Attributes must be k1=v1,k2=v2");
            return;
        }
        char[] password = readPassword();
        String token = authenticate(args[0], args[1], password, args[2], args[3], seconds, host);
        Arrays.fill(password, '\0');
        if (token == null) return;
        System.out.println("Authentication-Proof Credential:");
        System.out.println(token);
        System.out.println("Payload: " + new String(Jws.unb64u(token.split("\\.")[1]), StandardCharsets.UTF_8));
    }

    /** Sends the Claiming Credential and returns the validated Authentication-Proof Credential, or null */
    public static String authenticate(String email, String username, char[] password, String attributes,
                                      String proxyName, int seconds, String host) throws Exception {
        byte[] salt = Files.readAllBytes(Path.of("streamproxy", username + ".salt"));
        return authenticate(email, username, Common.argon2(password, salt), attributes, proxyName, seconds, host);
    }

    /** Same, with the password-derived value already computed (the Proxy keeps it to renew the token) */
    public static String authenticate(String email, String username, byte[] pwHash, String attributes,
                                      String proxyName, int seconds, String host) throws Exception {
        PrivateKey privateKey = KeyFactory.getInstance("EC").generatePrivate(
                new PKCS8EncodedKeySpec(Files.readAllBytes(Path.of("streamproxy", username + ".key"))));
        Path cntFile = Path.of("streamproxy", username + ".cnt");
        long cnt = Files.exists(cntFile) ? Long.parseLong(Files.readString(cntFile).trim()) : 0;
        PublicKey asPub = KeyFactory.getInstance("EC").generatePublic(
                new X509EncodedKeySpec(Files.readAllBytes(Path.of(Common.AS_PUB))));
        byte[] upk = Files.readAllBytes(Path.of("streamproxy", username + ".pub"));   // as registered

        // Claiming Credential, signed with the user's private key
        byte[] nonce = Common.nonce();
        long now = System.currentTimeMillis() / 1000;
        Map<String, Object> claim = new LinkedHashMap<>();
        claim.put("sub", email);
        claim.put("uid", username);
        claim.put("attr", attributes);
        claim.put("nonce", Jws.b64u(nonce));
        claim.put("pwd", Jws.b64u(pwHash));
        claim.put("nbf", now);
        claim.put("exp", now + seconds);
        claim.put("iat", now);
        claim.put("cnt", cnt + 1);
        claim.put("proxy", proxyName);
        claim.put("aud", Common.AUDIENCE);
        String cc = Jws.sign(claim, privateKey, "3S-CC");
        Files.writeString(cntFile, Long.toString(cnt + 1));                   // counter increases on every signature (FIDO2)

        // CC || public key, encrypted with ECIES for the AS
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        DataOutputStream d = new DataOutputStream(bos);
        d.writeUTF(cc);
        Common.writeBytes(d, upk);
        d.flush();
        Cipher cipher = Cipher.getInstance("ECIES", "BC");
        cipher.init(Cipher.ENCRYPT_MODE, asPub);
        byte[] encrypted = cipher.doFinal(bos.toByteArray());

        String status;
        String token;
        try (Socket socket = new Socket(host, Common.PORT)) {
            socket.setSoTimeout(60_000);
            DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
            DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
            out.writeUTF("AUTH");
            Common.writeBytes(out, encrypted);
            Common.writeBytes(out, new byte[0]);                              // signature is inside the CC
            out.flush();
            status = in.readUTF();
            byte[] asSignature = Common.readBytes(in);
            token = in.readUTF();

            Signature sv = Signature.getInstance("SHA256withECDSA");
            sv.initVerify(asPub);
            sv.update(Common.answer(status, encrypted));
            if (!sv.verify(asSignature)) {
                System.out.println("Answer is not signed by the Authentication Server");
                return null;
            }
        }
        System.out.println("Server response: " + status);
        if (!status.equals("OK")) return null;

        // Validation of the Authentication-Proof Credential by the Proxy
        Map<String, String> proof = Jws.verify(token, asPub, "3S-APC");
        String problem = null;
        long t = System.currentTimeMillis() / 1000;
        if (proof == null) problem = "bad AS signature";
        else if (!"3S-AS".equals(proof.get("iss"))) problem = "bad issuer";
        else if (!email.equalsIgnoreCase(proof.get("sub"))) problem = "other user";
        else if (!proxyName.equals(proof.get("proxy"))) problem = "other proxy";
        else if (!Jws.b64u(nonce).equals(proof.get("nonce"))) problem = "not the answer to our nonce";
        else if (!Jws.b64u(MessageDigest.getInstance("SHA-256").digest(cc.getBytes(StandardCharsets.US_ASCII)))
                .equals(proof.get("cch"))) problem = "not the answer to our credential";
        else if (!Jws.b64u(MessageDigest.getInstance("SHA-256").digest(upk)).equals(proof.get("pkid"))) problem = "other key";
        else if (!Common.AUDIENCE.equals(proof.get("aud"))) problem = "other audience";
        else if (t < Long.parseLong(proof.get("nbf")) || t >= Long.parseLong(proof.get("exp"))) problem = "expired";
        if (problem != null) {
            System.out.println("Invalid Authentication-Proof Credential: " + problem);
            return null;
        }
        return token;
    }

    public static char[] readPassword() {
        if (System.console() != null) return System.console().readPassword("Password: ");
        System.out.print("Password (will be visible): ");   // fallback for IDEs
        return new Scanner(System.in).nextLine().toCharArray();
    }
}