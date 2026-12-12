import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.LinkedHashMap;
import java.util.Map;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * WA2: tests the handshake Proxy <-> Stream Server over real sockets: tokens, signatures,
 * ciphersuite negotiation, and a Mallory relay that changes, replays or reorders messages.
 * The test plays the role of the Authentication Server (as.key) to build valid, expired and forged tokens.
 *
 * Use: java HandshakeTest <email> <username>     (after ASKeys, StreamKeys and Enroll)
 */
public class HandshakeTest
{
    // What Mallory does
    static final int DIRECT       = 0;      // no Mallory
    static final int RECORD       = 1;      // only records the messages of the Proxy
    static final int DOWNGRADE_M1 = 2;      // changes the ciphersuite list in message 1 to AES-128 only
    static final int DOWNGRADE_M2 = 3;      // changes the chosen ciphersuite in message 2 to AES-128

    static final int[] ALL      = { CipherSuites.TLS_AES_256_GCM_SHA384, CipherSuites.TLS_CHACHA20_POLY1305_SHA256,
                                    CipherSuites.TLS_AES_128_GCM_SHA256 };
    static final int[] ONLY_128 = { CipherSuites.TLS_AES_128_GCM_SHA256 };
    static final int[] ONLY_256 = { CipherSuites.TLS_AES_256_GCM_SHA384 };

    static PrivateKey asKey, userKey, ssKey;
    static PublicKey asPub, ssPub;
    static byte[] upk;
    static String email;
    static byte[] recordedM1, recordedM3;   // messages of the Proxy recorded by Mallory in test 1
    static String proxyResult, serverResult;
    static int failures = 0;

    /**
     * Run the 11 handshake tests
     *
     * @param args : email and username of an enrolled user
     */
    public static void main(String[] args) throws Exception
    {
        if (args.length != 2)
        {
            System.out.println("Use: java HandshakeTest <email> <username>");
            System.exit(-1);
        }
        String[] needed = { "authserver/as.key", "streamserver/as.pub", "streamserver/ss.key", "streamproxy/ss.pub",
                            "streamproxy/" + args[1] + ".key", "streamproxy/" + args[1] + ".pub" };
        for (int i = 0; i < needed.length; i++)
        {
            if (!Files.exists(Path.of(needed[i])))
            {
                System.out.println("Missing " + needed[i] + ": run ASKeys, StreamKeys and Enroll first");
                System.exit(-1);
            }
        }
        Security.addProvider(new BouncyCastleProvider());
        email = args[0];
        asKey = readPrivate("authserver/as.key");
        asPub = readPublic("streamserver/as.pub");
        ssKey = readPrivate("streamserver/ss.key");
        ssPub = readPublic("streamproxy/ss.pub");
        userKey = readPrivate("streamproxy/" + args[1] + ".key");
        upk = Files.readAllBytes(Path.of("streamproxy", args[1] + ".pub"));

        long now = System.currentTimeMillis() / 1000;
        String good = token(asKey, "3S-StreamServer", now, now + 120);
        PrivateKey mallory = generateKeyPair().getPrivate();         // Mallory's own key

        // 1. normal handshake (through Mallory, who only records)
        test("1. normal handshake", good, userKey, ssKey, ssPub, ALL, ALL, RECORD,
             true, "OK", "OK");

        // 2. key negotiation fails: no ciphersuite in common
        test("2. no common ciphersuite (proxy AES-128, server AES-256)", good, userKey, ssKey, ssPub, ONLY_128, ONLY_256, DIRECT,
             false, "CONFIG_REJECTED", "CONFIG_REJECTED");

        // 3. token not issued by the Authentication Server
        test("3. token signed by a fake AS", token(mallory, "3S-StreamServer", now, now + 120), userKey, ssKey, ssPub, ALL, ALL, DIRECT,
             false, "BAD_TOKEN", "BAD_TOKEN");

        // 4. expired credential
        test("4. expired token", token(asKey, "3S-StreamServer", now - 300, now - 200), userKey, ssKey, ssPub, ALL, ALL, DIRECT,
             false, "BAD_TOKEN", "BAD_TOKEN");

        // 5. token issued for another service
        test("5. token for another audience", token(asKey, "Other-Service", now, now + 120), userKey, ssKey, ssPub, ALL, ALL, DIRECT,
             false, "BAD_TOKEN", "BAD_TOKEN");

        // 6. Mallory stole a valid token but does not have the user's private key
        test("6. stolen token, message 1 signed by Mallory", good, mallory, ssKey, ssPub, ALL, ALL, DIRECT,
             false, "BAD_SIGNATURE", "BAD_SIGNATURE");

        // 7. Mallory removes the strong ciphersuites from message 1 (downgrade)
        test("7. Mallory downgrades the proposal in message 1", good, userKey, ssKey, ssPub, ALL, ALL, DOWNGRADE_M1,
             false, "BAD_SIGNATURE", "BAD_SIGNATURE");

        // 8. Mallory changes the ciphersuite chosen by the server in message 2 (downgrade)
        test("8. Mallory downgrades the choice in message 2", good, userKey, ssKey, ssPub, ALL, ALL, DOWNGRADE_M2,
             false, "BAD_SIGNATURE", "BAD_SIGNATURE");

        // 9. Mallory pretends to be the Stream Server (does not have ss.key)
        test("9. fake Stream Server", good, userKey, mallory, ssPub, ALL, ALL, DIRECT,
             false, "BAD_SIGNATURE", "BAD_SIGNATURE");

        // 10. Mallory replays the message 1 recorded in test 1
        sendRecorded("10. Mallory replays message 1 of test 1", recordedM1, "BAD_SEQUENCE");

        // 11. Mallory sends message 3 before message 1
        sendRecorded("11. Mallory sends message 3 first", recordedM3, "UNEXPECTED_MESSAGE");

        System.out.println("======================================");
        if (failures == 0)
            System.out.println("ALL TESTS PASSED");
        else
            System.out.println(failures + " TEST(S) FAILED");
        System.exit(failures);
    }

    // Tokens and keys

    /**
     * Build an Authentication-Proof Credential for the user, as the Authentication Server does
     *
     * @param signer : key that signs the token (as.key, or a fake one)
     * @param audience : service the token is for
     * @param nbf : not before (seconds)
     * @param exp : expiration (seconds)
     * @return token : signed JWS
     */
    static String token(PrivateKey signer, String audience, long nbf, long exp) throws Exception
    {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", "3S-AS");
        claims.put("sub", email);
        claims.put("upk", Jws.b64u(upk));
        claims.put("aud", audience);
        claims.put("nbf", nbf);
        claims.put("exp", exp);
        return Jws.sign(claims, signer, "3S-APC");
    }

    /**
     * Read a private key (PKCS#8)
     *
     * @param file : key file
     * @return key : EC private key
     */
    static PrivateKey readPrivate(String file) throws Exception
    {
        return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(Path.of(file))));
    }

    /**
     * Read a public key (X.509)
     *
     * @param file : key file
     * @return key : EC public key
     */
    static PublicKey readPublic(String file) throws Exception
    {
        return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(Files.readAllBytes(Path.of(file))));
    }

    /**
     * Generate an ECDSA key pair (secp256r1), used by Mallory
     *
     * @return kp : key pair
     */
    static KeyPair generateKeyPair() throws Exception
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        return kpg.generateKeyPair();
    }

    // Proxy and Stream Server

    /**
     * Stream Server side: accept one connection and run the server handshake
     *
     * @param ss : server socket
     * @param key : signing key of the server (ss.key, or Mallory's)
     * @param policy : ciphersuites accepted by the server
     * @return result : "OK ..." or the error seen by the server
     */
    static String serverSide(ServerSocket ss, PrivateKey key, int[] policy)
    {
        try (Socket s = ss.accept())
        {
            SecureChannel ch = new SecureChannel(s.getInputStream(), s.getOutputStream(), null);
            try
            {
                Handshake.Result r = Handshake.server(ch, key, asPub, policy);
                return "OK (" + r.user + ", " + r.media.trim() + ", " + CipherSuites.name(r.cipherSuite) + ")";
            }
            catch (ProtocolException e)
            {
                ch.sendAlert(e.alert, e.getMessage());          // notify the other side
                return e.getMessage() + " -> alert sent";
            }
        }
        catch (AlertException e)
        {
            return e.getMessage();
        }
        catch (Exception e)
        {
            return "connection closed (" + e.getClass().getSimpleName() + ")";
        }
    }

    /**
     * Proxy side: connect and run the proxy handshake for "dante.mp4"
     *
     * @param port : port to connect to (server or Mallory)
     * @param token : Authentication-Proof Credential
     * @param key : key that signs message 1
     * @param serverKey : public key the Proxy trusts for the Stream Server
     * @param proposal : ciphersuites proposed by the Proxy
     * @return result : "OK ..." or the error seen by the proxy
     */
    static String proxySide(int port, String token, PrivateKey key, PublicKey serverKey, int[] proposal)
    {
        try (Socket s = new Socket("localhost", port))
        {
            SecureChannel ch = new SecureChannel(s.getInputStream(), s.getOutputStream(), null);
            try
            {
                Handshake.Result r = Handshake.proxy(ch, token, key, serverKey, proposal, "dante.mp4\r\n");
                return "OK (" + CipherSuites.name(r.cipherSuite) + ", first block SEQ " + r.firstBlockSeq + ")";
            }
            catch (ProtocolException e)
            {
                ch.sendAlert(e.alert, e.getMessage());
                return e.getMessage() + " -> alert sent";
            }
        }
        catch (AlertException e)
        {
            return e.getMessage();
        }
        catch (Exception e)
        {
            return "connection closed (" + e.getClass().getSimpleName() + ")";
        }
    }

    // Tests

    /**
     * Run one handshake between Proxy and Stream Server, optionally through Mallory
     *
     * @param name : test name
     * @param token : token sent by the Proxy
     * @param userKey : key that signs message 1
     * @param serverKey : key that signs message 2
     * @param serverPub : public key the Proxy trusts for the Stream Server
     * @param proposal : ciphersuites proposed by the Proxy
     * @param policy : ciphersuites accepted by the server
     * @param attack : what Mallory does (DIRECT = no Mallory)
     * @param mustSucceed : true if the handshake must succeed
     * @param proxyExpect : text expected in the proxy result
     * @param serverExpect : text expected in the server result
     */
    static void test(String name, String token, PrivateKey userKey, PrivateKey serverKey, PublicKey serverPub,
                     int[] proposal, int[] policy, int attack,
                     boolean mustSucceed, String proxyExpect, String serverExpect) throws Exception
    {
        try (ServerSocket server = new ServerSocket(0); ServerSocket relay = new ServerSocket(0))
        {
            serverResult = null;
            Thread srv = new Thread(() -> serverResult = serverSide(server, serverKey, policy));
            srv.start();
            int port = server.getLocalPort();
            if (attack != DIRECT)
            {
                new Thread(() -> mallory(relay, server.getLocalPort(), attack)).start();
                port = relay.getLocalPort();
            }
            proxyResult = proxySide(port, token, userKey, serverPub, proposal);
            srv.join(10000);
            boolean ok = proxyResult.contains(proxyExpect) && serverResult != null && serverResult.contains(serverExpect)
                         && mustSucceed == (proxyResult.startsWith("OK") && serverResult.startsWith("OK"));
            report(name, ok, proxyResult, serverResult);
        }
    }

    /**
     * Mallory connects to a new server session and sends a recorded message
     *
     * @param name : test name
     * @param message : recorded message (header and payload)
     * @param serverExpect : text expected in the server result
     */
    static void sendRecorded(String name, byte[] message, String serverExpect) throws Exception
    {
        try (ServerSocket server = new ServerSocket(0))
        {
            serverResult = null;
            Thread srv = new Thread(() -> serverResult = serverSide(server, ssKey, ALL));
            srv.start();
            try (Socket s = new Socket("localhost", server.getLocalPort()))
            {
                s.getOutputStream().write(message);
                s.getOutputStream().flush();
                srv.join(10000);
            }
            report(name, serverResult != null && serverResult.contains(serverExpect), "(Mallory)", serverResult);
        }
    }

    /**
     * Print the result of one test
     *
     * @param name : test name
     * @param ok : true if the test passed
     * @param proxyResult : what the proxy saw
     * @param serverResult : what the server saw
     */
    static void report(String name, boolean ok, String proxyResult, String serverResult)
    {
        if (ok)
            System.out.println("OK   " + name);
        else
            System.out.println("FAIL " + name);
        System.out.println("       proxy : " + proxyResult);
        System.out.println("       server: " + serverResult);
        if (!ok)
            failures++;
    }

    // Mallory (relay)

    /**
     * Relay the messages of both sides, applying Mallory's attack
     *
     * @param relay : socket where Mallory waits for the Proxy
     * @param serverPort : port of the Stream Server
     * @param attack : what Mallory does
     */
    static void mallory(ServerSocket relay, int serverPort, int attack)
    {
        try (Socket fromProxy = relay.accept(); Socket toServer = new Socket("localhost", serverPort))
        {
            DataInputStream serverIn = new DataInputStream(toServer.getInputStream());
            OutputStream proxyOut = fromProxy.getOutputStream();
            new Thread(() -> forward(serverIn, proxyOut, false, attack)).start();
            forward(new DataInputStream(fromProxy.getInputStream()), toServer.getOutputStream(), true, attack);
        }
        catch (IOException e)
        {
            // one side closed: end of the relay
        }
    }

    /**
     * Forward the messages of one side, message by message, changing them as the attack says
     *
     * @param in : messages of one side
     * @param out : the other side
     * @param fromProxy : true for Proxy -> Stream Server
     * @param attack : what Mallory does
     */
    static void forward(DataInputStream in, OutputStream out, boolean fromProxy, int attack)
    {
        try
        {
            for (int i = 0; ; i++)
            {
                byte[] m = readMessage(in);
                if (fromProxy && attack == RECORD && i == 0)
                    recordedM1 = m.clone();
                if (fromProxy && attack == RECORD && i == 1)
                    recordedM3 = m.clone();
                if (fromProxy && attack == DOWNGRADE_M1 && i == 0)
                    downgradeProposal(m);
                if (!fromProxy && attack == DOWNGRADE_M2 && i == 0)
                    downgradeChoice(m);
                out.write(m);
                out.flush();
            }
        }
        catch (IOException e)
        {
            // one side closed
        }
    }

    /**
     * Change every ciphersuite proposed in message 1 to AES-128
     * (message 1 = header || len || "3S-HELLO-v1" || token || n || n ciphersuites || ...)
     *
     * @param m : message 1
     */
    static void downgradeProposal(byte[] m)
    {
        int pos = Protocol.HEADER_SIZE + 4 + 2 + "3S-HELLO-v1".length();
        int tokenLen = ((m[pos] & 0xff) << 8) | (m[pos + 1] & 0xff);
        pos += 2 + tokenLen;
        int n = ((m[pos] & 0xff) << 8) | (m[pos + 1] & 0xff);
        pos += 2;
        for (int i = 0; i < n; i++)
        {
            m[pos + 2 * i] = (byte) (CipherSuites.TLS_AES_128_GCM_SHA256 >> 8);
            m[pos + 2 * i + 1] = (byte) CipherSuites.TLS_AES_128_GCM_SHA256;
        }
        System.out.println("       Mallory: proposal in message 1 changed to TLS_AES_128_GCM_SHA256 only");
    }

    /**
     * Change the ciphersuite chosen in message 2 to AES-128
     * (message 2 = header || len || "3S-SERVER-v1" || suite || ...)
     *
     * @param m : message 2
     */
    static void downgradeChoice(byte[] m)
    {
        int pos = Protocol.HEADER_SIZE + 4 + 2 + "3S-SERVER-v1".length();
        m[pos] = (byte) (CipherSuites.TLS_AES_128_GCM_SHA256 >> 8);
        m[pos + 1] = (byte) CipherSuites.TLS_AES_128_GCM_SHA256;
        System.out.println("       Mallory: choice in message 2 changed to TLS_AES_128_GCM_SHA256");
    }

    /**
     * Read one whole message (Header || Payload) as bytes
     *
     * @param in : stream to read from
     * @return message : header and payload
     */
    static byte[] readMessage(DataInputStream in) throws IOException
    {
        byte[] header = new byte[Protocol.HEADER_SIZE];
        in.readFully(header);
        int size = ((header[5] & 0xff) << 24) | ((header[6] & 0xff) << 16) | ((header[7] & 0xff) << 8) | (header[8] & 0xff);
        byte[] m = new byte[Protocol.HEADER_SIZE + size];
        System.arraycopy(header, 0, m, 0, header.length);
        in.readFully(m, Protocol.HEADER_SIZE, size);
        return m;
    }
}