import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.concurrent.Executors;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Secure Proxy: serves the player page and relays /video/<file> from the Secure Stream Server through the secure channel (handshake + encrypted blocks)
 */
public class ProxySocketServer {

    static final int BLOCK_SIZE = 1024;

    // WA2: no configuration file with keys; the keys of each session come from the handshake (ECDH + HKDF)
    static int[] proposal;                                                      // WA2: ciphersuites proposed, by preference
    static PrivateKey userKey;                                                  // WA2: signs message 1 (public key in the token)
    static PublicKey ssPub;                                                     // WA2: verifies the Stream Server signature

    // WA2: user operating this Proxy and its Authentication-Proof Credential
    static String email, username, attributes, asHost, proxyName;
    static byte[] pwHash;                                                       // WA2: Argon2(password, salt), kept to renew the token
    static String token;                                                        // WA2
    static long tokenExp;                                                       // WA2

    static final String INDEX_HTML = """
            <!doctype html>
            <html><head><meta charset="utf-8"><title>MP4 via socket-only proxy</title></head>
            <body style="font-family:sans-serif;max-width:900px;margin:2rem auto">
              <h1>MP4 streamed through a plain-socket proxy</h1>
              <p>File: <input id="f" value="sample.mp4">
                 <button onclick="load()">Load</button></p>
              <video id="v" controls preload="metadata" style="width:100%"></video>
              <script>
                function load() {
                  const v = document.getElementById('v');
                  v.src = '/video/' + encodeURIComponent(document.getElementById('f').value);
                  v.load();
                }
                load();
              </script>
            </body></html>
            """;

    /**
     * Start the proxy and handle each browser connection in its own thread
     *
     * @param args : port originHost originPort ciphersuites email username attributes [asHost]
     */
    public static void main(String[] args) throws Exception {
        if (args.length < 7) {                                                  // WA2
            System.out.println("Use: java ProxySocketServer <port> <originHost> <originPort> <ciphersuites> <email> <username> <k1=v1,...> [asHost]");
            System.exit(-1);
        }
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 8080;
        String originHost = args.length > 1 ? args[1] : "localhost";
        int originPort = args.length > 2 ? Integer.parseInt(args[2]) : 8081;
        proposal = CipherSuites.load(args[3]);                                  // WA2

        // WA2: authentication of the user and of this Proxy instance with the Authentication Server
        Security.addProvider(new BouncyCastleProvider());
        email = args[4];
        username = args[5];
        attributes = args[6];
        asHost = args.length > 7 ? args[7] : "localhost";
        proxyName = "proxy-" + port;
        if (!Files.exists(Path.of("streamproxy", username + ".key")) || !Files.exists(Path.of("streamproxy", username + ".salt"))) {
            System.out.println("User '" + username + "' is not enrolled on this Proxy (run Enroll first)");
            System.exit(-1);
        }
        userKey = KeyFactory.getInstance("EC").generatePrivate(
                new PKCS8EncodedKeySpec(Files.readAllBytes(Path.of("streamproxy", username + ".key"))));   // WA2
        ssPub = KeyFactory.getInstance("EC").generatePublic(
                new X509EncodedKeySpec(Files.readAllBytes(Path.of("streamproxy", "ss.pub"))));        // WA2
        char[] password = Login.readPassword();
        pwHash = Common.argon2(password, Files.readAllBytes(Path.of("streamproxy", username + ".salt")));
        Arrays.fill(password, '\0');
        try {
            token();
        } catch (IOException e) {
            System.out.println("Proxy not started: " + e.getMessage());
            System.exit(-1);
        }

        try (ServerSocket server = new ServerSocket(port)) {
            System.out.println("Proxy on http://localhost:" + port + "/  ->  http://" + originHost + ":" + originPort);
            System.out.println("Secure Proxy proposes: " + CipherSuites.names(proposal));   // WA2
            System.out.println("Authenticated as " + email + " (" + proxyName + "), token valid for "
                    + (tokenExp - System.currentTimeMillis() / 1000) + " s");   // WA2
            System.out.println(Long.getLong("rate", 0) > 0                     // WA1
                    ? "Pacing: " + Long.getLong("rate", 0) + " kB/s after a burst of " + Long.getLong("burst", 0) + " kB"
                    : "Pause between blocks: " + Long.getLong("delay", 0) + " ms");
            var pool = Executors.newCachedThreadPool();
            while (true) {
                Socket client = server.accept();
                pool.submit(() -> handle(client, originHost, originPort));
            }
        }
    }

    /**
     * Handle one browser request: the page at "/" or a movie at /video/<file>
     *
     * @param browser : connection with the browser
     * @param originHost : host of the Stream Server
     * @param originPort : port of the Stream Server
     */
    static void handle(Socket browser, String originHost, int originPort) {
        try (browser) {
            InputStream in = browser.getInputStream();
            OutputStream out = browser.getOutputStream();

            String requestLine = HttpUtil.readLine(in);
            if (requestLine == null || !requestLine.startsWith("GET ")) {
                writeSimpleStatus(out, 400, "Bad Request");
                return;
            }
            String path = requestLine.split(" ")[1];

            String rangeHeader = null;
            String line;
            while ((line = HttpUtil.readLine(in)) != null && !line.isEmpty()) {
                int c = line.indexOf(':');
                if (c > 0 && line.substring(0, c).equalsIgnoreCase("Range")) {
                    rangeHeader = line.substring(c + 1).trim();
                }
            }

            if (path.equals("/") || path.isEmpty()) {
                servePage(out);
                return;
            }
            if (!path.startsWith("/video/")) {
                writeSimpleStatus(out, 404, "Not Found");
                return;
            }

            String name = path.substring("/video/".length());
            relayFromOrigin(out, originHost, originPort, name, rangeHeader);

        } catch (IOException e) {
            // Browser disconnected or origin unreachable mid-stream: nothing to do.
        }
    }

    /**
     * Send the HTML page with the video player
     *
     * @param out : output stream to the browser
     */
    static void servePage(OutputStream out) throws IOException {
        byte[] page = INDEX_HTML.getBytes(StandardCharsets.UTF_8);
        StringBuilder headers = new StringBuilder();
        headers.append("HTTP/1.1 200 OK\r\n")
                .append("Content-Type: text/html; charset=utf-8\r\n")
                .append("Content-Length: ").append(page.length).append("\r\n")
                .append("Connection: close\r\n\r\n");
        out.write(headers.toString().getBytes(StandardCharsets.US_ASCII));
        out.write(page);
        out.flush();
    }

    /**
     * Request a movie from the Stream Server through the secure channel and relay it to the browser
     *
     * @param browserOut : output stream to the browser
     * @param originHost : host of the Stream Server
     * @param originPort : port of the Stream Server
     * @param name : requested movie
     * @param rangeHeader : Range header of the browser, or null
     */
    static void relayFromOrigin(OutputStream browserOut, String originHost, int originPort,
                                 String name, String rangeHeader) throws IOException {
        try (Socket origin = new Socket(originHost, originPort)) {
            OutputStream originOut = origin.getOutputStream();
            InputStream originIn = origin.getInputStream();

            // WA1: the handshake (types 1, 2, 3) replaces the HTTP request
            //      MEDIA = movie name || "\r\n" || Range header of the browser (empty if none)
            SecureChannel ch = new SecureChannel(originIn, originOut, null);    // WA2: keys only after the handshake
            ProxyMetrics stats = new ProxyMetrics(name, rangeHeader);
            SecureInputStream sin = null;
            boolean headersSent = false;
            String end = "INCOMPLETE";
            try {
                Handshake.Result r = Handshake.proxy(ch, token(), userKey, ssPub, proposal,
                        name + "\r\n" + (rangeHeader == null ? "" : rangeHeader));      // WA2: token + ECDH
                sin = new SecureInputStream(ch, r.firstBlockSeq);
                originIn = sin;                     // WA1: the same code below now reads the decrypted stream
                stats.start();
                stats.suite(r.cipherSuite);                                      // WA2

            // Parse the origin's status line + headers
            String statusLine = HttpUtil.readLine(originIn);
            if (statusLine == null) {
                writeSimpleStatus(browserOut, 502, "Bad Gateway");
                return;
            }
            String[] parts = statusLine.split(" ", 3);
            int code = Integer.parseInt(parts[1]);
            String reason = parts.length > 2 ? parts[2] : "";

            long contentLength = -1;
            String contentType = null, contentRange = null, acceptRanges = null;
            String line;
            while ((line = HttpUtil.readLine(originIn)) != null && !line.isEmpty()) {
                int c = line.indexOf(':');
                if (c <= 0) continue;
                String h = line.substring(0, c).trim();
                String v = line.substring(c + 1).trim();
                switch (h.toLowerCase()) {
                    case "content-length" -> contentLength = Long.parseLong(v);
                    case "content-type" -> contentType = v;
                    case "content-range" -> contentRange = v;
                    case "accept-ranges" -> acceptRanges = v;
                }
            }

            // Forward status + the headers the browser needs for playback/seeking
            StringBuilder resp = new StringBuilder();
            resp.append("HTTP/1.1 ").append(code).append(' ').append(reason).append("\r\n");
            if (contentType != null) resp.append("Content-Type: ").append(contentType).append("\r\n");
            if (acceptRanges != null) resp.append("Accept-Ranges: ").append(acceptRanges).append("\r\n");
            if (contentRange != null) resp.append("Content-Range: ").append(contentRange).append("\r\n");
            if (contentLength >= 0) resp.append("Content-Length: ").append(contentLength).append("\r\n");
            resp.append("Connection: close\r\n\r\n");
            browserOut.write(resp.toString().getBytes(StandardCharsets.US_ASCII));
            browserOut.flush();
            headersSent = true;                                                 // WA1
            stats.response(code, contentLength, contentRange);                  // WA1

            if (contentLength > 0) {                                            // WA1 (was: if (contentLength <= 0) return;)

            // Relay the body block by block; closing either socket cancels the transfer.
            byte[] buf = new byte[BLOCK_SIZE];
            long relayStart = System.nanoTime();                                // WA1
            long remaining = contentLength;
            while (remaining > 0) {
                int n = originIn.read(buf, 0, (int) Math.min(buf.length, remaining));
                if (n < 0) break;
		try{
		    Thread.sleep(pause(contentLength - remaining, relayStart));   // WA1: pacing (default 0, as the original)
		    // can you push for the minimum required to
		    // mainain good buffering and playout delay maintaining
		    // a good vizualization-playing experience ?
		} catch (InterruptedException e) {
		    System.out.println("uppps");
		}
		    
                browserOut.write(buf, 0, n);
                browserOut.flush();
                stats.forwarded(n);                                             // WA1
                remaining -= n;
            }
            }                                                                   // WA1

                // WA1: the stream must end with a valid Type 5 (END) right after the last block
                if (originIn.read() != -1)
                    throw new ProtocolException(Protocol.ALERT_UNEXPECTED_MESSAGE, "more data than the Content-Length");
                end = "COMPLETE (END verified)";

            } catch (ProtocolException e) {                                     // WA1: protocol violation
                end = "ERROR " + e.getMessage();
                ch.sendAlert(e.alert, e.getMessage());                          // notify the server with an alert
                if (!headersSent) writeSimpleStatus(browserOut, 502, "Bad Gateway");
            } catch (AlertException | CryptoException e) {                      // WA1: alert received from the server
                end = "ERROR " + e.getMessage();
                if (!headersSent) writeSimpleStatus(browserOut, 502, "Bad Gateway");
            } catch (IOException e) {                                           // WA1
                if (e.getCause() instanceof ProtocolException pe) {     // violation detected inside the stream
                    end = "ERROR " + pe.getMessage();
                    ch.sendAlert(pe.alert, pe.getMessage());
                } else {                                        // browser or server closed the connection
                    end = "INCOMPLETE (" + e + ")";
                }
                if (!headersSent) writeSimpleStatus(browserOut, 502, "Bad Gateway");
            } finally {
                stats.print(ch, sin, end);                                      // WA1: metrics
            }
        }
    }

    /**
     * WA2: valid Authentication-Proof Credential; authenticates again when it is about to expire
     *
     * @return token : JWT signed by the Authentication Server
     */
    static synchronized String token() throws IOException {
        long now = System.currentTimeMillis() / 1000;
        if (token == null || now >= tokenExp - 10) {
            try {
                token = Login.authenticate(email, username, pwHash, attributes, proxyName, 150, asHost);
            } catch (Exception e) {
                token = null;
                throw new IOException("authentication error: " + e.getMessage(), e);
            }
            if (token == null) throw new IOException("authentication refused by the Authentication Server");
            tokenExp = Long.parseLong(Jws.peek(token).get("exp"));
        }
        return token;
    }

    /**
     * WA1: time to wait before relaying the next block (pacing)
     *   -Ddelay=<ms>   fixed pause per block (default 0)
     *   -Drate=<kB/s>  average sending rate, kept on a schedule so late wake-ups do not add up
     *   -Dburst=<kB>   with -Drate: first kB of each request sent at full speed (fast start)
     *
     * @param sent : bytes already relayed
     * @param relayStart : start time of the relay (ns)
     * @return pause : milliseconds to wait
     */
    static long pause(long sent, long relayStart) {
        long rate = Long.getLong("rate", 0);
        if (rate <= 0) return Long.getLong("delay", 0);
        long burst = Long.getLong("burst", 0) * 1000;
        long due = (sent - burst) / rate;                                   // ms after the start
        long now = (System.nanoTime() - relayStart) / 1_000_000;
        return Math.max(0, due - now);
    }

    /**
     * Send an HTTP response with only a status line and no body
     *
     * @param out : output stream to the browser
     * @param code : HTTP status code
     * @param reason : HTTP reason phrase
     */
    static void writeSimpleStatus(OutputStream out, int code, String reason) throws IOException {
        String resp = "HTTP/1.1 " + code + " " + reason + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        out.write(resp.getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }
}