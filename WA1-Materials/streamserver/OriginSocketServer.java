import java.io.IOException;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.concurrent.Executors;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

/**
 * Secure Stream Server: answers the handshake of the proxy and sends the requested movie as encrypted blocks (Type 4) ending with an END (Type 5)
 *
 */
public class OriginSocketServer {

    static final int BLOCK_SIZE = 1024;
    
    // WA2: no configuration file with keys; the keys of each session come from the handshake (ECDH + HKDF)
    static final String SS_KEY = "streamserver/ss.key";                       // WA2: identity of the Stream Server
    static PrivateKey ssKey;                                                    // WA2: signs message 2
    static PublicKey asPub;                                                     // WA2: verifies the tokens
    static int[] policy;                                                        // WA2: accepted ciphersuites, by preference

    /**
     * Start the server and handle each proxy connection in its own thread
     *
     * @param args : [port] [mediaDir] [ciphersuites file]
     */
    public static void main(String[] args) throws Exception {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 8081;
        Path root = Paths.get(args.length > 1 ? args[1] : "media").toAbsolutePath().normalize();
        Security.addProvider(new BouncyCastleProvider());                       // WA2
        policy = CipherSuites.load(args.length > 2 ? args[2] : "streamserver/ciphersuites.txt");          // WA2
        ssKey = KeyFactory.getInstance("EC").generatePrivate(
                new PKCS8EncodedKeySpec(Files.readAllBytes(Path.of(SS_KEY))));                       // WA2
        asPub = KeyFactory.getInstance("EC").generatePublic(
                new X509EncodedKeySpec(Files.readAllBytes(Path.of("streamserver", "as.pub"))));       // WA2

        try (ServerSocket server = new ServerSocket(port)) {
            System.out.println("Origin server on http://localhost:" + port + "/media/<file.mp4>  (dir: " + root + ")");
            System.out.println("Secure Stream Server accepts: " + CipherSuites.names(policy));   // WA2
            var pool = Executors.newCachedThreadPool();
            while (true) {
                Socket client = server.accept();
                pool.submit(() -> handle(client, root));
            }
        }
    }

    /**
     * Handle one proxy connection: handshake, then the movie through the secure stream
     *
     * @param socket : connection with the proxy
     * @param root : folder with the movies
     */
    static void handle(Socket socket, Path root) {
        try (socket) {
            var in = socket.getInputStream();
            var out = socket.getOutputStream();

            // WA1: the handshake (types 1, 2, 3) replaces the HTTP request line + headers
            SecureChannel ch = new SecureChannel(in, out, null);                // WA2: keys only after the handshake
            try {
                Handshake.Result r = Handshake.server(ch, ssKey, asPub, policy);          // WA2
                System.out.println(r.user + " requested " + r.media.split("\r\n")[0]
                        + " with " + CipherSuites.name(r.cipherSuite));        // WA2

                // WA1: MEDIA = movie name || "\r\n" || Range header of the browser (empty if none)
                String[] media = r.media.split("\r\n", -1);
                String name = media[0];
                String rangeHeader = (media.length > 1 && !media[1].isEmpty()) ? media[1] : null;

                out = new SecureOutputStream(ch, r.firstBlockSeq);         // WA1: from here on, out is the secure stream
                try {
                    Path file = root.resolve(name).normalize();
                    if (!file.startsWith(root) || !Files.isRegularFile(file)) {
                        writeStatus(out, 404, "Not Found", 0);
                        return;
                    }

                    serveFile(out, file, rangeHeader);
                } finally {
                    out.close();                                            // WA1: Type 5 (END)
                }
            } catch (ProtocolException e) {                                 // WA1
                System.out.println("Error: " + e.getMessage());
                ch.sendAlert(e.alert, e.getMessage());                      // notify the proxy with an alert
            } catch (AlertException | CryptoException e) {                  // WA1
                System.out.println("Error: " + e.getMessage());
            }
        } catch (IOException e) {
            // Client (the proxy) disconnected mid-stream: normal on seek/close, nothing to do.
        }
    }

    /**
     * Send a movie (all of it or the requested Range) as HTTP headers + body, block by block
     *
     * @param out : output stream (the secure stream)
     * @param file : movie to send
     * @param rangeHeader : Range requested by the browser, or null
     */
    static void serveFile(OutputStream out, Path file, String rangeHeader) throws IOException {
        long size = Files.size(file);
        long start = 0, end = size - 1;
        boolean partial = false;

        if (rangeHeader != null && rangeHeader.startsWith("bytes=") && !rangeHeader.contains(",")) {
            try {
                String[] p = rangeHeader.substring(6).trim().split("-", -1);
                long s, e = end;
                if (p[0].isEmpty()) {
                    s = Math.max(0, size - Long.parseLong(p[1]));
                } else {
                    s = Long.parseLong(p[0]);
                    if (p.length > 1 && !p[1].isEmpty()) e = Math.min(Long.parseLong(p[1]), size - 1);
                }
                if (s > e || s >= size) {
                    writeHeaders(out, 416, "Range Not Satisfiable", 0, null,
                            "Content-Range: bytes */" + size + "\r\n");
                    return;
                }
                start = s;
                end = e;
                partial = true;
            } catch (NumberFormatException | ArrayIndexOutOfBoundsException ignored) {
                // Malformed Range -> fall through and serve the whole file
            }
        }

        long length = end - start + 1;
        String extraHeaders = "Accept-Ranges: bytes\r\n" +
                (partial ? "Content-Range: bytes " + start + "-" + end + "/" + size + "\r\n" : "");
        writeHeaders(out, partial ? 206 : 200, partial ? "Partial Content" : "OK", length, "video/mp4", extraHeaders);

        try (RandomAccessFile raf = new RandomAccessFile(file.toFile(), "r")) {
            raf.seek(start);
            byte[] block = new byte[BLOCK_SIZE];
            long remaining = length;
            while (remaining > 0) {
                int n = raf.read(block, 0, (int) Math.min(block.length, remaining));
                if (n < 0) break;
                out.write(block, 0, n);
                out.flush();
                remaining -= n;
            }
        }
    }

    /**
     * Send an HTTP response with only the status line and headers
     *
     * @param out : output stream
     * @param code : HTTP status code
     * @param reason : HTTP reason phrase
     * @param contentLength : value of Content-Length
     */
    static void writeStatus(OutputStream out, int code, String reason, long contentLength) throws IOException {
        writeHeaders(out, code, reason, contentLength, null, null);
    }

    /**
     * Send the HTTP status line and headers
     *
     * @param out : output stream
     * @param code : HTTP status code
     * @param reason : HTTP reason phrase
     * @param contentLength : value of Content-Length
     * @param contentType : value of Content-Type, or null
     * @param extraHeaders : more header lines, or null
     */
    static void writeHeaders(OutputStream out, int code, String reason, long contentLength,
                              String contentType, String extraHeaders) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("HTTP/1.1 ").append(code).append(' ').append(reason).append("\r\n");
        if (contentType != null) sb.append("Content-Type: ").append(contentType).append("\r\n");
        sb.append("Content-Length: ").append(contentLength).append("\r\n");
        sb.append("Connection: close\r\n");
        if (extraHeaders != null) sb.append(extraHeaders);
        sb.append("\r\n");
        out.write(sb.toString().getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }
}