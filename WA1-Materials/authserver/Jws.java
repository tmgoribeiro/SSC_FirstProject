import java.nio.charset.StandardCharsets;
import java.security.*;
import java.util.*;

/**
 * JWT-style signed credentials: base64url(header).base64url(payload).base64url(ES256 signature).
 */
public final class Jws {
    private static final Base64.Encoder B64U = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder B64UD = Base64.getUrlDecoder();

    /** Base64url without padding (JWS encoding). */
    public static String b64u(byte[] b) {
        return B64U.encodeToString(b);
    }

    /** Decode Base64url. */
    public static byte[] unb64u(String s) {
        return B64UD.decode(s);
    }

    /** Signed credential with header {"alg":"ES256","typ":type} */
    public static String sign(Map<String, Object> payload, PrivateKey key, String type) throws GeneralSecurityException {
        
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", "ES256");
        header.put("typ", type);
        
        String data = b64u(json(header).getBytes(StandardCharsets.UTF_8)) + "." + b64u(json(payload).getBytes(StandardCharsets.UTF_8));
        Signature signer = Signature.getInstance("SHA256withECDSAinP1363Format");   // ES256 (R||S) as in JWT
        
        signer.initSign(key);
        signer.update(data.getBytes(StandardCharsets.US_ASCII));
        return data + "." + b64u(signer.sign());
    }

    /** Payload of a credential whose signature, alg and typ are valid; null otherwise */
    public static Map<String, String> verify(String jws, PublicKey key, String type) {
        
        try {
            String[] parts = jws.split("\\.", -1);

            if (parts.length != 3) return null;

            Map<String, String> header = parse(new String(unb64u(parts[0]), StandardCharsets.UTF_8));
            
            if (!"ES256".equals(header.get("alg")) || !type.equals(header.get("typ"))) return null;
            
            Signature sv = Signature.getInstance("SHA256withECDSAinP1363Format");
            sv.initVerify(key);
            sv.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
            
            if (!sv.verify(unb64u(parts[2]))) return null;
            
            return parse(new String(unb64u(parts[1]), StandardCharsets.UTF_8));

        } catch (Exception e) {
            return null;
        }
    }

    /** Payload read WITHOUT checking the signature (only to find which key verifies it) */
    public static Map<String, String> peek(String jws) {
        
        try {
            String[] parts = jws.split("\\.", -1);
            
            if (parts.length != 3) return null;
            
            return parse(new String(unb64u(parts[1]), StandardCharsets.UTF_8));

        } catch (Exception e) {
            return null;
        }
    }

    /** Flat JSON object: string and number values */
    public static String json(Map<String, Object> m) {
        
        StringBuilder sb = new StringBuilder("{");
        
        for (Map.Entry<String, Object> e : m.entrySet()) {
        
            if (sb.length() > 1) sb.append(',');
        
            sb.append('"').append(escape(e.getKey())).append("\":");
            Object v = e.getValue();
        
            if (v instanceof Number) sb.append(v);
            else sb.append('"').append(escape(String.valueOf(v))).append('"');

        }
        return sb.append('}').toString();
    }

    /** Parses a flat JSON object; numbers are returned as text */
    public static Map<String, String> parse(String s) {
        
        Map<String, String> m = new LinkedHashMap<>();
        int[] i = { skip(s, 0) };
        expect(s, i, '{');
        
        if (s.charAt(i[0]) == '}') return m;
        
        while (true) {
            String key = string(s, i);
            expect(s, i, ':');
            String value = s.charAt(i[0]) == '"' ? string(s, i) : number(s, i);
            if (m.put(key, value) != null) throw new IllegalArgumentException("duplicate key " + key);
            if (s.charAt(i[0]) == '}') break;
            expect(s, i, ',');
        }

        i[0] = skip(s, i[0] + 1);
        
        if (i[0] != s.length()) throw new IllegalArgumentException("trailing data");
        
        return m;
    }

    /** Escape quotes and backslashes for the JSON payload. */
    private static String escape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    /** Skip white space from position i. */
    private static int skip(String s, int i) {
        while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++;
        return i;
    }

    /** Check the expected character and move past it. */
    private static void expect(String s, int[] i, char c) {
        
        if (s.charAt(i[0]) != c) throw new IllegalArgumentException("expected " + c);
        i[0] = skip(s, i[0] + 1);
    }

    /** Read a JSON string at position i[0]. */
    private static String string(String s, int[] i) {
        
        if (s.charAt(i[0]) != '"') throw new IllegalArgumentException("expected string");
        StringBuilder sb = new StringBuilder();
        int j = i[0] + 1;
        
        while (s.charAt(j) != '"') {
            char c = s.charAt(j++);
            if (c == '\\') c = s.charAt(j++);                 // only \" and \\ are produced by json()
            sb.append(c);
        }

        i[0] = skip(s, j + 1);
        return sb.toString();
    }

    /** Read a JSON number at position i[0]. */
    private static String number(String s, int[] i) {
        
        int j = i[0];
        
        while (j < s.length() && (Character.isDigit(s.charAt(j)) || s.charAt(j) == '-')) j++;
        
        if (j == i[0]) throw new IllegalArgumentException("expected value");
        
        String n = s.substring(i[0], j);
        i[0] = skip(s, j);
        
        return n;
    }
}