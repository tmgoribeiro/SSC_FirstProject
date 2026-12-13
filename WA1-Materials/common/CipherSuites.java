import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * WA2: TLS 1.3 ciphersuites accepted by the Secure Streaming Protocol (names and 2-byte codes as in TLS 1.3)
 */
public class CipherSuites
{
    public static final int TLS_AES_128_GCM_SHA256       = 0x1301;   
    public static final int TLS_AES_256_GCM_SHA384       = 0x1302;   
    public static final int TLS_CHACHA20_POLY1305_SHA256 = 0x1303;  

    /**
     * Name of a ciphersuite
     *
     * @param code : TLS 1.3 code
     * @return name : ex. "TLS_AES_256_GCM_SHA384", or null if unknown
     */
    public static String name(int code)
    {
        switch (code)
        {
            case TLS_AES_128_GCM_SHA256:       return "TLS_AES_128_GCM_SHA256";
            case TLS_AES_256_GCM_SHA384:       return "TLS_AES_256_GCM_SHA384";
            case TLS_CHACHA20_POLY1305_SHA256: return "TLS_CHACHA20_POLY1305_SHA256";
            default:                           return null;
        }
    }

    /**
     * Code of a ciphersuite name (TLS_AES_GCM_SHA256, as written in the assignment, is TLS_AES_128_GCM_SHA256)
     *
     * @param name : ciphersuite name
     * @return code : TLS 1.3 code, or -1 if unknown
     */
    public static int code(String name)
    {
        switch (name.trim().toUpperCase())
        {
            case "TLS_AES_128_GCM_SHA256":
            case "TLS_AES_GCM_SHA256":           return TLS_AES_128_GCM_SHA256;
            case "TLS_AES_256_GCM_SHA384":       return TLS_AES_256_GCM_SHA384;
            case "TLS_CHACHA20_POLY1305_SHA256": return TLS_CHACHA20_POLY1305_SHA256;
            default:                             return -1;
        }
    }

    /**
     * Key size of the AEAD cipher
     *
     * @param code : TLS 1.3 code
     * @return bytes : 16 (AES-128) or 32 (AES-256, ChaCha20)
     */
    public static int keyBytes(int code)
    {
        if (code == TLS_AES_128_GCM_SHA256)
            return 16;
        return 32;
    }

    /**
     * Hash of the ciphersuite, used in the transcript and in HKDF
     *
     * @param code : TLS 1.3 code
     * @return hash : "SHA-256" or "SHA-384"
     */
    public static String hash(int code)
    {
        if (code == TLS_AES_256_GCM_SHA384)
            return "SHA-384";
        return "SHA-256";
    }

    /**
     * AEAD configuration for CryptoSuite, with a key derived in the handshake (no key in any file)
     *
     * @param code : TLS 1.3 code
     * @param key : derived session key
     * @return config : AES/GCM/NoPadding or ChaCha20-Poly1305, 96-bit nonce
     */
    public static CryptoConfig config(int code, byte[] key)
    {
        CryptoConfig c = new CryptoConfig();
        
        if (code == TLS_CHACHA20_POLY1305_SHA256)
        {
            c.algorithm = "ChaCha20";
            c.mode = "Poly1305";
            c.padding = null;
        }
        else
        {
            c.algorithm = "AES";
            c.mode = "GCM";
            c.padding = "NoPadding";
        }
       
        c.ivSize = 96;
        c.symKey = key;
        c.symKeySize = key.length * 8;
        return c;
    }

    /**
     * Read a list of ciphersuites, one name per line, in order of preference (# starts a comment)
     *
     * @param file : path of the list
     * @return codes : TLS 1.3 codes, in the same order
     */
    public static int[] load(String file) throws IOException
    {
        List<Integer> codes = new ArrayList<>();
        
        for (String line : Files.readAllLines(Path.of(file), StandardCharsets.UTF_8))
        {
            line = line.replaceAll("#.*", "").trim();
            if (line.isEmpty())
                continue;
            int c = code(line);
            if (c < 0)
                throw new IOException("Unknown ciphersuite " + line + " in " + file);
            codes.add(c);
        }
       
        if (codes.isEmpty())
            throw new IOException("No ciphersuite in " + file);
        
        int[] result = new int[codes.size()];
        
        for (int i = 0; i < result.length; i++)
            result[i] = codes.get(i);
        
        return result;
    }

    /**
     * Names of a list of ciphersuites
     *
     * @param codes : TLS 1.3 codes
     * @return text : ex. "TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256"
     */
    public static String names(int[] codes)
    {
        StringBuilder sb = new StringBuilder();
        
        for (int i = 0; i < codes.length; i++)
        {
            if (i > 0)
                sb.append(", ");
            sb.append(name(codes[i]));
        }
        
        return sb.toString();
    }
}