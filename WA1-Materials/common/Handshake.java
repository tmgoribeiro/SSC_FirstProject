import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.crypto.KeyAgreement;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;

/**
 * WA2: authenticated handshake of the Secure Streaming Protocol (messages 1, 2, 3):
 * token + ciphersuite negotiation + ephemeral ECDH signed with ECDSA, keys derived with HKDF
 */
public class Handshake
{
    public static final int SEQ_SIZE   = 8;          // bytes
    public static final int NONCE_SIZE = 32;         // bytes
    public static final long FRESHNESS_MS = 60_000;  // max age of message 1
    public static final String AUDIENCE = "3S-StreamServer";

    private static final Map<String, Long> seenNonces = new HashMap<>();   // nonces of message 1 already accepted

    /**
     * Result of a successful handshake
     */
    public static class Result
    {
        public final String media;                    // the movie requested in message 3
        public final long firstBlockSeq;              // SEQZ + 1: SEQ of the first stream block
        public final int cipherSuite;                 // negotiated TLS 1.3 ciphersuite
        public final String user;                     // authenticated user (server side)

        /**
         * Create the result of the handshake
         *
         * @param media : requested movie
         * @param firstBlockSeq : sequence number of the first stream block
         * @param cipherSuite : negotiated ciphersuite
         * @param user : authenticated user
         */
        Result(String media, long firstBlockSeq, int cipherSuite, String user)
        {
            this.media = media;
            this.firstBlockSeq = firstBlockSeq;
            this.cipherSuite = cipherSuite;
            this.user = user;
        }
    }

    // Proxy side

    /**
     * Run the handshake as the Proxy and request a movie
     *
     * @param ch : channel to the Stream Server
     * @param token : Authentication-Proof Credential issued by the Authentication Server
     * @param userKey : private ECDSA key of the user (its public key is in the token)
     * @param serverKey : public ECDSA key of the Stream Server
     * @param proposal : ciphersuites proposed, in order of preference
     * @param media : movie to request
     * @return result : requested movie, SEQ of the first block and negotiated ciphersuite
     */
    public static Result proxy(SecureChannel ch, String token, PrivateKey userKey, PublicKey serverKey,
                               int[] proposal, String media)
        throws IOException, ProtocolException, AlertException, CryptoException
    {
        try
        {
            SecureRandom random = new SecureRandom();

            // Type 1 (clear, signed by the user): token || ciphersuites || ECDH key || Np || time || SEQX
            byte[] seqBytes = new byte[SEQ_SIZE];
            random.nextBytes(seqBytes);
            seqBytes[0] &= 0x3F;                                     // positive, with room to grow
            long seqX = Utils.bytesToLong(seqBytes, 0);
            byte[] np = new byte[NONCE_SIZE];
            random.nextBytes(np);
            KeyPair ecdh = generateECDHKeyPair();

            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream d = new DataOutputStream(bos);
            d.writeUTF("3S-HELLO-v1");                               // domain separation
            d.writeUTF(token);
            d.writeShort(proposal.length);
            for (int i = 0; i < proposal.length; i++)
                d.writeShort(proposal[i]);
            writeBytes(d, ecdh.getPublic().getEncoded());
            writeBytes(d, np);
            d.writeLong(System.currentTimeMillis());
            d.writeLong(seqX);
            d.flush();
            byte[] body1 = bos.toByteArray();
            byte[] m1 = signed(body1, userKey);
            ch.send(Protocol.TYPE_1, m1);

            // Type 2 (clear, signed by the Stream Server): ciphersuite || ECDH key || Ns || Np || SEQY
            byte[] m2 = ch.receive(Protocol.TYPE_2).payload;
            DataInputStream in2 = new DataInputStream(new ByteArrayInputStream(m2));
            byte[] body2 = readBytes(in2);
            byte[] sig2 = readBytes(in2);
            if (!verify(serverKey, Utils.concat(body2, sha256(m1)), sig2))
                throw new ProtocolException(Protocol.ALERT_BAD_SIGNATURE, "message 2 is not signed by the Stream Server");

            DataInputStream d2 = new DataInputStream(new ByteArrayInputStream(body2));
            if (!d2.readUTF().equals("3S-SERVER-v1"))
                throw new ProtocolException(Protocol.ALERT_MALFORMED, "bad type 2 message");
            int suite = d2.readUnsignedShort();
            byte[] serverEcdh = readBytes(d2);
            byte[] ns = readBytes(d2);
            byte[] npEcho = readBytes(d2);
            long seqY = d2.readLong();

            if (!MessageDigest.isEqual(np, npEcho))
                throw new ProtocolException(Protocol.ALERT_BAD_CHALLENGE, "message 2 does not answer our nonce");
            if (seqY != seqX + 1)
                throw new ProtocolException(Protocol.ALERT_BAD_SEQUENCE, "expected SEQ " + (seqX + 1) + ", got " + seqY);
            if (suite == 0)
                throw new ProtocolException(Protocol.ALERT_CONFIG_REJECTED, "the Stream Server accepts none of "
                                            + CipherSuites.names(proposal));
            if (!contains(proposal, suite))                          // never accept a suite we did not propose
                throw new ProtocolException(Protocol.ALERT_CONFIG_REJECTED, "suite not proposed: " + suite);

            // Session keys: ECDH shared secret -> HKDF, one key per direction
            byte[] shared = deriveSharedSecret(ecdh.getPrivate(), decodePublicKey(serverEcdh));
            byte[] th = transcriptHash(suite, m1, body2);
            CryptoSuite s2p = new CryptoSuite(CipherSuites.config(suite, hkdf(suite, shared, th, "3S server-to-proxy key")));
            CryptoSuite p2s = new CryptoSuite(CipherSuites.config(suite, hkdf(suite, shared, th, "3S proxy-to-server key")));
            ch.setSuites(p2s, s2p);

            // Type 3 (encrypted with the new key): E( SEQZ || Ns || MEDIA ), SEQZ = SEQY + 1
            ch.sendSeqInside(Protocol.TYPE_3, seqX + 2, Utils.concat(ns, media.getBytes(StandardCharsets.UTF_8)));

            return new Result(media, seqX + 3, suite, null);
        }
        catch (GeneralSecurityException e)
        {
            throw new CryptoException("Handshake error", e);
        }
    }

    // Server side

    /**
     * Run the handshake as the Stream Server
     *
     * @param ch : channel to the Proxy
     * @param serverKey : private ECDSA key of the Stream Server
     * @param asKey : public ECDSA key of the Authentication Server (verifies the tokens)
     * @param policy : ciphersuites accepted by the server, in order of preference
     * @return result : requested movie, SEQ of the first block, negotiated ciphersuite and user
     */
    public static Result server(SecureChannel ch, PrivateKey serverKey, PublicKey asKey, int[] policy)
        throws IOException, ProtocolException, AlertException, CryptoException
    {
        try
        {
            // Type 1 (clear, signed by the user)
            byte[] m1 = ch.receive(Protocol.TYPE_1).payload;
            DataInputStream in1 = new DataInputStream(new ByteArrayInputStream(m1));
            byte[] body1 = readBytes(in1);
            byte[] sig1 = readBytes(in1);

            DataInputStream d = new DataInputStream(new ByteArrayInputStream(body1));
            if (!d.readUTF().equals("3S-HELLO-v1"))
                throw new ProtocolException(Protocol.ALERT_MALFORMED, "bad type 1 message");
            String token = d.readUTF();
            int n = d.readUnsignedShort();
            if (n < 1 || n > 16)
                throw new ProtocolException(Protocol.ALERT_MALFORMED, "bad list of ciphersuites");
            int[] proposal = new int[n];
            for (int i = 0; i < n; i++)
                proposal[i] = d.readUnsignedShort();
            byte[] proxyEcdh = readBytes(d);
            byte[] np = readBytes(d);
            long time = d.readLong();
            long seqX = d.readLong();

            // a) Token issued by the Authentication Server, for this server, still valid
            Map<String, String> claims = Jws.verify(token, asKey, "3S-APC");
            long now = System.currentTimeMillis() / 1000;
            if (claims == null || !"3S-AS".equals(claims.get("iss")))
                throw new ProtocolException(Protocol.ALERT_BAD_TOKEN, "token not signed by the Authentication Server");
            if (!AUDIENCE.equals(claims.get("aud")))
                throw new ProtocolException(Protocol.ALERT_BAD_TOKEN, "token is not for the Stream Server");
            if (now < Long.parseLong(claims.get("nbf")) || now >= Long.parseLong(claims.get("exp")))
                throw new ProtocolException(Protocol.ALERT_BAD_TOKEN, "token expired or not yet valid");

            // b) Message signed with the key of the authenticated user (public key inside the token)
            PublicKey userKey = decodePublicKey(Jws.unb64u(claims.get("upk")));
            if (!verify(userKey, body1, sig1))
                throw new ProtocolException(Protocol.ALERT_BAD_SIGNATURE, "message 1 is not signed by the token owner");

            // c) Fresh message: recent time and nonce never seen
            if (np.length != NONCE_SIZE || !fresh(np, time))
                throw new ProtocolException(Protocol.ALERT_BAD_SEQUENCE, "replayed or old message 1");

            // d) Ciphersuite: the first of the server policy that the Proxy proposed (no downgrade)
            int suite = 0;
            for (int i = 0; i < policy.length && suite == 0; i++)
            {
                if (contains(proposal, policy[i]))
                    suite = policy[i];
            }

            // Type 2 (clear, signed by the Stream Server, bound to message 1)
            SecureRandom random = new SecureRandom();
            byte[] ns = new byte[NONCE_SIZE];
            random.nextBytes(ns);
            KeyPair ecdh = generateECDHKeyPair();

            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream d2 = new DataOutputStream(bos);
            d2.writeUTF("3S-SERVER-v1");                             // domain separation
            d2.writeShort(suite);                                    // 0 = rejection
            writeBytes(d2, ecdh.getPublic().getEncoded());
            writeBytes(d2, ns);
            writeBytes(d2, np);                                      // response bound to the Proxy nonce
            d2.writeLong(seqX + 1);                                  // SEQY
            d2.flush();
            byte[] body2 = bos.toByteArray();
            byte[] sig2 = sign(serverKey, Utils.concat(body2, sha256(m1)));
            ByteArrayOutputStream m2 = new ByteArrayOutputStream();
            DataOutputStream o2 = new DataOutputStream(m2);
            writeBytes(o2, body2);
            writeBytes(o2, sig2);
            o2.flush();
            ch.send(Protocol.TYPE_2, m2.toByteArray());
            if (suite == 0)
                throw new ProtocolException(Protocol.ALERT_CONFIG_REJECTED, "no acceptable ciphersuite in "
                                            + CipherSuites.names(proposal));

            // Session keys: ECDH shared secret -> HKDF, one key per direction
            byte[] shared = deriveSharedSecret(ecdh.getPrivate(), decodePublicKey(proxyEcdh));
            byte[] th = transcriptHash(suite, m1, body2);
            CryptoSuite s2p = new CryptoSuite(CipherSuites.config(suite, hkdf(suite, shared, th, "3S server-to-proxy key")));
            CryptoSuite p2s = new CryptoSuite(CipherSuites.config(suite, hkdf(suite, shared, th, "3S proxy-to-server key")));
            ch.setSuites(s2p, p2s);

            // Type 3: E( SEQZ || Ns || MEDIA ): proves that the Proxy derived the same keys
            byte[] body3 = ch.openSeqInside(ch.receive(Protocol.TYPE_3), seqX + 2);
            if (body3.length < NONCE_SIZE)
                throw new ProtocolException(Protocol.ALERT_MALFORMED, "bad type 3 message");
            byte[] nsEcho = new byte[NONCE_SIZE];
            System.arraycopy(body3, 0, nsEcho, 0, NONCE_SIZE);
            if (!MessageDigest.isEqual(ns, nsEcho))
                throw new ProtocolException(Protocol.ALERT_BAD_CHALLENGE, "message 3 does not answer our nonce");
            String media = new String(body3, NONCE_SIZE, body3.length - NONCE_SIZE, StandardCharsets.UTF_8);

            return new Result(media, seqX + 3, suite, claims.get("sub"));
        }
        catch (GeneralSecurityException | IllegalArgumentException e)
        {
            throw new ProtocolException(Protocol.ALERT_MALFORMED, "bad handshake message: " + e.getMessage());
        }
    }

    // ECDH and ECDSA

    /**
     * Ephemeral ECDH key pair (one per handshake)
     *
     * @return keys : new key pair on secp256r1
     */
    static KeyPair generateECDHKeyPair() throws GeneralSecurityException
    {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        return kpg.generateKeyPair();
    }

    /**
     * ECDH shared secret
     *
     * @param priv : own private key
     * @param pub : public key of the other side
     * @return secret : shared secret
     */
    static byte[] deriveSharedSecret(PrivateKey priv, PublicKey pub) throws GeneralSecurityException
    {
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(priv);
        ka.doPhase(pub, true);
        return ka.generateSecret();
    }

    /**
     * Public EC key from its X.509 encoding
     *
     * @param encoded : X.509 encoded key
     * @return key : public key
     */
    static PublicKey decodePublicKey(byte[] encoded) throws GeneralSecurityException
    {
        return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(encoded));
    }

    /**
     * ECDSA signature
     *
     * @param priv : private key
     * @param data : data to sign
     * @return signature : SHA256withECDSA signature
     */
    static byte[] sign(PrivateKey priv, byte[] data) throws GeneralSecurityException
    {
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initSign(priv);
        sig.update(data);
        return sig.sign();
    }

    /**
     * Check an ECDSA signature
     *
     * @param pub : public key
     * @param data : signed data
     * @param signature : signature to check
     * @return valid : true if the signature is correct
     */
    static boolean verify(PublicKey pub, byte[] data, byte[] signature) throws GeneralSecurityException
    {
        Signature sig = Signature.getInstance("SHA256withECDSA");
        sig.initVerify(pub);
        sig.update(data);
        return sig.verify(signature);
    }

    // Key derivation

    /**
     * Hash of messages 1 and 2: binds the keys to everything that was negotiated
     *
     * @param suite : negotiated ciphersuite (gives the hash)
     * @param m1 : message 1 as sent
     * @param body2 : signed part of message 2
     * @return hash : SHA-256 or SHA-384 of m1 || body2
     */
    static byte[] transcriptHash(int suite, byte[] m1, byte[] body2) throws GeneralSecurityException
    {
        MessageDigest md = MessageDigest.getInstance(CipherSuites.hash(suite));
        md.update(m1);
        return md.digest(body2);
    }

    /**
     * HKDF (extract + expand) of the ECDH secret, with a label for each key
     *
     * @param suite : negotiated ciphersuite (gives the hash and the key size)
     * @param shared : ECDH shared secret
     * @param th : transcript hash, used as salt
     * @param label : purpose of the key
     * @return key : derived key
     */
    static byte[] hkdf(int suite, byte[] shared, byte[] th, String label)
    {
        Digest digest;
        if (CipherSuites.hash(suite).equals("SHA-384"))
            digest = new SHA384Digest();
        else
            digest = new SHA256Digest();
        HKDFBytesGenerator gen = new HKDFBytesGenerator(digest);
        gen.init(new HKDFParameters(shared, th, label.getBytes(StandardCharsets.US_ASCII)));
        byte[] key = new byte[CipherSuites.keyBytes(suite)];
        gen.generateBytes(key, 0, key.length);
        return key;
    }

    // Helpers

    /**
     * Message as body || signature
     *
     * @param body : fields of the message
     * @param key : private key that signs
     * @return message : length-prefixed body and signature
     */
    private static byte[] signed(byte[] body, PrivateKey key) throws IOException, GeneralSecurityException
    {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        DataOutputStream d = new DataOutputStream(bos);
        writeBytes(d, body);
        writeBytes(d, sign(key, body));
        d.flush();
        return bos.toByteArray();
    }

    /**
     * True if the time is recent and the nonce was not used before
     *
     * @param nonce : nonce of message 1
     * @param time : time of message 1 (ms)
     * @return fresh : false for a replayed or old message
     */
    static synchronized boolean fresh(byte[] nonce, long time)
    {
        long now = System.currentTimeMillis();
        
        if (Math.abs(now - time) > FRESHNESS_MS)
            return false;
        List<String> old = new ArrayList<>();           // forget expired nonces
        
        for (Map.Entry<String, Long> e : seenNonces.entrySet())
        {
            if (now - e.getValue() > 2 * FRESHNESS_MS)
                old.add(e.getKey());
        }
        
        for (int i = 0; i < old.size(); i++)
            seenNonces.remove(old.get(i));
        
        String key = Utils.toHex(nonce, nonce.length);
        
        if (seenNonces.containsKey(key))
            return false;
        
        seenNonces.put(key, now);
        return true;
    }

    /**
     * True if the value is in the list
     *
     * @param list : ciphersuite codes
     * @param value : code to find
     * @return found : true if the list has the value
     */
    private static boolean contains(int[] list, int value)
    {
        for (int i = 0; i < list.length; i++)
        {
            if (list[i] == value)
                return true;
        }
        return false;
    }

    /**
     * Write a field as length || bytes
     *
     * @param out : output stream
     * @param b : bytes of the field
     */
    private static void writeBytes(DataOutputStream out, byte[] b) throws IOException
    {
        out.writeInt(b.length);
        out.write(b);
    }

    /**
     * Read a field written as length || bytes
     *
     * @param in : input stream
     * @return b : bytes of the field
     */
    private static byte[] readBytes(DataInputStream in) throws IOException, ProtocolException
    {
        int len = in.readInt();
        if (len < 0 || len > 16 * 1024)
            throw new ProtocolException(Protocol.ALERT_MALFORMED, "bad field length " + len);
        byte[] b = new byte[len];
        in.readFully(b);
        return b;
    }

    /**
     * Compute the SHA-256 hash of the data
     *
     * @param data : bytes to hash
     * @return hash : 32-byte SHA-256 digest
     */
    static byte[] sha256(byte[] data) throws GeneralSecurityException
    {
        return MessageDigest.getInstance("SHA-256").digest(data);
    }
}