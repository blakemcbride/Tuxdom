package com.tuxdom.auth;

import org.kissweb.ConstantTime;
import org.kissweb.json.JSONObject;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * Passkey registration and sign-in, without the vocabulary.
 * <br><br>
 * Version 2 plan section 5. To the person using it this is "sign in with a
 * passkey"; everything below is what that costs.
 * <br><br>
 * <b>What a passkey actually is.</b> The authenticator -- a security key, a
 * phone, a laptop's secure enclave -- holds a private key it will never reveal
 * and signs a challenge with it. The server keeps only the public half. So
 * there is no shared secret to steal: a copy of this database lets nobody sign
 * in as anybody, which is the difference from every password scheme.
 * <br><br>
 * <b>What has to be checked, and why each one matters.</b> A passkey
 * implementation that verifies the signature and stops is a phishing-vulnerable
 * password with extra steps:
 * <ul>
 *   <li><b>The challenge</b> must be one this server issued and has not seen
 *       used. Without it, a signature captured once can be replayed forever.</li>
 *   <li><b>The origin</b> in the client data must be this server. This is the
 *       check that makes passkeys phishing-resistant: the browser puts the real
 *       origin there, and an authenticator on {@code evil.example} cannot
 *       produce one that says otherwise.</li>
 *   <li><b>The RP ID hash</b> in the authenticator data must match this
 *       server's. Same protection, asserted by the authenticator rather than
 *       the browser.</li>
 *   <li><b>The user-presence flag</b> must be set, or the assertion may have
 *       been produced without anybody touching anything.</li>
 *   <li><b>The signature counter</b> must not go backwards, which is what a
 *       cloned authenticator looks like.</li>
 * </ul>
 * Only the first is about cryptography. The rest are about what the signature
 * was over and who asked for it, and are the ones quietly left out of
 * implementations that "work".
 */
public class Passkeys {

    private Passkeys() {
    }

    /** Bit 0 of the authenticator data flags: somebody was present. */
    private static final int FLAG_USER_PRESENT = 0x01;

    /** Bit 6: attested credential data follows (set during registration). */
    private static final int FLAG_ATTESTED_DATA = 0x40;

    /** Bit 7: extension data follows. */
    private static final int FLAG_EXTENSION_DATA = 0x80;

    /** What a verified registration yielded. */
    public static class Registration {
        /** The credential id, base64url, as the browser reports it. */
        public String credentialId;
        /** The COSE public key, base64. */
        public String publicKey;
        /** The authenticator's starting signature counter. */
        public long signCount;
    }

    /**
     * Verify a newly created passkey and extract what must be stored.
     *
     * @param clientDataJsonB64    base64url of the client data
     * @param attestationObjectB64 base64url of the attestation object
     * @param expectedChallenge    the challenge this server issued, base64url
     * @param expectedOrigin       the origin this server is served from
     * @param rpId                 the relying party id (this server's hostname)
     * @return what to store
     * @throws Exception when anything does not check out, with a message written
     *                   for whoever has to act on it
     */
    public static Registration verifyRegistration(String clientDataJsonB64,
                                                  String attestationObjectB64,
                                                  String expectedChallenge,
                                                  String expectedOrigin,
                                                  String rpId) throws Exception {
        byte[] clientDataBytes = b64urlDecode(clientDataJsonB64);
        checkClientData(clientDataBytes, "webauthn.create", expectedChallenge, expectedOrigin);

        Object att = Cbor.decode(b64urlDecode(attestationObjectB64));
        if (!(att instanceof Map))
            throw new Exception("That passkey could not be read.");
        Object authDataObj = ((Map<?, ?>) att).get("authData");
        if (!(authDataObj instanceof byte[]))
            throw new Exception("That passkey did not include authenticator data.");
        byte[] authData = (byte[]) authDataObj;

        //  Attestation itself is deliberately not verified.  "none" is what a
        //  platform authenticator sends by default, and demanding a signed
        //  attestation statement would refuse most phones and laptops while
        //  proving only which model of authenticator was used -- a question this
        //  product has no reason to ask.  What matters is that the key is bound
        //  to this origin and this challenge, which is checked above and below.
        if (authData.length < 37)
            throw new Exception("That passkey's authenticator data was too short to be valid.");

        checkRpIdHash(authData, rpId);
        int flags = authData[32] & 0xff;
        if ((flags & FLAG_USER_PRESENT) == 0)
            throw new Exception("That passkey was created without anybody confirming it.");
        if ((flags & FLAG_ATTESTED_DATA) == 0)
            throw new Exception("That passkey did not include a credential.");

        long signCount = readUInt32(authData, 33);

        //  attested credential data: aaguid(16) | idLen(2) | id | COSE key
        int p = 37 + 16;
        if (p + 2 > authData.length)
            throw new Exception("That passkey's credential data was truncated.");
        int idLen = ((authData[p] & 0xff) << 8) | (authData[p + 1] & 0xff);
        p += 2;
        if (idLen <= 0 || p + idLen > authData.length)
            throw new Exception("That passkey's credential id was not readable.");
        byte[] credId = Arrays.copyOfRange(authData, p, p + idLen);
        p += idLen;

        Cbor.Decoded key = Cbor.decodeAt(authData, p);
        if (!(key.value instanceof Map))
            throw new Exception("That passkey's public key could not be read.");

        //  Re-encode exactly the bytes the key occupied, so what is stored is
        //  what the authenticator produced rather than this decoder's idea of it.
        byte[] coseBytes = Arrays.copyOfRange(authData, p, key.end);
        //  Parsed once here so a key this server could never verify with is
        //  refused at registration rather than at the first sign-in attempt.
        toPublicKey(coseBytes);

        Registration out = new Registration();
        out.credentialId = b64url(credId);
        out.publicKey = Base64.getEncoder().encodeToString(coseBytes);
        out.signCount = signCount;
        return out;
    }

    /**
     * Verify a sign-in with an existing passkey.
     *
     * @param clientDataJsonB64 base64url of the client data
     * @param authenticatorDataB64 base64url of the authenticator data
     * @param signatureB64      base64url of the signature
     * @param storedPublicKeyB64 the stored COSE key, base64
     * @param expectedChallenge the challenge this server issued, base64url
     * @param expectedOrigin    the origin this server is served from
     * @param rpId              the relying party id
     * @param storedSignCount   the counter recorded last time
     * @return the new signature counter, to store
     * @throws Exception when anything does not check out
     */
    public static long verifyAssertion(String clientDataJsonB64,
                                       String authenticatorDataB64,
                                       String signatureB64,
                                       String storedPublicKeyB64,
                                       String expectedChallenge,
                                       String expectedOrigin,
                                       String rpId,
                                       long storedSignCount) throws Exception {
        byte[] clientDataBytes = b64urlDecode(clientDataJsonB64);
        checkClientData(clientDataBytes, "webauthn.get", expectedChallenge, expectedOrigin);

        byte[] authData = b64urlDecode(authenticatorDataB64);
        if (authData.length < 37)
            throw new Exception("That sign-in was not readable.");
        checkRpIdHash(authData, rpId);
        int flags = authData[32] & 0xff;
        if ((flags & FLAG_USER_PRESENT) == 0)
            throw new Exception("That passkey was used without anybody confirming it.");

        //  The signature covers the authenticator data followed by the hash of
        //  the client data -- so both the origin the browser saw and the
        //  challenge this server issued are inside what was signed.
        byte[] clientHash = sha256(clientDataBytes);
        byte[] signed = new byte[authData.length + clientHash.length];
        System.arraycopy(authData, 0, signed, 0, authData.length);
        System.arraycopy(clientHash, 0, signed, authData.length, clientHash.length);

        byte[] cose = Base64.getDecoder().decode(storedPublicKeyB64);
        Alg alg = algorithmOf(cose);
        PublicKey pub = toPublicKey(cose);

        Signature sig = Signature.getInstance(alg.jcaName);
        sig.initVerify(pub);
        sig.update(signed);
        if (!sig.verify(b64urlDecode(signatureB64)))
            throw new Exception("That passkey did not verify.");

        long newCount = readUInt32(authData, 33);
        //  Both zero means the authenticator does not implement a counter, which
        //  is allowed and common on platform authenticators.  A counter that
        //  moves backwards is not: it means two things are answering for one
        //  credential.
        if (newCount != 0 && newCount <= storedSignCount) {
            throw new Exception("That passkey's counter went backwards, which can mean it has been"
                              + " copied.  It has not been accepted; register a new passkey and"
                              + " remove this one.");
        }
        return newCount;
    }

    /* ------------------------------------------------------------------ */

    private static void checkClientData(byte[] clientDataBytes, String expectedType,
                                        String expectedChallenge, String expectedOrigin)
            throws Exception {
        JSONObject cd = new JSONObject(new String(clientDataBytes, StandardCharsets.UTF_8));

        String type = cd.getString("type", "");
        if (!expectedType.equals(type)) {
            //  A registration response replayed at the sign-in endpoint, or the
            //  reverse, would otherwise verify perfectly well.
            throw new Exception("That response was for a different operation.");
        }

        String challenge = cd.getString("challenge", "");
        //  Constant time: this compares a value the caller supplied against a
        //  secret this server issued.
        if (challenge.isEmpty()
            || !ConstantTime.equals(normalizeB64url(challenge).getBytes(StandardCharsets.UTF_8),
                                    normalizeB64url(expectedChallenge).getBytes(StandardCharsets.UTF_8))) {
            throw new Exception("That sign-in has expired.  Please try again.");
        }

        String origin = cd.getString("origin", "");
        //  THE check that makes a passkey phishing-resistant.  The browser fills
        //  this in from the address bar; a page on another origin cannot make it
        //  say this one, so a passkey harvested by a convincing copy of this
        //  site is useless here.
        if (!expectedOrigin.equalsIgnoreCase(origin))
            throw new Exception("That passkey was used from " + origin + ", which is not this server.");
    }

    private static void checkRpIdHash(byte[] authData, String rpId) throws Exception {
        byte[] expected = sha256(rpId.getBytes(StandardCharsets.UTF_8));
        byte[] actual = Arrays.copyOfRange(authData, 0, 32);
        if (!ConstantTime.equals(expected, actual))
            throw new Exception("That passkey belongs to a different server.");
    }

    /** The COSE algorithms worth supporting, and what JCA calls them. */
    private static class Alg {
        final String jcaName;
        Alg(String jcaName) {
            this.jcaName = jcaName;
        }
    }

    private static Alg algorithmOf(byte[] cose) throws Exception {
        Map<?, ?> m = coseMap(cose);
        long alg = asLong(m.get(3L), "algorithm");
        if (alg == -7)
            return new Alg("SHA256withECDSA");     // ES256, what almost everything uses
        if (alg == -257)
            return new Alg("SHA256withRSA");       // RS256, some security keys
        throw new Exception("That passkey uses an algorithm this server does not support.");
    }

    private static PublicKey toPublicKey(byte[] cose) throws Exception {
        Map<?, ?> m = coseMap(cose);
        long kty = asLong(m.get(1L), "key type");

        if (kty == 2) {                            // EC2
            long crv = asLong(m.get(-1L), "curve");
            if (crv != 1)
                throw new Exception("That passkey uses a curve this server does not support.");
            byte[] x = asBytes(m.get(-2L), "x");
            byte[] y = asBytes(m.get(-3L), "y");
            ECPoint point = new ECPoint(new BigInteger(1, x), new BigInteger(1, y));
            //  P-256's parameters, obtained from the JDK rather than written out
            //  here: a constant mistyped in this file would be a subtle and
            //  catastrophic thing to debug.
            java.security.AlgorithmParameters ap = java.security.AlgorithmParameters.getInstance("EC");
            ap.init(new java.security.spec.ECGenParameterSpec("secp256r1"));
            java.security.spec.ECParameterSpec sp =
                ap.getParameterSpec(java.security.spec.ECParameterSpec.class);
            return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(point, sp));
        }
        if (kty == 3) {                            // RSA
            byte[] n = asBytes(m.get(-1L), "modulus");
            byte[] e = asBytes(m.get(-2L), "exponent");
            return KeyFactory.getInstance("RSA").generatePublic(
                new RSAPublicKeySpec(new BigInteger(1, n), new BigInteger(1, e)));
        }
        throw new Exception("That passkey uses a key type this server does not support.");
    }

    private static Map<?, ?> coseMap(byte[] cose) throws Exception {
        Object o = Cbor.decode(cose);
        if (!(o instanceof Map))
            throw new Exception("That passkey's public key could not be read.");
        return (Map<?, ?>) o;
    }

    private static long asLong(Object o, String what) throws Exception {
        if (o instanceof Long)
            return (Long) o;
        throw new Exception("That passkey's " + what + " could not be read.");
    }

    private static byte[] asBytes(Object o, String what) throws Exception {
        if (o instanceof byte[])
            return (byte[]) o;
        throw new Exception("That passkey's " + what + " could not be read.");
    }

    private static long readUInt32(byte[] b, int off) {
        return ((long) (b[off] & 0xff) << 24) | ((b[off + 1] & 0xff) << 16)
             | ((b[off + 2] & 0xff) << 8) | (b[off + 3] & 0xff);
    }

    private static byte[] sha256(byte[] in) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(in);
    }

    /**
     * Decode base64url, tolerating the padded and unpadded forms.
     * <br><br>
     * Browsers send unpadded; some libraries pad. Accepting both here is not
     * laxity -- rejecting a correct credential because of padding would be a
     * bug nobody could diagnose from the message.
     */
    private static byte[] b64urlDecode(String s) throws Exception {
        if (s == null)
            throw new Exception("A value that should have been present was missing.");
        String t = s.trim().replace('+', '-').replace('/', '_');
        int pad = t.length() % 4;
        if (pad == 2)
            t = t + "==";
        else if (pad == 3)
            t = t + "=";
        else if (pad == 1)
            throw new Exception("A value was not valid base64.");
        return Base64.getUrlDecoder().decode(t);
    }

    private static String b64url(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    /** Compare challenges without letting padding decide the answer. */
    private static String normalizeB64url(String s) {
        return s == null ? "" : s.trim().replace('+', '-').replace('/', '_').replace("=", "");
    }

    /**
     * A fresh challenge.
     *
     * @return 32 random bytes, base64url
     */
    public static String newChallenge() {
        return b64url(org.kissweb.RandomUtil.randomBytes(32));
    }
}
