package com.tuxdom.auth;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Ed25519 signing and verification using the JDK's own provider (Java 15+).
 * <br><br>
 * Bouncy Castle is deliberately not used here.  The platform implementation is
 * maintained alongside the JDK's TLS stack and needs no extra dependency;
 * Bouncy Castle is present in this application solely for Argon2id.
 * <br><br>
 * Agents produce and consume <b>raw 32-byte</b> keys, which is what OpenSSL's
 * {@code EVP_PKEY_get_raw_public_key} yields.  Java speaks X.509
 * SubjectPublicKeyInfo and PKCS#8.  The conversion is a fixed ASN.1 prefix in
 * each direction, handled here so no caller has to think about it.
 */
public class Ed25519 {

    /** X.509 SubjectPublicKeyInfo prefix for an Ed25519 public key. */
    private static final byte[] X509_PREFIX = {
        (byte) 0x30, (byte) 0x2a, (byte) 0x30, (byte) 0x05, (byte) 0x06, (byte) 0x03,
        (byte) 0x2b, (byte) 0x65, (byte) 0x70, (byte) 0x03, (byte) 0x21, (byte) 0x00
    };

    /** PKCS#8 PrivateKeyInfo prefix for an Ed25519 private key. */
    private static final byte[] PKCS8_PREFIX = {
        (byte) 0x30, (byte) 0x2e, (byte) 0x02, (byte) 0x01, (byte) 0x00, (byte) 0x30,
        (byte) 0x05, (byte) 0x06, (byte) 0x03, (byte) 0x2b, (byte) 0x65, (byte) 0x70,
        (byte) 0x04, (byte) 0x22, (byte) 0x04, (byte) 0x20
    };

    public static final int RAW_KEY_LEN = 32;

    private Ed25519() {
    }

    /**
     * Convert a raw 32-byte Ed25519 public key into a Java {@link PublicKey}.
     *
     * @param raw the 32-byte key
     * @return the public key
     * @throws Exception when the length is wrong or the key is malformed
     */
    public static PublicKey publicKeyFromRaw(byte[] raw) throws Exception {
        if (raw == null || raw.length != RAW_KEY_LEN)
            throw new Exception("An Ed25519 public key must be exactly " + RAW_KEY_LEN + " bytes.");
        byte[] encoded = new byte[X509_PREFIX.length + RAW_KEY_LEN];
        System.arraycopy(X509_PREFIX, 0, encoded, 0, X509_PREFIX.length);
        System.arraycopy(raw, 0, encoded, X509_PREFIX.length, RAW_KEY_LEN);
        return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(encoded));
    }

    /**
     * Convert a raw 32-byte Ed25519 seed into a Java {@link PrivateKey}.
     *
     * @param raw the 32-byte seed
     * @return the private key
     * @throws Exception when the length is wrong or the key is malformed
     */
    public static PrivateKey privateKeyFromRaw(byte[] raw) throws Exception {
        if (raw == null || raw.length != RAW_KEY_LEN)
            throw new Exception("An Ed25519 private key must be exactly " + RAW_KEY_LEN + " bytes.");
        byte[] encoded = new byte[PKCS8_PREFIX.length + RAW_KEY_LEN];
        System.arraycopy(PKCS8_PREFIX, 0, encoded, 0, PKCS8_PREFIX.length);
        System.arraycopy(raw, 0, encoded, PKCS8_PREFIX.length, RAW_KEY_LEN);
        return KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(encoded));
    }

    /**
     * Extract the raw 32 bytes from a Java Ed25519 public key.
     *
     * @param key the public key
     * @return the 32-byte raw form
     * @throws Exception when the key is not a well-formed Ed25519 key
     */
    public static byte[] rawFromPublicKey(PublicKey key) throws Exception {
        byte[] encoded = key.getEncoded();
        if (encoded.length != X509_PREFIX.length + RAW_KEY_LEN)
            throw new Exception("Unexpected Ed25519 public key encoding.");
        byte[] raw = new byte[RAW_KEY_LEN];
        System.arraycopy(encoded, X509_PREFIX.length, raw, 0, RAW_KEY_LEN);
        return raw;
    }

    /**
     * Verify a detached Ed25519 signature.
     * <br><br>
     * Any failure -- malformed key, malformed signature, bad signature -- is
     * reported as false.  A verification path must not be able to distinguish
     * these to a caller, and must never throw its way into being skipped.
     *
     * @param rawPublicKey the signer's raw 32-byte public key
     * @param message      the signed bytes
     * @param signature    the detached signature
     * @return true when the signature is valid
     */
    public static boolean verify(byte[] rawPublicKey, byte[] message, byte[] signature) {
        try {
            Signature sig = Signature.getInstance("Ed25519");
            sig.initVerify(publicKeyFromRaw(rawPublicKey));
            sig.update(message);
            return sig.verify(signature);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Verify a detached signature where the key is base64-encoded.
     *
     * @param base64PublicKey the signer's raw public key, base64
     * @param message         the signed bytes
     * @param base64Signature the detached signature, base64
     * @return true when the signature is valid
     */
    public static boolean verify(String base64PublicKey, byte[] message, String base64Signature) {
        try {
            Base64.Decoder dec = Base64.getDecoder();
            return verify(dec.decode(base64PublicKey), message, dec.decode(base64Signature));
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Sign a message.
     *
     * @param key     the signing key
     * @param message the bytes to sign
     * @return the detached signature
     * @throws Exception on any cryptographic failure
     */
    public static byte[] sign(PrivateKey key, byte[] message) throws Exception {
        Signature sig = Signature.getInstance("Ed25519");
        sig.initSign(key);
        sig.update(message);
        return sig.sign();
    }

    /**
     * Generate a new Ed25519 key pair.
     *
     * @return the key pair
     * @throws Exception on any cryptographic failure
     */
    public static KeyPair generate() throws Exception {
        return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    }
}
