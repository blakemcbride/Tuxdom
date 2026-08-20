package com.tuxdom.enroll;

import com.tuxdom.Config;
import org.kissweb.ConstantTime;
import org.kissweb.Hash;
import org.kissweb.Hmac;
import org.kissweb.RandomUtil;
import org.kissweb.database.Connection;
import org.kissweb.database.Record;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Enrollment codes and the join handshake.
 * <br><br>
 * The enrollment code does double duty.  It authorizes the join, and it is also
 * the only shared secret the two sides have before the machine has an identity,
 * so it is used to authenticate the <i>server</i> to the joining client.  The
 * client hashes the certificate the server actually presented and includes that
 * digest in an HMAC keyed by the code; a man in the middle terminating TLS
 * presents a different certificate, produces a different digest, and cannot
 * produce a matching tag without the code.
 * <br><br>
 * That removes the usual trust-on-first-use prompt and, with it, the need for
 * the administrator to manage a certificate authority.  See
 * IMPLEMENTATION-PLAN.md section 6.
 */
public class Enrollment {

    /**
     * Code alphabet.  Excludes I, L, O, U, 0, and 1 -- characters that are
     * misread or mistyped when a person reads a code off one screen and types
     * it into another, which is exactly how this code travels.
     */
    private static final String ALPHABET = "23456789ABCDEFGHJKMNPQRSTVWXYZ";

    /** 12 characters over a 30-character alphabet is just under 59 bits. */
    private static final int CODE_LEN = 12;

    private Enrollment() {
    }

    /**
     * Generate, store, and return a new enrollment code.
     * <br><br>
     * Only the hash is stored.  The plaintext is returned once, to be shown to
     * the administrator, and cannot be recovered afterward.
     *
     * @param db          the database connection
     * @param createdBy   the administrator's user id, or null
     * @param note        optional free text describing the intended computer
     * @return the plaintext code, formatted for display
     * @throws Exception on database error
     */
    public static String create(Connection db, Integer createdBy, String note) throws Exception {
        StringBuilder sb = new StringBuilder(CODE_LEN);
        byte[] raw = RandomUtil.randomBytes(CODE_LEN * 2);
        int used = 0;
        while (sb.length() < CODE_LEN) {
            //  Rejection sampling: 256 is not a multiple of 30, so taking the
            //  raw byte modulo the alphabet length would bias the low letters.
            int b = raw[used++] & 0xff;
            if (used >= raw.length) {
                raw = RandomUtil.randomBytes(CODE_LEN * 2);
                used = 0;
            }
            if (b >= 240)
                continue;
            sb.append(ALPHABET.charAt(b % ALPHABET.length()));
        }
        String code = sb.toString();

        long ttl = ttlSeconds();
        Record rec = db.newRecord("enrollment_code");
        rec.set("code_hash", hashCode(code));
        rec.set("created_by", createdBy);
        rec.setDateTime("expires", new java.util.Date(System.currentTimeMillis() + ttl * 1000L));
        rec.set("note", note);
        rec.addRecord();

        return format(code);
    }

    /**
     * The configured enrollment-code lifetime, in seconds.
     *
     * @return the lifetime, defaulting to 900
     */
    public static long ttlSeconds() {
        return Config.getLong(Config.ENROLL_CODE_TTL, 900);
    }

    /**
     * Format a code for display, in groups of four.
     *
     * @param code the raw code
     * @return the code with separators, e.g. 7KR4-JM29-XT36
     */
    public static String format(String code) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < code.length(); i++) {
            if (i > 0 && i % 4 == 0)
                sb.append('-');
            sb.append(code.charAt(i));
        }
        return sb.toString();
    }

    /**
     * Reduce a code as typed to its canonical form: upper case, separators and
     * whitespace removed.
     *
     * @param typed the code as the user entered it
     * @return the canonical form, or null when the input is null
     */
    public static String normalize(String typed) {
        if (typed == null)
            return null;
        StringBuilder sb = new StringBuilder();
        for (char c : typed.toUpperCase().toCharArray()) {
            if (ALPHABET.indexOf(c) >= 0)
                sb.append(c);
        }
        return sb.toString();
    }

    private static String hashCode(String canonicalCode) {
        return Hash.sha256Hex(canonicalCode);
    }

    /**
     * Look up an unused, unexpired code.
     *
     * @param db          the database connection
     * @param typedCode   the code as the client sent it
     * @return the matching row, or null when there is no usable code
     * @throws Exception on database error
     */
    public static Record findUsable(Connection db, String typedCode) throws Exception {
        String canonical = normalize(typedCode);
        if (canonical == null || canonical.length() != CODE_LEN)
            return null;
        return db.fetchOne("select * from enrollment_code"
                           + " where code_hash = ? and used_at is null and expires > CURRENT_TIMESTAMP",
                           hashCode(canonical));
    }

    /**
     * Compute the client's proof tag.
     * <br><br>
     * Both sides derive this independently.  The digest of the server's
     * certificate is what binds the exchange to the actual TLS endpoint.
     *
     * @param canonicalCode  the normalized enrollment code
     * @param certDigestHex  SHA-256 of the server certificate the client saw, hex
     * @param clientNonce    the client's nonce, base64
     * @param machinePubKey  the client's Ed25519 public key, base64
     * @return the expected tag, base64
     */
    public static String clientTag(String canonicalCode, String certDigestHex, String clientNonce, String machinePubKey) {
        byte[] key = canonicalCode.getBytes(StandardCharsets.UTF_8);
        String msg = "tuxdom-join-client\n" + certDigestHex + "\n" + clientNonce + "\n" + machinePubKey;
        return Hmac.hmacSha256Base64(key, msg);
    }

    /**
     * Compute the server's proof tag, which the client verifies.
     *
     * @param canonicalCode the normalized enrollment code
     * @param certDigestHex SHA-256 of the server certificate, hex
     * @param clientNonce   the client's nonce, base64
     * @param machineId     the machine identifier being issued
     * @return the tag, base64
     */
    public static String serverTag(String canonicalCode, String certDigestHex, String clientNonce, String machineId) {
        byte[] key = canonicalCode.getBytes(StandardCharsets.UTF_8);
        String msg = "tuxdom-join-server\n" + certDigestHex + "\n" + clientNonce + "\n" + machineId;
        return Hmac.hmacSha256Base64(key, msg);
    }

    /**
     * Compare two base64 tags without leaking timing information.
     *
     * @param a one tag
     * @param b the other
     * @return true when they match
     */
    public static boolean tagsMatch(String a, String b) {
        if (a == null || b == null)
            return false;
        try {
            Base64.Decoder dec = Base64.getDecoder();
            return ConstantTime.equals(dec.decode(a), dec.decode(b));
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Mark a code as spent.
     *
     * @param db         the database connection
     * @param codeRec    the enrollment_code row
     * @param computerId the computer it produced
     * @throws Exception on database error
     */
    public static void consume(Connection db, Record codeRec, Integer computerId) throws Exception {
        codeRec.setDateTime("used_at", new java.util.Date());
        codeRec.set("used_by_computer", computerId);
        codeRec.update();
    }

    /**
     * Generate a new opaque machine identifier.
     *
     * @return the identifier
     */
    public static String newMachineId() {
        return "m-" + RandomUtil.randomAlphaNumeric(24).toLowerCase();
    }
}
