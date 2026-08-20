package com.tuxdom.auth;

import org.kissweb.ConstantTime;
import org.kissweb.RandomUtil;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

/**
 * Time-based one-time passwords, RFC 6238.
 * <br><br>
 * Deliberately small. This is the whole of the algorithm: an HMAC of the time
 * step, truncated to six digits. It is here rather than in a dependency because
 * the whole thing is forty lines and a dependency in the authentication path is
 * a supply-chain question this product does not need to answer.
 * <br><br>
 * <b>SHA-1 is correct here.</b> RFC 6238 allows SHA-256 and SHA-512, but every
 * authenticator application in general use implements SHA-1 and many silently
 * assume it, so choosing anything else produces codes that do not match and an
 * enrollment nobody can complete. The security of TOTP does not rest on the
 * hash's collision resistance -- it rests on the secret and on the six digits
 * being short-lived -- so SHA-1 here is not the weakness it would be in a
 * signature. This is exactly the kind of implementation detail section 4 says
 * an administrator must never be shown.
 * <br><br>
 * Comparison is constant-time. A code is a shared secret for thirty seconds,
 * and a timing oracle on six digits is worth having.
 */
public class Totp {

    /** Seconds per time step.  Thirty is what authenticators assume. */
    public static final int STEP_SECONDS = 30;

    /** Digits in a code.  Six is what authenticators display. */
    public static final int DIGITS = 6;

    /**
     * How many steps either side of now are accepted.
     * <br><br>
     * One, which is a sixty-second window in total. Zero would reject a code
     * typed slowly or a phone whose clock is a few seconds out, which is the
     * most common support call TOTP produces. More than one starts to matter,
     * because a code stays usable for as long as this window is wide.
     */
    public static final int WINDOW_STEPS = 1;

    private static final SecureRandom RANDOM = new SecureRandom();

    private Totp() {
    }

    /**
     * A fresh secret, base32 encoded as authenticator applications expect.
     *
     * @return the shared secret
     */
    public static String newSecret() {
        byte[] raw = new byte[20];          // 160 bits, RFC 4226's recommendation
        RANDOM.nextBytes(raw);
        return base32(raw);
    }

    /**
     * The time step a given instant falls in.
     *
     * @param epochSeconds seconds since the epoch
     * @return the step number
     */
    public static long stepAt(long epochSeconds) {
        return epochSeconds / STEP_SECONDS;
    }

    /**
     * The code for a secret at a given step.
     *
     * @param base32Secret the shared secret
     * @param step         the time step
     * @return six digits, zero padded
     * @throws Exception if the secret cannot be decoded or HMAC is unavailable
     */
    public static String codeAt(String base32Secret, long step) throws Exception {
        byte[] key = unbase32(base32Secret);
        byte[] msg = new byte[8];
        long v = step;
        for (int i = 7; i >= 0; i--) {
            msg[i] = (byte) (v & 0xff);
            v >>= 8;
        }
        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(key, "HmacSHA1"));
        byte[] h = mac.doFinal(msg);

        //  Dynamic truncation, RFC 4226 section 5.3.
        int offset = h[h.length - 1] & 0x0f;
        int binary = ((h[offset]     & 0x7f) << 24)
                   | ((h[offset + 1] & 0xff) << 16)
                   | ((h[offset + 2] & 0xff) << 8)
                   |  (h[offset + 3] & 0xff);
        int mod = 1;
        for (int i = 0; i < DIGITS; i++)
            mod *= 10;
        return String.format("%0" + DIGITS + "d", binary % mod);
    }

    /**
     * Check a code, and say which step it matched.
     * <br><br>
     * The step is returned rather than a plain true/false so the caller can
     * refuse a replay: a code is valid for its whole window, so without
     * recording the step it matched, the same six digits work repeatedly for up
     * to a minute for anyone who saw them.
     *
     * @param base32Secret the shared secret
     * @param code         what the user typed
     * @param epochSeconds now, in seconds since the epoch
     * @param lastStepUsed the step this credential last accepted, or null
     * @return the matched step, or null if the code is not valid or is a replay
     */
    public static Long verify(String base32Secret, String code, long epochSeconds, Long lastStepUsed) {
        if (code == null)
            return null;
        String typed = code.trim().replace(" ", "");
        if (typed.length() != DIGITS)
            return null;

        long now = stepAt(epochSeconds);
        for (long step = now - WINDOW_STEPS; step <= now + WINDOW_STEPS; step++) {
            //  A step at or before the last accepted one is a replay, even when
            //  the arithmetic is right.
            if (lastStepUsed != null && step <= lastStepUsed)
                continue;
            String expect;
            try {
                expect = codeAt(base32Secret, step);
            } catch (Exception e) {
                return null;
            }
            if (ConstantTime.equals(expect.getBytes(StandardCharsets.US_ASCII),
                                    typed.getBytes(StandardCharsets.US_ASCII)))
                return step;
        }
        return null;
    }

    /**
     * The URI an authenticator application scans.
     * <br><br>
     * The issuer appears twice by convention: as a label prefix for
     * applications that show one, and as a parameter for those that read it.
     *
     * @param issuer   the organization name
     * @param account  the user's login name
     * @param secret   the shared secret
     * @return an otpauth:// URI
     */
    public static String provisioningUri(String issuer, String account, String secret) {
        String i = urlEncode(issuer);
        String a = urlEncode(account);
        return "otpauth://totp/" + i + ":" + a
             + "?secret=" + secret
             + "&issuer=" + i
             + "&algorithm=SHA1&digits=" + DIGITS + "&period=" + STEP_SECONDS;
    }

    /**
     * A recovery code: ten characters from an alphabet with no look-alikes.
     * <br><br>
     * Section 4.2 warns against a complicated help-desk process. These get read
     * aloud and typed by hand under pressure, so 0/O and 1/I/l are all absent.
     *
     * @return the code, in two groups of five
     */
    public static String newRecoveryCode() {
        final String alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
        StringBuilder sb = new StringBuilder(11);
        for (int i = 0; i < 10; i++) {
            if (i == 5)
                sb.append('-');
            sb.append(alphabet.charAt(RANDOM.nextInt(alphabet.length())));
        }
        return sb.toString();
    }

    // ------------------------------------------------------------------ base32

    private static final String B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    private static String base32(byte[] data) {
        StringBuilder sb = new StringBuilder();
        int buffer = 0, bits = 0;
        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xff);
            bits += 8;
            while (bits >= 5) {
                sb.append(B32.charAt((buffer >> (bits - 5)) & 0x1f));
                bits -= 5;
            }
        }
        if (bits > 0)
            sb.append(B32.charAt((buffer << (5 - bits)) & 0x1f));
        return sb.toString();
    }

    private static byte[] unbase32(String s) {
        String t = s.trim().replace("=", "").replace(" ", "").toUpperCase();
        int buffer = 0, bits = 0, n = 0;
        byte[] out = new byte[t.length() * 5 / 8];
        for (int i = 0; i < t.length(); i++) {
            int v = B32.indexOf(t.charAt(i));
            if (v < 0)
                throw new IllegalArgumentException("not a base32 secret");
            buffer = (buffer << 5) | v;
            bits += 5;
            if (bits >= 8) {
                out[n++] = (byte) ((buffer >> (bits - 8)) & 0xff);
                bits -= 8;
            }
        }
        return out;
    }

    private static String urlEncode(String s) {
        StringBuilder sb = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (Character.isLetterOrDigit(c) || c == '-' || c == '.' || c == '_')
                sb.append(c);
            else if (c == ' ')
                sb.append("%20");
            else
                sb.append('%').append(String.format("%02X", (int) c));
        }
        return sb.toString();
    }
}
