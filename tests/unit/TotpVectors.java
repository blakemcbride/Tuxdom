import com.tuxdom.auth.Totp;

/**
 * RFC 6238 Appendix B test vectors, SHA-1.
 *
 * The published vectors are 8 digits; this implementation produces 6, which is
 * the same truncation with a smaller modulus, so the expected values are the
 * last six digits of the published ones.
 *
 * The secret is the ASCII string "12345678901234567890", which is
 * GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ in base32.
 */
public class TotpVectors {

    static int fail = 0;

    static void check(long t, String expect) throws Exception {
        String secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
        String got = Totp.codeAt(secret, Totp.stepAt(t));
        boolean ok = got.equals(expect);
        System.out.printf("  %s  T=%-12d expected %s got %s%n", ok ? "PASS" : "FAIL", t, expect, got);
        if (!ok)
            fail++;
    }

    public static void main(String[] a) throws Exception {
        System.out.println("RFC 6238 Appendix B vectors (SHA-1, last six digits):");
        check(59L,          "287082");
        check(1111111109L,  "081804");
        check(1111111111L,  "050471");
        check(1234567890L,  "005924");
        check(2000000000L,  "279037");
        check(20000000000L, "353130");

        System.out.println();
        System.out.println("Replay refusal and window:");
        String s = Totp.newSecret();
        long now = 1700000000L;
        String code = Totp.codeAt(s, Totp.stepAt(now));

        Long step = Totp.verify(s, code, now, null);
        System.out.printf("  %s  a fresh code is accepted%n", step != null ? "PASS" : "FAIL");
        if (step == null) fail++;

        Long again = Totp.verify(s, code, now, step);
        System.out.printf("  %s  the same code is refused once its step is recorded%n", again == null ? "PASS" : "FAIL");
        if (again != null) fail++;

        // one step earlier still verifies, which is the clock-skew allowance
        String prev = Totp.codeAt(s, Totp.stepAt(now) - 1);
        System.out.printf("  %s  a code from the previous step is accepted%n",
                          Totp.verify(s, prev, now, null) != null ? "PASS" : "FAIL");
        if (Totp.verify(s, prev, now, null) == null) fail++;

        // two steps earlier is outside the window
        String old = Totp.codeAt(s, Totp.stepAt(now) - 3);
        System.out.printf("  %s  a code three steps old is refused%n",
                          Totp.verify(s, old, now, null) == null ? "PASS" : "FAIL");
        if (Totp.verify(s, old, now, null) != null) fail++;

        System.out.printf("  %s  a wrong code is refused%n",
                          Totp.verify(s, "000000", now, null) == null ? "PASS" : "FAIL");

        System.out.println();
        System.out.println(fail == 0 ? "ALL PASS" : fail + " FAILURES");
        System.exit(fail == 0 ? 0 : 1);
    }
}
