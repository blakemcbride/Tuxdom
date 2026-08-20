package com.tuxdom;

import org.kissweb.restServer.MainServlet;

/**
 * Typed access to {@code application.ini} values.
 * <br><br>
 * {@link MainServlet#getEnvironment} returns {@code Object}, so every caller
 * would otherwise repeat the same cast and the same null and blank handling.
 * Centralizing it here also gives one place to treat a blank value as absent,
 * which matters because a key present but empty is a common way to configure
 * "unset" and must not be mistaken for a real value.
 */
public class Config {

    public static final String AGENT_CLOCK_SKEW    = "AgentClockSkewSeconds";
    public static final String ENROLL_CODE_TTL     = "EnrollmentCodeTtlSeconds";
    public static final String POLICY_SIGNING_KEY  = "PolicySigningKeyFile";
    public static final String TLS_CERTIFICATE     = "TlsCertificateFile";
    public static final String ALLOW_INSECURE_JOIN = "AllowInsecureEnrollment";

    private Config() {
    }

    /**
     * Read a configuration value.
     *
     * @param key the application.ini key
     * @return the value, or null when absent or blank
     */
    public static String get(String key) {
        Object o = MainServlet.getEnvironment(key);
        if (o == null)
            return null;
        String s = o.toString().trim();
        return s.isEmpty() ? null : s;
    }

    /**
     * Read a configuration value with a fallback.
     *
     * @param key  the application.ini key
     * @param dflt the value to use when the key is absent or blank
     * @return the value or the fallback
     */
    public static String get(String key, String dflt) {
        String s = get(key);
        return s == null ? dflt : s;
    }

    /**
     * Read a numeric configuration value.
     *
     * @param key  the application.ini key
     * @param dflt the value to use when the key is absent, blank, or unparsable
     * @return the value or the fallback
     */
    public static long getLong(String key, long dflt) {
        String s = get(key);
        if (s == null)
            return dflt;
        try {
            return Long.parseLong(s);
        } catch (NumberFormatException e) {
            return dflt;
        }
    }

    /**
     * Read a boolean configuration value.
     * <br><br>
     * Only the exact word "true" enables something.  Anything else is false, so
     * a typo in a security-relevant flag fails closed rather than open.
     *
     * @param key the application.ini key
     * @return true when the value is "true", ignoring case
     */
    public static boolean getBoolean(String key) {
        String s = get(key);
        return s != null && "true".equalsIgnoreCase(s);
    }
}
