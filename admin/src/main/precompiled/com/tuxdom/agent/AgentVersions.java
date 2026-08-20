package com.tuxdom.agent;

/**
 * Which agent versions this server supports, stated once.
 * <br><br>
 * Version 2 plan section 27: "Define explicit compatibility rules", with the
 * worked example
 * <pre>
 *   Server 2.x supports:
 *       Agent 1.latest
 *       Agent 2.x
 * </pre>
 * and the requirement that "a server upgrade should not require all clients to
 * upgrade immediately".
 * <br><br>
 * <b>The rule is code, in one file, rather than configuration.</b> Compatibility
 * is a property of what this server's code actually does -- which fields it
 * sends, which endpoints it answers -- so it belongs with the code and moves
 * when the code moves. A configurable compatibility range is an invitation to
 * widen it when an upgrade is inconvenient, which is precisely when the range
 * is protecting something.
 * <br><br>
 * <b>Three lines, not two.</b> An agent is supported, or approaching
 * unsupported, or unsupported. The middle one exists because section 27 asks
 * the console to "clearly identify agents approaching unsupported versions",
 * and an administrator who first hears about an incompatibility on the day it
 * takes effect has been given a fault, not a warning.
 */
public class AgentVersions {

    /** Agents older than this are refused: this server no longer speaks their protocol. */
    public static final String MINIMUM_SUPPORTED = "0.1.0";

    /**
     * Agents at or below this still work, but are on notice.
     * <br><br>
     * <b>Below MINIMUM_SUPPORTED, not equal to it.</b> Setting the two the same
     * seemed like honest caution and was the opposite: with one released
     * version, every agent in existence matched, so the dashboard reported
     * "44 computers are running an agent approaching the end of support" --
     * permanently, about a fleet that was entirely up to date, with no action
     * that could ever clear it.
     * <br><br>
     * That is precisely the constant informational notification section 34
     * forbids, and it is worth more than a warning: an alert that is always on
     * is training to ignore the alert next to it. With a single supported
     * version, nothing is approaching the end of its support, and the truthful
     * answer is an empty list.
     */
    public static final String APPROACHING_UNSUPPORTED = "0.0.9";

    /** The newest agent this server knows how to talk to. */
    public static final String NEWEST_KNOWN = "0.2.0";

    /** Where an agent's version stands with this server. */
    public enum Support {
        /** Fully supported. */
        SUPPORTED,
        /** Works today; will stop being supported. */
        APPROACHING,
        /** Older than this server supports. */
        UNSUPPORTED,
        /** Newer than this server knows about. */
        NEWER_THAN_SERVER,
        /** The agent has not said. */
        UNKNOWN
    }

    private AgentVersions() {
    }

    /**
     * Where one agent version stands.
     *
     * @param version the agent's reported version, or null
     * @return its support state
     */
    public static Support supportFor(String version) {
        if (version == null || version.trim().isEmpty())
            return Support.UNKNOWN;
        if (compare(version, MINIMUM_SUPPORTED) < 0)
            return Support.UNSUPPORTED;
        if (compare(version, NEWEST_KNOWN) > 0)
            return Support.NEWER_THAN_SERVER;
        if (compare(version, APPROACHING_UNSUPPORTED) <= 0)
            return Support.APPROACHING;
        return Support.SUPPORTED;
    }

    /**
     * A sentence an administrator can act on.
     *
     * @param version the agent's reported version
     * @return the explanation, or null when nothing needs saying
     */
    public static String sentenceFor(String version) {
        switch (supportFor(version)) {
            case UNSUPPORTED:
                return "Agent " + version + " is older than this server supports ("
                     + MINIMUM_SUPPORTED + " and above).  Central logins on this computer "
                     + "may stop working.";
            case APPROACHING:
                return "Agent " + version + " still works, but is approaching the end of "
                     + "what this server supports.  Plan an upgrade.";
            case NEWER_THAN_SERVER:
                return "Agent " + version + " is newer than this server ("
                     + NEWEST_KNOWN + ").  Upgrade the server before relying on new features.";
            case UNKNOWN:
                return "This computer has not reported an agent version.";
            default:
                return null;
        }
    }

    /**
     * Compare two dotted versions numerically.
     * <br><br>
     * Written out because "0.10.0" sorts before "0.9.0" as text, which would
     * report every up-to-date agent as outdated the first time a component
     * reached double digits.
     *
     * @param a first version
     * @param b second version
     * @return negative, zero, or positive
     */
    public static int compare(String a, String b) {
        String[] as = split(a);
        String[] bs = split(b);
        int n = Math.max(as.length, bs.length);
        for (int i = 0; i < n; i++) {
            int ai = i < as.length ? leadingInt(as[i]) : 0;
            int bi = i < bs.length ? leadingInt(bs[i]) : 0;
            if (ai != bi)
                return ai < bi ? -1 : 1;
        }
        return 0;
    }

    private static String[] split(String v) {
        return v == null ? new String[0] : v.trim().split("[.\\-+~]");
    }

    private static int leadingInt(String s) {
        int v = 0;
        for (int i = 0; i < s.length(); i++) {
            int d = Character.digit(s.charAt(i), 10);
            if (d < 0)
                break;
            v = v * 10 + d;
        }
        return v;
    }
}
