package com.tuxdom.policy;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Every setting a policy may contain.
 * <br><br>
 * Version 2 plan section 11 is emphatic: policies "must <b>not</b> become a
 * general-purpose configuration language", and should be "composed from a fixed
 * catalog of supported settings". This file is that catalogue, and it is code
 * rather than data for the same reason {@link com.tuxdom.auth.AdminRoles}
 * is: a catalogue an administrator can extend is a configuration language with
 * extra steps, and the answer to "what can policy control" should be readable
 * in one file rather than assembled from rows.
 * <br><br>
 * Section 12 lists far more than this. Starting small is deliberate -- the
 * plan's own Phase 5 says "begin with only a few settings" -- because every
 * setting here is a promise that some agent, on some distribution, will apply
 * it correctly and report whether it worked. A setting the console offers and
 * no agent enforces is worse than one that does not exist: it tells an
 * administrator their fleet is configured when it is not.
 */
public class SettingCatalog {

    /** How a value is entered and validated. */
    public enum Kind { BOOLEAN, MINUTES, TEXT }

    /** One catalogue entry. */
    public static class Entry {
        public final String key;
        public final String label;
        public final String category;
        public final Kind kind;
        public final String defaultValue;
        public final String help;
        /** Whether an agent applies it today.  See the class comment. */
        public final boolean enforced;

        Entry(String key, String label, String category, Kind kind,
              String defaultValue, boolean enforced, String help) {
            this.key = key;
            this.label = label;
            this.category = category;
            this.kind = kind;
            this.defaultValue = defaultValue;
            this.enforced = enforced;
            this.help = help;
        }
    }

    private static final Map<String, Entry> CATALOG = new LinkedHashMap<>();

    private static void add(String key, String label, String category, Kind kind,
                            String dflt, boolean enforced, String help) {
        CATALOG.put(key, new Entry(key, label, category, kind, dflt, enforced, help));
    }

    static {
        //  Security.  Section 12's first category, and the one worth having first.
        add("screenLockMinutes", "Lock the screen after (minutes)", "Security",
            Kind.MINUTES, "15", true,
            "How long a computer may sit idle before it locks.  0 means never, which is "
          + "a decision rather than an oversight and is recorded as one.");

        add("automaticSecurityUpdates", "Install security updates automatically", "Security",
            Kind.BOOLEAN, "true", true,
            "Applies security updates without waiting for somebody to log in and run them.");

        add("sshRootLogin", "Allow root to log in over SSH", "Security",
            Kind.BOOLEAN, "false", true,
            "Off is the ordinary answer.  Administrators log in as themselves and use sudo, "
          + "which is the difference between an audit trail and none.  "
          + "BUT CHECK HOW YOU REACH THESE MACHINES FIRST: if you administer them by "
          + "logging in as root over SSH, turning this off takes that away on every "
          + "computer the policy reaches, at once, and the way back in is the console of "
          + "each machine.  Set up your own account with sudo before you set this.");

        add("sshPasswordAuthentication", "Allow passwords for SSH", "Security",
            Kind.BOOLEAN, "true", true,
            "Turning this off means only registered keys can be used.  Do not turn it off "
          + "until people have registered keys, or nobody will be able to reach the machine.");

        add("firewallEnabled", "Firewall enabled", "Security",
            Kind.BOOLEAN, "true", false,
            "Not yet applied by the agent.");

        //  System.
        add("timezone", "Timezone", "System", Kind.TEXT, "", false,
            "Not yet applied by the agent.");

        add("ntpEnabled", "Keep the clock synchronised", "System", Kind.BOOLEAN, "true", false,
            "Not yet applied by the agent.  Worth setting anyway: a computer whose clock "
          + "drifts more than a minute cannot authenticate against this server at all.");
    }

    private SettingCatalog() {
    }

    /**
     * Every setting, in the order they should be shown.
     *
     * @return the catalogue
     */
    public static List<Entry> all() {
        return Collections.unmodifiableList(new ArrayList<>(CATALOG.values()));
    }

    /**
     * One setting.
     *
     * @param key the setting key
     * @return the entry, or null when the key is not in the catalogue
     */
    public static Entry get(String key) {
        return CATALOG.get(key);
    }

    /**
     * Check a value against its setting.
     *
     * @param key   the setting
     * @param value the proposed value
     * @return the problem in words, or null when the value is acceptable
     */
    public static String check(String key, String value) {
        Entry e = CATALOG.get(key);
        if (e == null)
            return "\"" + key + "\" is not a setting this server knows about.";
        if (value == null)
            return "A value is required.";

        switch (e.kind) {
            case BOOLEAN:
                if (!"true".equals(value) && !"false".equals(value))
                    return "That setting is either true or false.";
                return null;
            case MINUTES:
                try {
                    long n = Long.parseLong(value);
                    if (n < 0)
                        return "Minutes cannot be negative.";
                    if (n > 24 * 60)
                        return "More than a day is the same as never; use 0 for never.";
                    return null;
                } catch (NumberFormatException ex) {
                    return "\"" + value + "\" is not a number of minutes.";
                }
            default:
                if (value.length() > 200)
                    return "That is too long.";
                return null;
        }
    }
}
