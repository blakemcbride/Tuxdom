package com.tuxdom;

import org.kissweb.database.Connection;
import org.kissweb.database.Record;

/**
 * Typed access to the {@code system_setting} table.
 * <br><br>
 * These are internal values decided at installation time -- not user
 * preferences.  Nothing here is editable through the administration console.
 * In particular the POSIX id base is immutable once any user exists; changing
 * it would silently re-map every file on every managed computer.
 */
public class Settings {

    public static final String SCHEMA_VERSION     = "schema_version";
    public static final String POSIX_UID_BASE     = "posix_uid_base";
    public static final String POSIX_UID_RANGE    = "posix_uid_range";
    public static final String POSIX_UID_NEXT     = "posix_uid_next";
    public static final String POSIX_GID_BASE     = "posix_gid_base";
    public static final String POSIX_GID_RANGE    = "posix_gid_range";
    public static final String POSIX_GID_NEXT     = "posix_gid_next";
    public static final String POLICY_VERSION     = "policy_version";
    public static final String OFFLINE_CACHE_DAYS = "offline_cache_days";

    /**
     * How long a computer may go without checking in before the console calls
     * it out.  Held here rather than as a constant in the dashboard because it
     * is a judgement about this organization -- a fleet of laptops that travel
     * is not a rack of servers -- and section 11 asks for it to be adjustable
     * without shell access.
     */
    public static final String STALE_COMPUTER_DAYS = "stale_computer_days";

    /**
     * Who must present a second factor to sign in to the console.
     * <br><br>
     * One of {@code OPTIONAL}, {@code ADMINISTRATORS}, {@code EVERYONE} -- the
     * three choices Version 2 plan section 29 puts on one screen. It is a
     * closed vocabulary rather than a set of independent switches because an
     * administrator has to be able to read the organization's authentication
     * requirement in one line and be right about it.
     * <br><br>
     * <b>This governs the console, not workstation login.</b> A time-based code
     * cannot be checked by a laptop that cannot reach the server, and checking
     * it locally would mean shipping the shared secret to every machine a person
     * might use -- which would make a stolen laptop worse, not better. Requiring
     * MFA here therefore never prevents anyone logging in to the computer in
     * front of them, which is the safety rule the whole product is built on.
     */
    public static final String MFA_REQUIREMENT = "mfa_requirement";

    /**
     * Fewest characters a password may have.
     * <br><br>
     * See {@link com.tuxdom.auth.PasswordPolicy} for why length is the
     * only rule and there are no composition requirements.
     */
    public static final String PASSWORD_MIN_LENGTH = "password_min_length";

    /** Values {@link #MFA_REQUIREMENT} may take. */
    public static final String MFA_OPTIONAL       = "OPTIONAL";
    public static final String MFA_ADMINISTRATORS = "ADMINISTRATORS";
    public static final String MFA_EVERYONE       = "EVERYONE";

    /**
     * Whether a second factor is required when signing in to an application
     * through single sign-on, as opposed to signing in to this console.
     * <br><br>
     * Section 4 lists it as its own choice, and it is genuinely separate: the
     * console is reached by administrators from the office, while the single
     * sign-on form is reachable by anyone who knows a client id, which in many
     * deployments means the open internet.
     */
    public static final String MFA_REQUIRE_SSO = "mfa_require_sso";

    /**
     * The Kerberos realm this server runs, once one has been created.
     * <br><br>
     * Set only by creating the realm, never edited: the name is baked into
     * every principal and every keytab the moment the database exists, so
     * changing this string would not rename anything -- it would only make the
     * server disagree with its own KDC.
     */
    public static final String KERBEROS_REALM = "kerberos_realm";

    /** The host name computers reach the KDC at. */
    public static final String KERBEROS_KDC_HOST = "kerberos_kdc_host";

    /**
     * The top of systemd's documented "unused" UID region, above the container
     * range.  Anything at or beyond 2147352576 collides with systemd's foreign
     * UID range, so allocation must never reach it.
     */
    public static final long POSIX_ID_CEILING = 2147352575L;

    private Settings() {
    }

    /**
     * Read a setting.
     *
     * @param db  the database connection
     * @param key the setting name
     * @return the value, or null when the key is absent
     * @throws Exception on database error
     */
    public static String get(Connection db, String key) throws Exception {
        Record rec = db.fetchOne("select setting_value from system_setting where setting_key = ?", key);
        if (rec == null)
            return null;
        return rec.getString("setting_value");
    }

    /**
     * Read a numeric setting.
     *
     * @param db  the database connection
     * @param key the setting name
     * @param dflt value returned when the key is absent or unparsable
     * @return the value
     * @throws Exception on database error
     */
    public static long getLong(Connection db, String key, long dflt) throws Exception {
        String s = get(db, key);
        if (s == null)
            return dflt;
        try {
            return Long.parseLong(s.trim());
        } catch (NumberFormatException e) {
            return dflt;
        }
    }

    /**
     * Read a yes/no setting.
     * <br><br>
     * Anything other than a recognised true value reads as false, including a
     * missing key and a value somebody typed by hand. A policy switch that
     * failed open on a typo would be the wrong way round: "mfa_require_sso =
     * ture" must not quietly mean "no second factor required".
     *
     * @param db   the database connection
     * @param key  the setting name
     * @param dflt value returned when the key is absent
     * @return the value
     * @throws Exception on database error
     */
    public static boolean getBoolean(Connection db, String key, boolean dflt) throws Exception {
        String s = get(db, key);
        if (s == null)
            return dflt;
        String t = s.trim();
        return "true".equalsIgnoreCase(t) || "yes".equalsIgnoreCase(t) || "1".equals(t);
    }

    /**
     * Create or replace a setting.
     *
     * @param db    the database connection
     * @param key   the setting name
     * @param value the new value
     * @throws Exception on database error
     */
    public static void put(Connection db, String key, String value) throws Exception {
        Record rec = db.fetchOne("select * from system_setting where setting_key = ?", key);
        if (rec == null) {
            rec = db.newRecord("system_setting");
            rec.set("setting_key", key);
            rec.set("setting_value", value);
            rec.addRecord();
        } else {
            rec.set("setting_value", value);
            rec.setDateTime("modified", new java.util.Date());
            rec.update();
        }
    }

    /**
     * Increment the global policy version and return the new value.
     * <br><br>
     * Every change that could alter what any agent should see -- user enable or
     * disable, group membership, access rules, computer group membership --
     * must call this.  Agents compare their cached version against the one
     * returned at check-in and refetch when it differs, so a caller that
     * forgets this leaves managed computers running stale policy.
     *
     * @param db the database connection
     * @return the new policy version
     * @throws Exception on database error
     */
    public static long bumpPolicyVersion(Connection db) throws Exception {
        long v = getLong(db, POLICY_VERSION, 1) + 1;
        put(db, POLICY_VERSION, Long.toString(v));
        return v;
    }
}
