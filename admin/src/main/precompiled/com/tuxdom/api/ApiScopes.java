package com.tuxdom.api;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What an API credential may be permitted to do.
 * <br><br>
 * Version 2 plan section 32 asks for "scoped API credentials" and gives one
 * example: "Read computer inventory". This is that catalogue, and like
 * {@link com.tuxdom.auth.AdminRoles} and
 * {@link com.tuxdom.policy.SettingCatalog} it is code rather than data,
 * for the same reason: a permission an administrator can invent is a permission
 * nobody has reviewed.
 * <br><br>
 * <b>Every scope here is read-only, deliberately.</b>
 * <br><br>
 * A write scope would mean a long-lived bearer token, sitting in a script or a
 * CI system, that can create users or change policy. That is a more powerful
 * credential than any administrator password in this system -- passwords expire,
 * can require MFA, and belong to somebody who notices when they stop working. A
 * token in a configuration file has none of those properties.
 * <br><br>
 * The plan's own example is an export. Read scopes cover it. When a genuine
 * need for a write scope appears it should be added deliberately, one operation
 * at a time, with its own audit event -- not by shipping a general "write"
 * scope first and discovering later what it turned out to permit.
 */
public class ApiScopes {

    /** One thing a credential may be allowed to read. */
    public static class Scope {
        public final String name;
        public final String label;
        public final String help;

        Scope(String name, String label, String help) {
            this.name = name;
            this.label = label;
            this.help = help;
        }
    }

    private static final Map<String, Scope> SCOPES = new LinkedHashMap<>();

    private static void add(String name, String label, String help) {
        SCOPES.put(name, new Scope(name, label, help));
    }

    static {
        add("inventory:read", "Read computer inventory",
            "Hostnames, operating systems, hardware, disk usage, and compliance state.  "
          + "The plan's own example of what an API credential is for.");

        add("computers:read", "Read the list of computers",
            "Which computers are enrolled, and whether they are enabled.");

        add("users:read", "Read user and group names",
            "Login names, full names, and group membership.  Never passwords, never "
          + "password hashes, and never MFA secrets -- those are not readable through "
          + "this API at any scope.");

        add("audit:read", "Read the audit log",
            "Who did what, and when.  Useful for exporting into a wider log system.");
    }

    private ApiScopes() {
    }

    /**
     * Every scope, in the order to show them.
     *
     * @return the catalogue
     */
    public static List<Scope> all() {
        return Collections.unmodifiableList(new ArrayList<>(SCOPES.values()));
    }

    /**
     * Whether a scope exists.
     *
     * @param name the scope name
     * @return true when it is in the catalogue
     */
    public static boolean exists(String name) {
        return SCOPES.containsKey(name);
    }

    /**
     * Parse and validate a comma-separated scope list.
     *
     * @param csv the list as stored or supplied
     * @return the scopes, in catalogue order, with duplicates removed
     * @throws Exception when any scope is not in the catalogue
     */
    public static Set<String> parse(String csv) throws Exception {
        Set<String> out = new LinkedHashSet<>();
        if (csv == null)
            return out;
        for (String s : csv.split(",")) {
            String n = s.trim();
            if (n.isEmpty())
                continue;
            if (!exists(n))
                throw new Exception("\"" + n + "\" is not a permission this server offers.");
            out.add(n);
        }
        return out;
    }

    /**
     * Whether a stored scope list grants a particular scope.
     *
     * @param granted the stored comma-separated list
     * @param wanted  the scope being checked
     * @return true when it is granted
     */
    public static boolean grants(String granted, String wanted) {
        if (granted == null || wanted == null)
            return false;
        for (String s : granted.split(",")) {
            if (s.trim().equals(wanted))
                return true;
        }
        return false;
    }

    /** Every scope name, for building a "grant everything readable" credential. */
    public static Set<String> allNames() {
        return Collections.unmodifiableSet(new LinkedHashSet<>(Arrays.asList(
            SCOPES.keySet().toArray(new String[0]))));
    }
}
