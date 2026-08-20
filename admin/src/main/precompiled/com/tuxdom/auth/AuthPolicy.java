package com.tuxdom.auth;

import com.tuxdom.Settings;
import org.kissweb.database.Connection;
import org.kissweb.database.Record;

/**
 * How somebody is allowed to prove who they are.
 * <br><br>
 * Version 2 plan section 5.1:
 * <pre>
 *     Authentication policy:
 *         (x) Password allowed
 *         ( ) Password + MFA required
 *         ( ) Passkey preferred
 *         ( ) Passkey required
 * </pre>
 * with the note that it must also be applicable to groups -- "Administrators:
 * passkey or password + MFA required. Employees: password allowed."
 * <br><br>
 * <b>The strictest applicable policy wins.</b> Somebody in two groups, one
 * requiring a passkey and one allowing a password, is required to use a
 * passkey. The alternative -- the most permissive winning -- would mean adding
 * anybody to any ordinary group silently weakens their sign-in, which is the
 * opposite of what an administrator adding somebody to a group expects.
 * <br><br>
 * <b>PASSKEY_REQUIRED can lock people out, and does so deliberately.</b> It
 * refuses a password sign-in outright. That is the point of the setting; the
 * protection against locking out the whole organization is that it is refused
 * at the moment it is set for anybody with no passkey registered, not that it
 * quietly fails open later.
 */
public class AuthPolicy {

    private AuthPolicy() {
    }

    /** A password on its own is enough (subject to the MFA policy). */
    public static final String PASSWORD = "PASSWORD";

    /** A password plus a second factor, whatever the MFA settings say. */
    public static final String PASSWORD_MFA = "PASSWORD_MFA";

    /** A passkey is offered first, but a password still works. */
    public static final String PASSKEY_PREFERRED = "PASSKEY_PREFERRED";

    /** Only a passkey. A password sign-in is refused. */
    public static final String PASSKEY_REQUIRED = "PASSKEY_REQUIRED";

    /** The setting holding the server-wide default. */
    public static final String SETTING = "authentication_policy";

    /** Strictest last, so a higher index wins. */
    private static final String[] ORDER = { PASSWORD, PASSKEY_PREFERRED, PASSWORD_MFA, PASSKEY_REQUIRED };

    /**
     * Is this a policy name this server knows?
     *
     * @param p the name
     * @return true when valid
     */
    public static boolean valid(String p) {
        for (String s : ORDER) {
            if (s.equals(p))
                return true;
        }
        return false;
    }

    private static int rank(String p) {
        for (int i = 0; i < ORDER.length; i++) {
            if (ORDER[i].equals(p))
                return i;
        }
        return 0;
    }

    /**
     * The policy that applies to one person: the strictest of the server-wide
     * default and every group they belong to.
     *
     * @param db     the database connection
     * @param userId the user
     * @return one of the constants above
     * @throws Exception on database error
     */
    public static String effective(Connection db, int userId) throws Exception {
        String best = Settings.get(db, SETTING);
        if (!valid(best))
            best = PASSWORD;

        for (Record r : db.fetchAll("select p.policy"
                                  + "  from group_auth_policy p"
                                  + "  join user_group ug on ug.group_id = p.group_id"
                                  + " where ug.user_id = ?", userId)) {
            String p = r.getString("policy");
            if (valid(p) && rank(p) > rank(best))
                best = p;
        }
        return best;
    }

    /**
     * Does this policy forbid signing in with a password?
     *
     * @param policy the effective policy
     * @return true when only a passkey will do
     */
    public static boolean passwordRefused(String policy) {
        return PASSKEY_REQUIRED.equals(policy);
    }

    /**
     * Does this policy demand a second factor regardless of the MFA settings?
     *
     * @param policy the effective policy
     * @return true when a second factor is required
     */
    public static boolean demandsSecondFactor(String policy) {
        return PASSWORD_MFA.equals(policy);
    }

    /**
     * Has this person got a passkey they could actually use?
     *
     * @param db     the database connection
     * @param userId the user
     * @return true when at least one is registered
     * @throws Exception on database error
     */
    public static boolean hasPasskey(Connection db, int userId) throws Exception {
        return db.fetchOne("select passkey_id from passkey where user_id = ?", userId) != null;
    }
}
