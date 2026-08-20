package com.tuxdom.auth;

import org.kissweb.database.Connection;
import org.kissweb.database.Record;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * What each administrator role may do.
 * <br><br>
 * Version 2 plan section 30 defines four roles and then says: "do not create a
 * general permission editor in Version 2 -- predefined roles are easier to
 * understand and safer." So the roles are rows in a table and <b>this file is
 * what they mean</b>. Nobody can compose a role nobody understands, and the
 * complete answer to "who can do what" is the table below rather than a query.
 * <br><br>
 * The capability names are a closed vocabulary for the same reason the access
 * permissions in Version 1 are: a fixed set can be read and checked, and a set
 * that grows on demand becomes a framework for describing every possible
 * permission, which is the thing the product plan warns against twice.
 */
public class AdminRoles {

    private AdminRoles() {
    }

    // --------------------------------------------------------------- roles

    public static final String SYSTEM_ADMINISTRATOR   = "SYSTEM_ADMINISTRATOR";
    public static final String USER_ADMINISTRATOR     = "USER_ADMINISTRATOR";
    public static final String COMPUTER_ADMINISTRATOR = "COMPUTER_ADMINISTRATOR";
    public static final String AUDITOR                = "AUDITOR";

    // ---------------------------------------------------------- capabilities

    /** See people, computers, access rules and the audit log. */
    public static final String VIEW = "VIEW";
    /** Create, modify, enable and disable people. */
    public static final String MANAGE_USERS = "MANAGE_USERS";
    /** Create and modify groups and their membership. */
    public static final String MANAGE_GROUPS = "MANAGE_GROUPS";
    /** Reset a password, or remove someone's second factor. */
    public static final String RESET_AUTH = "RESET_AUTH";
    /** Enroll, disable and remove computers, and manage computer groups. */
    public static final String MANAGE_COMPUTERS = "MANAGE_COMPUTERS";
    /** Create and delete access rules. */
    public static final String MANAGE_ACCESS = "MANAGE_ACCESS";
    /** Change server settings. */
    public static final String MANAGE_SETTINGS = "MANAGE_SETTINGS";
    /**
     * Change an account that is itself an administrator, or change who holds
     * which role.
     * <br><br>
     * Separate from {@link #MANAGE_USERS} because section 30 says a User
     * Administrator "cannot modify system administrators" -- without this,
     * anyone who could create a user could promote themselves and the roles
     * would be decorative.
     */
    public static final String MANAGE_ADMINS = "MANAGE_ADMINS";

    private static final Set<String> ALL = new HashSet<>(Arrays.asList(
        VIEW, MANAGE_USERS, MANAGE_GROUPS, RESET_AUTH,
        MANAGE_COMPUTERS, MANAGE_ACCESS, MANAGE_SETTINGS, MANAGE_ADMINS));

    /**
     * The whole authorization model, in one place.
     *
     * @param role the role code
     * @return what that role may do
     */
    private static Set<String> capabilitiesOf(String role) {
        if (SYSTEM_ADMINISTRATOR.equals(role))
            return ALL;
        if (USER_ADMINISTRATOR.equals(role))
            return new HashSet<>(Arrays.asList(VIEW, MANAGE_USERS, MANAGE_GROUPS, RESET_AUTH));
        if (COMPUTER_ADMINISTRATOR.equals(role))
            return new HashSet<>(Arrays.asList(VIEW, MANAGE_COMPUTERS, MANAGE_ACCESS));
        if (AUDITOR.equals(role))
            return Collections.singleton(VIEW);
        return Collections.emptySet();
    }

    /**
     * The roles held by a user.
     *
     * @param db     the database connection
     * @param userId the user
     * @return their role codes, possibly empty
     * @throws Exception on database error
     */
    public static List<String> rolesOf(Connection db, int userId) throws Exception {
        List<String> out = new java.util.ArrayList<>();
        for (Record r : db.fetchAll("select r.code from admin_role_assignment a"
                                  + " join admin_role r on r.admin_role_id = a.admin_role_id"
                                  + " where a.user_id = ?", userId))
            out.add(r.getString("code"));
        return out;
    }

    /**
     * Whether a user may do something.
     *
     * @param db         the database connection
     * @param userId     the user
     * @param capability one of the constants on this class
     * @return true when any role they hold grants it
     * @throws Exception on database error
     */
    public static boolean can(Connection db, int userId, String capability) throws Exception {
        for (String role : rolesOf(db, userId)) {
            if (capabilitiesOf(role).contains(capability))
                return true;
        }
        return false;
    }

    /**
     * Refuse unless the user may do something.
     * <br><br>
     * Throwing rather than returning false is deliberate: a caller that forgets
     * to check the return value of a permission test has written a security
     * bug that looks like ordinary code. An exception cannot be ignored by
     * accident.
     *
     * @param db         the database connection
     * @param userId     the user
     * @param capability one of the constants on this class
     * @throws Exception when the user may not, or on database error
     */
    public static void require(Connection db, int userId, String capability) throws Exception {
        if (!can(db, userId, capability))
            throw new Exception("Your administrator role does not allow that.  "
                              + describeNeeded(capability));
    }

    /**
     * Refuse unless the user may change this particular account.
     * <br><br>
     * Section 30: a User Administrator may create and disable people but may
     * not modify system administrators. That is a rule about the *target*, not
     * only about the actor, so it cannot be expressed as a capability alone.
     *
     * @param db       the database connection
     * @param actorId  who is asking
     * @param targetId whose account is being changed
     * @throws Exception when the actor may not, or on database error
     */
    public static void requireMayModifyUser(Connection db, int actorId, int targetId) throws Exception {
        require(db, actorId, MANAGE_USERS);
        if (actorId == targetId)
            return;
        Record t = db.fetchOne("select is_admin from sd_user where user_id = ?", targetId);
        boolean targetIsAdmin = t != null && Boolean.TRUE.equals(t.getBoolean("is_admin"));
        if (targetIsAdmin && !can(db, actorId, MANAGE_ADMINS)) {
            throw new Exception("That account is an administrator, and changing an "
                              + "administrator needs the System Administrator role.");
        }
    }

    private static String describeNeeded(String capability) {
        if (MANAGE_SETTINGS.equals(capability))
            return "Changing server settings needs the System Administrator role.";
        if (MANAGE_ADMINS.equals(capability))
            return "Changing administrators needs the System Administrator role.";
        if (MANAGE_USERS.equals(capability) || MANAGE_GROUPS.equals(capability) || RESET_AUTH.equals(capability))
            return "This needs the User Administrator or System Administrator role.";
        if (MANAGE_COMPUTERS.equals(capability) || MANAGE_ACCESS.equals(capability))
            return "This needs the Computer Administrator or System Administrator role.";
        return "";
    }
}
