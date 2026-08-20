package com.tuxdom;

import com.tuxdom.audit.Audit;
import com.tuxdom.auth.Kerberos;
import com.tuxdom.auth.PasswordCredential;
import org.kissweb.database.Connection;
import org.kissweb.database.Record;

/**
 * Creating and changing users and groups.
 * <br><br>
 * Every mutation here bumps the policy version.  That is the whole reason this
 * logic lives in one place rather than being written inline in each service: a
 * caller that changes a user but forgets to bump the version leaves every
 * managed computer running stale policy, and the symptom appears minutes later
 * on a different machine, which is close to impossible to diagnose from the
 * report "disabling the user did not work".
 */
public class Directory {

    private static final org.apache.logging.log4j.Logger logger =
        org.apache.logging.log4j.LogManager.getLogger(Directory.class);

    private Directory() {
    }

    /**
     * Create a user together with the private group that will be its primary
     * group, matching the Fedora convention.
     * <br><br>
     * A private group per user keeps default home-directory permissions sane
     * without inventing a shared primary group that every central user would
     * belong to -- which would make every user's files group-readable by every
     * other user by default.
     *
     * @param db          the database connection
     * @param username    the POSIX login name
     * @param displayName the human-readable name
     * @param email       the email address, or null
     * @param password    the initial password, or null to create with no usable credential
     * @param isAdmin     whether this user may use the administration console
     * @param actor       who is making the change, for the audit trail
     * @return the new user's id
     * @throws Exception when the username is taken or malformed, or on database error
     */
    public static Integer createUser(Connection db, String username, String displayName, String email,
                                     String password, boolean isAdmin, String actor) throws Exception {
        String name = username == null ? "" : username.trim().toLowerCase();
        if (!name.matches("^[a-z_][a-z0-9_-]*$"))
            throw new Exception("\"" + username + "\" is not a valid login name.  Use lower-case letters, "
                                + "digits, underscore, and hyphen, starting with a letter or underscore.");
        if (name.length() > 32)
            throw new Exception("Login names must be 32 characters or fewer.");
        if (db.fetchOne("select user_id from sd_user where username = ?", name) != null)
            throw new Exception("There is already a user named \"" + name + "\".");
        if (db.fetchOne("select group_id from sd_group where name = ?", name) != null)
            throw new Exception("There is already a group named \"" + name + "\", so that login name cannot be used.");

        long uid = PosixIds.nextUid(db);
        long gid = PosixIds.nextGid(db);

        Record g = db.newRecord("sd_group");
        g.set("name", name);
        g.set("description", "Private group for " + name);
        g.set("posix_gid", gid);
        g.set("is_private", true);
        g.addRecord();

        Record u = db.newRecord("sd_user");
        u.set("username", name);
        u.set("display_name", displayName == null || displayName.isBlank() ? name : displayName.trim());
        u.set("email", email);
        u.set("posix_uid", uid);
        u.set("posix_gid", gid);
        u.set("is_admin", isAdmin);
        u.addRecord();

        Record saved = db.fetchOne("select user_id from sd_user where username = ?", name);
        Integer userId = saved.getInt("user_id");

        if (password != null && !password.isEmpty())
            setPassword(db, userId, password, actor);

        Settings.bumpPolicyVersion(db);
        Audit.admin(db, Audit.USER_CREATED, actor, "USER", name,
                    "uid " + uid + ", gid " + gid + (isAdmin ? ", administrator" : ""));
        return userId;
    }

    /**
     * Set or replace a user's password.
     *
     * @param db       the database connection
     * @param userId   the user
     * @param password the new plaintext password
     * @param actor    who is making the change
     * @throws Exception on database error
     */
    public static void setPassword(Connection db, Integer userId, String password, String actor) throws Exception {
        if (password == null || password.length() < 8)
            throw new Exception("Passwords must be at least 8 characters.");

        Record cred = db.fetchOne("select * from credential where user_id = ?", userId);
        if (cred == null) {
            cred = db.newRecord("credential");
            cred.set("user_id", userId);
            cred.set("algorithm", PasswordCredential.ALGORITHM);
            cred.set("hash", PasswordCredential.hash(password));
            cred.addRecord();
        } else {
            cred.set("algorithm", PasswordCredential.ALGORITHM);
            cred.set("hash", PasswordCredential.hash(password));
            cred.setDateTime("updated", new java.util.Date());
            cred.update();
        }

        Record u = db.fetchOne("select username from sd_user where user_id = ?", userId);
        String username = u == null ? String.valueOf(userId) : u.getString("username");

        //  One password, written to both stores in the same operation.
        //
        //  This single call is what makes Kerberos maintainable here.  The
        //  classic failure is two password databases drifting apart until
        //  nobody can say which is authoritative and half the fleet
        //  authenticates and half does not.  There is no synchronisation job
        //  below, and no reconciliation to run nightly, because there is
        //  nothing to reconcile: the moment a password is set, it is set in
        //  both places or the change is reported.
        //
        //  Deliberately NOT fatal.  A KDC that is down must not stop an
        //  administrator resetting somebody's password -- the password is the
        //  thing they need to be able to fix at three in the morning, and
        //  Kerberos is the part that can wait.  The mismatch is logged and is a
        //  compliance finding, which is the honest shape: the change happened,
        //  and one of its consequences did not.
        String realm = Kerberos.realm(db);
        if (realm != null) {
            Kerberos.Result kr = Kerberos.setUserPassword(username, realm, password);
            if (kr.ok) {
                //  A real password now, so this person is no longer waiting.
                db.execute("update sd_user set kerberos_pending = false where user_id = ?", userId);
            }
            if (!kr.ok) {
                logger.error("could not set the Kerberos password for {}: {}", username, kr.error);
                Audit.admin(db, Audit.CREDENTIAL_RESET, actor, "USER", username,
                            "the central password was changed but the Kerberos realm could not be"
                          + " updated; this person cannot use Kerberos until it is set again");
            }
        }

        Audit.admin(db, Audit.CREDENTIAL_RESET, actor, "USER", username, null);
    }

    /**
     * Enable or disable a user.
     * <br><br>
     * Disabling takes effect for new online logins as soon as the next
     * authentication request reaches the server, and for cached offline logins
     * when the affected computer next reconnects.  That gap is inherent to
     * offline login and is documented in the threat model rather than papered
     * over.
     *
     * @param db      the database connection
     * @param userId  the user
     * @param enabled the new state
     * @param actor   who is making the change
     * @throws Exception on database error
     */
    public static void setEnabled(Connection db, Integer userId, boolean enabled, String actor) throws Exception {
        Record u = db.fetchOne("select * from sd_user where user_id = ?", userId);
        if (u == null)
            throw new Exception("No such user.");
        u.set("enabled", enabled);
        u.setDateTime("modified", new java.util.Date());
        u.update();

        //  The realm must follow, and this is the half that was missing.
        //
        //  Disabling an account stopped console and agent authentication and
        //  left the Kerberos principal issuing tickets -- so somebody who had
        //  left went on holding a working credential for every Kerberos
        //  service. The whole point of the disable button is that one action is
        //  enough.
        //
        //  Not fatal when the KDC is unreachable, for the same reason a password
        //  change is not: an administrator disabling a leaver at three in the
        //  morning must not be blocked by a service being down. But it is
        //  audited as an incomplete action, because "we disabled them" and "they
        //  still hold Kerberos credentials" must not look the same afterwards.
        String realm = Kerberos.realm(db);
        if (realm != null) {
            Kerberos.Result kr = Kerberos.setUserLocked(u.getString("username"), realm, !enabled);
            if (!kr.ok) {
                logger.error("could not {} the Kerberos principal for {}: {}",
                             enabled ? "unlock" : "lock", u.getString("username"), kr.error);
                Audit.admin(db, enabled ? Audit.USER_ENABLED : Audit.USER_DISABLED, actor,
                            "USER", u.getString("username"),
                            "the account was changed but the Kerberos realm could not be updated;"
                          + " this person's Kerberos credentials are NOT in the state you asked for");
            }
        }

        Settings.bumpPolicyVersion(db);
        Audit.admin(db, enabled ? Audit.USER_ENABLED : Audit.USER_DISABLED, actor,
                    "USER", u.getString("username"), null);
    }

    /**
     * Create a shared group.
     *
     * @param db          the database connection
     * @param name        the group name
     * @param description a description, or null
     * @param actor       who is making the change
     * @return the new group's id
     * @throws Exception when the name is taken or malformed, or on database error
     */
    public static Integer createGroup(Connection db, String name, String description, String actor) throws Exception {
        String n = name == null ? "" : name.trim().toLowerCase();
        if (!n.matches("^[a-z_][a-z0-9_-]*$"))
            throw new Exception("\"" + name + "\" is not a valid group name.  Use lower-case letters, "
                                + "digits, underscore, and hyphen, starting with a letter or underscore.");
        if (n.equals(com.tuxdom.policy.PolicyBuilder.SUDO_GROUP))
            throw new Exception("\"" + n + "\" is reserved by the system.");
        if (db.fetchOne("select group_id from sd_group where name = ?", n) != null)
            throw new Exception("There is already a group named \"" + n + "\".");
        if (db.fetchOne("select user_id from sd_user where username = ?", n) != null)
            throw new Exception("There is already a user named \"" + n + "\", so that group name cannot be used.");

        long gid = PosixIds.nextGid(db);
        Record g = db.newRecord("sd_group");
        g.set("name", n);
        g.set("description", description);
        g.set("posix_gid", gid);
        g.set("is_private", false);
        g.addRecord();

        Settings.bumpPolicyVersion(db);
        Audit.admin(db, Audit.GROUP_CREATED, actor, "GROUP", n, "gid " + gid);
        return db.fetchOne("select group_id from sd_group where name = ?", n).getInt("group_id");
    }

    /**
     * Add or remove a group membership.
     *
     * @param db      the database connection
     * @param userId  the user
     * @param groupId the group
     * @param member  true to add, false to remove
     * @param actor   who is making the change
     * @throws Exception on database error
     */
    public static void setMembership(Connection db, Integer userId, Integer groupId, boolean member, String actor) throws Exception {
        Record u = db.fetchOne("select username from sd_user where user_id = ?", userId);
        Record g = db.fetchOne("select name, is_private from sd_group where group_id = ?", groupId);
        if (u == null || g == null)
            throw new Exception("No such user or group.");
        if (Boolean.TRUE.equals(g.getBoolean("is_private")))
            throw new Exception("Private groups cannot be edited directly; they follow their user.");

        boolean already = db.fetchOne("select * from user_group where user_id = ? and group_id = ?",
                                      userId, groupId) != null;
        if (member && !already) {
            Record m = db.newRecord("user_group");
            m.set("user_id", userId);
            m.set("group_id", groupId);
            m.addRecord();
        } else if (!member && already) {
            db.execute("delete from user_group where user_id = ? and group_id = ?", userId, groupId);
        } else {
            return;   // already in the requested state
        }

        Settings.bumpPolicyVersion(db);
        Audit.admin(db, Audit.MEMBERSHIP_CHANGED, actor, "GROUP", g.getString("name"),
                    (member ? "Added " : "Removed ") + u.getString("username"));
    }

    /**
     * Ensure the organization row exists.
     *
     * @param db   the database connection
     * @param name the organization name to create if there is none
     * @throws Exception on database error
     */
    public static void ensureOrganization(Connection db, String name) throws Exception {
        if (db.fetchOne("select organization_id from organization") != null)
            return;
        Record o = db.newRecord("organization");
        o.set("name", name);
        o.addRecord();
    }
}
