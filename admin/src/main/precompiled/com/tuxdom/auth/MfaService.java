package com.tuxdom.auth;

import com.tuxdom.Settings;
import com.tuxdom.audit.Audit;
import org.kissweb.PasswordHash;
import org.kissweb.database.Connection;
import org.kissweb.database.Record;

import java.util.ArrayList;
import java.util.List;

/**
 * Multi-factor authentication: enrollment, verification, and recovery.
 * <br><br>
 * This is precompiled rather than a Groovy service because the console login
 * path calls it, and that path must not depend on a file that can be edited
 * while the server runs.
 * <br><br>
 * <b>The design is shaped by lockout, not by cryptography.</b> Every decision
 * below exists to make it hard for an organization to lock itself out of its
 * own console:
 * <ul>
 *   <li>A credential is not a second factor until the user has proved a code
 *       from it works. An abandoned enrollment leaves the account exactly as it
 *       was.</li>
 *   <li>Recovery codes are issued at the moment enrollment completes, not
 *       later, so nobody ends up with a required factor and no way around it.</li>
 *   <li>An administrator can always reset another administrator's factor, and
 *       the reset is audited. Section 4.2's warning about complicated help-desk
 *       processes is the reason there is exactly one recovery path plus this.</li>
 * </ul>
 */
public class MfaService {

    private MfaService() {
    }

    /** How many recovery codes are issued at once. */
    public static final int RECOVERY_CODE_COUNT = 10;

    /**
     * Whether this user must present a second factor to reach the console.
     * <br><br>
     * A user who has enrolled is always asked, whatever the policy says --
     * enrolling is a statement that you want the protection, and silently
     * ignoring a factor the user believes is active would be worse than not
     * offering one.
     *
     * @param db      the database connection
     * @param userId  the user
     * @param isAdmin whether the user is an administrator
     * @return true when a second factor must be presented
     * @throws Exception on database error
     */
    public static boolean required(Connection db, int userId, boolean isAdmin) throws Exception {
        return requiredFor(db, userId, isAdmin, false);
    }

    /**
     * Whether this user must present a second factor by this route.
     * <br><br>
     * Section 4 asks the administrator four separate questions -- everyone,
     * administrators, remote application login, selected groups -- and this
     * answers all of them. They combine with OR: a policy made of independent
     * requirements cannot sensibly have one of them cancel another, and an
     * administrator who ticks two boxes means both.
     *
     * @param db                     the database connection
     * @param userId                 the user
     * @param isAdmin                whether the user is an administrator
     * @param remoteApplicationLogin true when this is a single sign-on to an
     *                               application rather than a console sign-in
     * @return true when a second factor must be presented
     * @throws Exception on database error
     */
    public static boolean requiredFor(Connection db, int userId, boolean isAdmin,
                                      boolean remoteApplicationLogin) throws Exception {
        if (isEnrolled(db, userId))
            return true;

        String req = Settings.get(db, Settings.MFA_REQUIREMENT);
        if (Settings.MFA_EVERYONE.equals(req))
            return true;
        if (Settings.MFA_ADMINISTRATORS.equals(req) && isAdmin)
            return true;

        if (remoteApplicationLogin && Settings.getBoolean(db, Settings.MFA_REQUIRE_SSO, false))
            return true;

        //  Section 5.1's "password + MFA required", which can be set per group
        //  and is a stronger statement than the MFA settings on their own.
        if (AuthPolicy.demandsSecondFactor(AuthPolicy.effective(db, userId)))
            return true;

        return inRequiredGroup(db, userId);
    }

    /**
     * Is this person in any group the policy names?
     *
     * @param db     the database connection
     * @param userId the user
     * @return true when they belong to at least one selected group
     * @throws Exception on database error
     */
    public static boolean inRequiredGroup(Connection db, int userId) throws Exception {
        return db.fetchOne("select g.group_id"
                         + "  from mfa_required_group g"
                         + "  join user_group ug on ug.group_id = g.group_id"
                         + " where ug.user_id = ?", userId) != null;
    }

    /**
     * Whether the user has a confirmed factor.
     *
     * @param db     the database connection
     * @param userId the user
     * @return true when enrolled and confirmed
     * @throws Exception on database error
     */
    public static boolean isEnrolled(Connection db, int userId) throws Exception {
        Record r = db.fetchOne("select confirmed from mfa_credential where user_id = ?", userId);
        return r != null && Boolean.TRUE.equals(r.getBoolean("confirmed"));
    }

    /**
     * Begin enrollment: issue a secret and the URI an authenticator scans.
     * <br><br>
     * Replaces any unconfirmed credential, so a user who abandoned an attempt
     * and started again gets a fresh secret rather than one whose QR code they
     * may have photographed and discarded. A <i>confirmed</i> credential is not
     * replaced -- re-enrolling over a working factor is a reset, and resets are
     * a separate, audited action.
     *
     * @param db       the database connection
     * @param userId   the user
     * @param username their login name, for the authenticator's label
     * @param issuer   the organization name
     * @return the provisioning URI, or null when a confirmed credential exists
     * @throws Exception on database error
     */
    public static String beginEnrollment(Connection db, int userId, String username, String issuer)
            throws Exception {
        if (isEnrolled(db, userId))
            return null;

        String secret = Totp.newSecret();
        Record existing = db.fetchOne("select * from mfa_credential where user_id = ?", userId);
        if (existing != null) {
            existing.set("secret", secret);
            existing.set("confirmed", false);
            existing.set("last_step", null);
            existing.update();
        } else {
            Record r = db.newRecord("mfa_credential");
            r.set("user_id", userId);
            r.set("kind", "TOTP");
            r.set("secret", secret);
            r.set("confirmed", false);
            r.addRecord();
        }
        return Totp.provisioningUri(issuer, username, secret);
    }

    /**
     * Finish enrollment by proving a code works, and issue recovery codes.
     * <br><br>
     * The codes are returned exactly once, here. They are stored hashed, so
     * nothing can show them again -- which is the point, and is why the caller
     * must put them in front of the user before this response is discarded.
     *
     * @param db     the database connection
     * @param userId the user
     * @param code   the six digits from the authenticator
     * @param actor  who to record in the audit log
     * @param ip     the originating address
     * @return the recovery codes, or null when the code did not verify
     * @throws Exception on database error
     */
    public static List<String> confirmEnrollment(Connection db, int userId, String code,
                                                 String actor, String ip) throws Exception {
        Record cred = db.fetchOne("select * from mfa_credential where user_id = ?", userId);
        if (cred == null || Boolean.TRUE.equals(cred.getBoolean("confirmed")))
            return null;

        Long step = Totp.verify(cred.getString("secret"), code,
                                System.currentTimeMillis() / 1000L, cred.getLong("last_step"));
        if (step == null) {
            Audit.log(db, Audit.MFA_VERIFY_FAILED, Audit.ACTOR_USER, actor, null, null, null,
                      ip, Audit.RESULT_FAILURE, "Code did not verify during enrollment.");
            return null;
        }

        cred.set("confirmed", true);
        cred.set("last_step", step);
        cred.set("confirmed_at", new java.util.Date());
        cred.update();

        List<String> codes = issueRecoveryCodes(db, userId);
        Audit.log(db, Audit.MFA_ENROLLED, Audit.ACTOR_USER, actor, null, null, null,
                  ip, Audit.RESULT_SUCCESS, "Authenticator enrolled and recovery codes issued.");
        return codes;
    }

    /**
     * Check a second factor at sign-in.
     * <br><br>
     * Accepts either a six-digit code or a recovery code, because a person who
     * has lost their authenticator is typing into the same box and should not
     * have to know which kind of secret they hold.
     *
     * @param db     the database connection
     * @param userId the user
     * @param code   what was typed
     * @param actor  who to record in the audit log
     * @param ip     the originating address
     * @return true when the factor is accepted
     * @throws Exception on database error
     */
    public static boolean verifySecondFactor(Connection db, int userId, String code,
                                             String actor, String ip) throws Exception {
        if (code == null || code.trim().isEmpty())
            return false;

        Record cred = db.fetchOne("select * from mfa_credential where user_id = ? and confirmed = true", userId);
        if (cred != null) {
            Long step = Totp.verify(cred.getString("secret"), code,
                                    System.currentTimeMillis() / 1000L, cred.getLong("last_step"));
            if (step != null) {
                //  Recording the step is what stops the same six digits being
                //  used twice inside their window.
                cred.set("last_step", step);
                cred.set("last_used", new java.util.Date());
                cred.update();
                return true;
            }
        }

        if (redeemRecoveryCode(db, userId, code, actor, ip))
            return true;

        Audit.log(db, Audit.MFA_VERIFY_FAILED, Audit.ACTOR_USER, actor, null, null, null,
                  ip, Audit.RESULT_FAILURE, "Second factor did not verify.");
        return false;
    }

    /**
     * Spend a recovery code.
     * <br><br>
     * Every unused code is compared, because they are hashed and there is
     * nothing to look up by. Ten hashes is a bounded cost and it keeps the
     * codes one-way, which matters more.
     */
    private static boolean redeemRecoveryCode(Connection db, int userId, String code,
                                              String actor, String ip) throws Exception {
        String typed = code.trim().toUpperCase().replace(" ", "");
        List<Record> rows = db.fetchAll("select * from recovery_code where user_id = ? and used_at is null", userId);
        for (Record r : rows) {
            if (!PasswordHash.verify(typed, r.getString("code_hash")))
                continue;
            r.set("used_at", new java.util.Date());
            r.update();

            //  fetchCount, not "select count(*) as n" with getInt: count(*) is a
            //  bigint in PostgreSQL and getInt refuses it -- which threw inside
            //  the status call and made every downstream assertion in the test
            //  fail for a reason that had nothing to do with what it tested.
            long left = recoveryCodesRemaining(db, userId);

            Audit.log(db, Audit.RECOVERY_CODE_USED, Audit.ACTOR_USER, actor, null, null, null,
                      ip, Audit.RESULT_SUCCESS, left + " recovery codes remain.");
            if (left == 0) {
                //  Worth its own event.  The next lost authenticator is an
                //  administrator reset, and an administrator would rather know
                //  that before the call than during it.
                Audit.log(db, Audit.RECOVERY_CODES_EXHAUSTED, Audit.ACTOR_USER, actor, null, null, null,
                          ip, Audit.RESULT_SUCCESS, "No recovery codes remain for this account.");
            }
            return true;
        }
        return false;
    }

    /**
     * Replace this user's recovery codes with a fresh set.
     *
     * @param db     the database connection
     * @param userId the user
     * @return the new codes, in plain text, for display once
     * @throws Exception on database error
     */
    public static List<String> issueRecoveryCodes(Connection db, int userId) throws Exception {
        db.execute("delete from recovery_code where user_id = ?", userId);
        List<String> codes = new ArrayList<>();
        for (int i = 0; i < RECOVERY_CODE_COUNT; i++) {
            String code = Totp.newRecoveryCode();
            codes.add(code);
            Record r = db.newRecord("recovery_code");
            r.set("user_id", userId);
            r.set("code_hash", PasswordHash.hash(code));
            r.addRecord();
        }
        return codes;
    }

    /**
     * How many recovery codes this user has left.
     *
     * @param db     the database connection
     * @param userId the user
     * @return the count of unused codes
     * @throws Exception on database error
     */
    public static long recoveryCodesRemaining(Connection db, int userId) throws Exception {
        return db.fetchCount("select recovery_code_id from recovery_code where user_id = ? and used_at is null", userId);
    }

    /**
     * Remove a user's second factor entirely.
     * <br><br>
     * Used both by an administrator resetting someone who lost their
     * authenticator and by a user turning it off. Both are audited, with the
     * actor recorded, because section 4.2 requires every recovery action to be.
     *
     * @param db       the database connection
     * @param userId   whose factor to remove
     * @param username their login name, for the audit record
     * @param actor    who is doing it
     * @param byAdmin  true when an administrator is resetting someone else
     * @param ip       the originating address
     * @throws Exception on database error
     */
    public static void reset(Connection db, int userId, String username,
                             String actor, boolean byAdmin, String ip) throws Exception {
        db.execute("delete from mfa_credential where user_id = ?", userId);
        db.execute("delete from recovery_code where user_id = ?", userId);
        Audit.log(db, byAdmin ? Audit.MFA_RESET : Audit.MFA_DISABLED,
                  byAdmin ? Audit.ACTOR_ADMIN : Audit.ACTOR_USER, actor,
                  "USER", username, null, ip, Audit.RESULT_SUCCESS,
                  byAdmin ? "Administrator removed this user's second factor."
                          : "User removed their own second factor.");
    }
}
