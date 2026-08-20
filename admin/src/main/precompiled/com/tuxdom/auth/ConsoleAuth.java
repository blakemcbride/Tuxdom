package com.tuxdom.auth;

import com.tuxdom.audit.Audit;
import org.kissweb.database.Connection;
import org.kissweb.database.Record;

/**
 * The password half of a console sign-in, in one place.
 * <br><br>
 * There are two doors into the console: Kiss's own {@code Login}, and this
 * application's {@code services/Mfa.beginLogin}, which exists because the
 * framework's door cannot return a "now show me your second factor" answer --
 * when {@code Login.login} returns null the framework replaces the whole
 * response with "Invalid login", and anything the service put in the response
 * goes with it.
 * <br><br>
 * <b>Two doors into the same room is how a bypass happens.</b> If one of them
 * checked the password, the account being enabled, and administrator rights,
 * and the other checked only two of the three, the weaker one would become the
 * way in -- and nothing would look wrong. So neither door implements those
 * checks: both call this, and there is exactly one copy of the rules.
 */
public class ConsoleAuth {

    private ConsoleAuth() {
    }

    /**
     * Check a console password and the account behind it.
     * <br><br>
     * Every rejection is audited here, with the reason, so the audit trail does
     * not depend on which door the attempt came through.
     *
     * @param db       the database connection
     * @param username the login name offered
     * @param password the password offered
     * @param ip       the originating address
     * @return the user's row when the password and the account are both good,
     *         otherwise null
     * @throws Exception on database error
     */
    public static Record authenticate(Connection db, String username, String password, String ip)
            throws Exception {
        Record rec = db.fetchOne("select u.user_id, u.username, u.display_name, u.is_admin, u.enabled,"
                               + "       c.hash"
                               + "  from sd_user u"
                               + "  left join credential c on c.user_id = u.user_id"
                               + " where u.username = ?", username);

        if (rec == null) {
            Audit.log(db, Audit.CONSOLE_LOGIN_FAIL, Audit.ACTOR_USER, username, null, null, null,
                      ip, Audit.RESULT_FAILURE, "No such user.");
            return null;
        }
        if (!Boolean.TRUE.equals(rec.getBoolean("enabled"))) {
            Audit.log(db, Audit.CONSOLE_LOGIN_FAIL, Audit.ACTOR_USER, username, null, null, null,
                      ip, Audit.RESULT_FAILURE, "Account is disabled.");
            return null;
        }
        String hash = rec.getString("hash");
        if (hash == null || !PasswordCredential.verify(password, hash)) {
            Audit.log(db, Audit.CONSOLE_LOGIN_FAIL, Audit.ACTOR_USER, username, null, null, null,
                      ip, Audit.RESULT_FAILURE, "Incorrect password.");
            return null;
        }
        //  Section 5.1: a policy of "passkey required" refuses a password here,
        //  however correct the password is.  Checked after the password so the
        //  refusal cannot be used to test passwords, and audited as a denial
        //  rather than a failure because nothing was wrong with the credential.
        String policy = AuthPolicy.effective(db, rec.getInt("user_id"));
        if (AuthPolicy.passwordRefused(policy)) {
            Audit.log(db, Audit.CONSOLE_LOGIN_FAIL, Audit.ACTOR_USER, username, null, null, null,
                      ip, Audit.RESULT_DENIED,
                      "Password sign-in refused: this account must use a passkey.");
            return null;
        }

        //  Not an administrator is no longer a reason to refuse.  It used to be,
        //  and that single line quietly made the self-service portal unreachable
        //  by everybody it was built for: section 9.2 has employees registering
        //  their own SSH keys so that an administrator is not in the loop, and
        //  the only way in required being one.
        //
        //  What that line was really doing was standing in for authorization.
        //  Fifty service methods carry no role check because "has a session"
        //  meant "is an administrator", so a check would have been redundant.
        //  Removing this without replacing it would open the whole directory to
        //  every employee, so the replacement went in first: ServiceAccess
        //  refuses a non-administrator any method not on an explicit
        //  self-service list, on the request path, before the service runs.
        return rec;
    }
}
