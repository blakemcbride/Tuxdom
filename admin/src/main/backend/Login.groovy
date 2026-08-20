import org.kissweb.json.JSONObject
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.restServer.ProcessServlet
import org.kissweb.restServer.UserCache
import org.kissweb.restServer.UserData
import com.tuxdom.audit.Audit
import com.tuxdom.auth.ConsoleAuth
import com.tuxdom.auth.MfaService
import com.tuxdom.auth.Sessions
import com.tuxdom.auth.MfaChallenge
import com.tuxdom.auth.PasswordCredential

/**
 * Administration-console authentication.
 *
 * There is one credential store for the whole product.  A person has a single
 * password, held in the credential table as an Argon2id hash, and it is used
 * both here and by the agent authentication endpoint.  Keeping a separate
 * console password would mean two secrets per person that drift apart, and an
 * administrator who disabled someone would have to remember to do it twice.
 *
 * Signing in here does NOT make somebody an administrator.  An ordinary
 * employee has a valid password -- it is what they log into their workstation
 * with -- and uses it to reach their own portal: their profile, their second
 * factor, their SSH keys.  What they may call once signed in is decided by
 * com.tuxdom.auth.ServiceAccess on the request path, which refuses a
 * non-administrator anything outside an explicit self-service list.
 *
 * This used to require is_admin, in two places, and the second was the subtle
 * one: checkLogin below is what Kiss re-runs every couple of minutes, so an
 * employee let through the front door would have been signed out again a few
 * minutes later, for no stated reason and with nothing in the log to explain
 * it.
 */
class Login {

    /**
     * Validate an administrator's login name and password.
     *
     * @param db the database connection
     * @param user the login name
     * @param password the password offered
     * @param outjson extra data sent back to the front end
     * @param servlet the request
     * @return the session user data, or null when authentication fails
     */
    static UserData login(Connection db, String user, String password, JSONObject outjson, ProcessServlet servlet) {
        String ip = servlet?.getRemoteAddr()
        Record rec = ConsoleAuth.authenticate(db, user, password, ip)
        if (rec == null)
            return null

        int userId = (Integer) rec.getInt("user_id")

        //  This door cannot ask for a second factor.  When this method returns
        //  null the framework replaces the whole response with "Invalid login",
        //  so a challenge put in outjson never reaches the browser -- which is
        //  why services/Mfa.beginLogin exists and why the console uses it.
        //
        //  Refusing here anyway is the point: if this path let a password-only
        //  sign-in through for an account with a second factor, it would be the
        //  bypass, and nothing about it would look wrong.
        if (MfaService.required(db, userId, true) && MfaService.isEnrolled(db, userId)) {
            Audit.log(db, Audit.CONSOLE_LOGIN_FAIL, Audit.ACTOR_USER, user, null, null, null,
                      ip, Audit.RESULT_DENIED, "Password alone, on an account that requires a second factor.")
            return null
        }

        UserData ud = UserCache.newUser(user, password, userId)
        Sessions.record(db, ud.getUuid(), userId, ip, servlet?.getRequest()?.getHeader("User-Agent"))
        boolean isAdmin = Boolean.TRUE.equals(rec.getBoolean("is_admin"))
        outjson.put("displayName", rec.getString("display_name"))
        //  Which of the two front ends to open: the administration console, or
        //  the employee's own portal.  Convenience for the browser only -- the
        //  server decides what may actually be called.
        outjson.put("isAdmin", isAdmin)
        Audit.log(db, Audit.CONSOLE_LOGIN, isAdmin ? Audit.ACTOR_ADMIN : Audit.ACTOR_USER,
                  user, null, null, null, ip, Audit.RESULT_SUCCESS, null)
        return ud
    }

    /**
     * Re-validate a logged-in administrator.
     *
     * Kiss calls this roughly every two minutes, which is what causes somebody
     * whose account is disabled mid-session to be logged out rather than
     * keeping their session until they happen to sign out.
     *
     * It deliberately does not ask whether they are an administrator.  Doing so
     * was how the old "administrators only" rule was enforced a second time,
     * and it would now sign an ordinary employee out of their own portal a
     * couple of minutes after letting them in.
     *
     * @param db the database connection
     * @param ud the session user data
     * @param servlet the request
     * @return true when the session may continue
     */
    static Boolean checkLogin(Connection db, UserData ud, ProcessServlet servlet) {
        Record rec = db.fetchOne("""select c.hash
                                      from sd_user u
                                      left join credential c on c.user_id = u.user_id
                                     where u.username = ? and u.enabled = true""",
                                 ud.getUsername())
        if (rec == null)
            return false
        String hash = rec.getString("hash")
        if (hash == null)
            return false
        return PasswordCredential.verify(ud.getPassword(), hash)
    }
}
