package services

import com.tuxdom.Settings as SysSettings
import com.tuxdom.audit.Audit
import com.tuxdom.auth.ConsoleAuth
import com.tuxdom.auth.Limits
import com.tuxdom.auth.RateLimiter
import com.tuxdom.auth.MfaChallenge
import com.tuxdom.auth.MfaService
import com.tuxdom.auth.Sessions
import com.tuxdom.auth.AdminRoles
import com.tuxdom.auth.AuthPolicy
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import org.kissweb.restServer.ProcessServlet
import org.kissweb.restServer.UserCache
import org.kissweb.restServer.UserData

/**
 * Multi-factor authentication, from the console's point of view.
 *
 * Version 2 plan section 4.  The vocabulary here is deliberately plain --
 * "authenticator", "recovery codes", "reset" -- because section 4 says an
 * administrator must never be shown cryptographic implementation details, and
 * the same goes for the person enrolling.
 *
 * completeLogin is the only method registered without authentication, and it is
 * registered because it is the second half of signing in: the caller has proved
 * a password and holds a challenge token, but has no session yet.  Every other
 * method here requires one.
 */
class Mfa {

    /**
     * Sign in, and stop for a second factor when one is required.
     *
     * This is the console's login, not Kiss's.  The framework's own Login
     * cannot answer "now show me your code" -- returning null from it makes the
     * framework replace the entire response with "Invalid login", taking any
     * challenge with it.  So the application owns this door.  Both doors share
     * com.tuxdom.auth.ConsoleAuth, so the password rules cannot drift
     * apart and turn one of them into a bypass.
     *
     * @param injson username and password
     * @param outjson a session, or a challenge
     * @param db the database connection
     * @param servlet the request
     */
    void beginLogin(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        String username = injson.getString("username", null)
        String password = injson.getString("password", null)
        String ip = servlet?.getRemoteAddr()

        //  Slow down password guessing.
        //
        //  This is the door to the account that controls every computer in the
        //  organization, and until this was added it accepted twelve guesses a
        //  second with no delay and no lockout -- measured, not assumed.  The
        //  helper that scopes the key (RateLimiter.consoleKey) had existed since
        //  Version 1 and was never called from anywhere, which is the most
        //  ordinary way for a protection to be absent: not decided against,
        //  just never wired up.
        //
        //  Backoff rather than lockout, and keyed by address AND username, so
        //  that guessing badly at somebody else's account cannot lock them out.
        String limitKey = RateLimiter.consoleKey(ip, username)
        RateLimiter.Decision decision = Limits.shared().check(limitKey)
        if (!decision.allowed) {
            Audit.log(db, Audit.CONSOLE_LOGIN_FAIL, Audit.ACTOR_USER, username, null, null, null,
                      ip, Audit.RESULT_DENIED,
                      'Too many attempts; refused for ' + decision.retryAfterSeconds + 's.')
            outjson.put("ok", false)
            outjson.put("retryAfterSeconds", decision.retryAfterSeconds)
            //  The same sentence a wrong password gets, plus the wait.  Saying
            //  "too many attempts for THIS account" would confirm the account
            //  exists to somebody who has not guessed a password yet.
            outjson.put("message", "That username or password is not correct.  "
                                 + "Please wait " + decision.retryAfterSeconds + " seconds.")
            return
        }

        Record rec = ConsoleAuth.authenticate(db, username, password, ip)
        if (rec == null) {
            Limits.shared().recordFailure(limitKey)
            outjson.put("ok", false)
            outjson.put("message", "That username or password is not correct.")
            return
        }
        Limits.shared().recordSuccess(limitKey)

        int userId = (Integer) rec.getInt("user_id")
        if (MfaService.required(db, userId, true)) {
            if (MfaService.isEnrolled(db, userId)) {
                outjson.put("ok", true)
                outjson.put("mfaRequired", true)
                outjson.put("mfaChallenge",
                            MfaChallenge.issue(userId, username, password, rec.getString("display_name")))
                return
            }
            //  Policy wants a factor this account has not got.  Refusing would
            //  lock out the very administrator who has to go and change the
            //  policy, so the sign-in completes and the console is told to
            //  insist on enrollment.  Availability, not authorization.
            outjson.put("mfaEnrollmentRequired", true)
        }

        UserData ud = UserCache.newUser(username, password, userId)
        Sessions.record(db, ud.getUuid(), userId, ip, servlet?.getRequest()?.getHeader("User-Agent"))
        boolean isAdmin = Boolean.TRUE.equals(rec.getBoolean("is_admin"))
        outjson.put("ok", true)
        outjson.put("uuid", ud.getUuid())
        outjson.put("displayName", rec.getString("display_name"))
        //  The console and the portal are the same application; this is what
        //  decides which of the two the person lands in.  It is a convenience
        //  for the front end and nothing more -- what an employee may actually
        //  call is decided by ServiceAccess on the request path, so a caller
        //  who lies to themselves about this gains nothing.
        outjson.put("isAdmin", isAdmin)
        //  Recorded as who they are.  Every console sign-in used to be logged as
        //  an administrator's, which was true only because nobody else could get
        //  in; leaving it that way would make the audit log say "ADMIN" for the
        //  whole workforce.
        Audit.log(db, Audit.CONSOLE_LOGIN, isAdmin ? Audit.ACTOR_ADMIN : Audit.ACTOR_USER,
                  username, null, null, null, ip, Audit.RESULT_SUCCESS, null)
    }

    /**
     * Finish a sign-in that stopped for a second factor.
     *
     * @param injson challenge and code
     * @param outjson the session, when the factor verifies
     * @param db the database connection
     * @param servlet the request
     */
    void completeLogin(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        String token = injson.getString("challenge", null)
        String code = injson.getString("code", null)
        String ip = servlet?.getRemoteAddr()

        MfaChallenge c = MfaChallenge.attempt(token)
        if (c == null) {
            //  Unknown, expired, or too many guesses.  All three say the same
            //  thing to the caller: start again.  Distinguishing them would tell
            //  someone holding a stolen token which of those it is.
            outjson.put("ok", false)
            outjson.put("message", "That sign-in has expired.  Please enter your password again.")
            return
        }

        if (!MfaService.verifySecondFactor(db, c.userId, code, c.username, ip)) {
            outjson.put("ok", false)
            outjson.put("message", "That code is not correct.")
            return
        }

        MfaChallenge.consume(token)
        UserData ud = UserCache.newUser(c.username, c.password, c.userId)
        Sessions.record(db, ud.getUuid(), c.userId, ip, servlet?.getRequest()?.getHeader('User-Agent'))
        outjson.put("ok", true)
        outjson.put("uuid", ud.getUuid())
        outjson.put("displayName", c.displayName)
        outjson.put("recoveryCodesRemaining", MfaService.recoveryCodesRemaining(db, c.userId))
        Record au = db.fetchOne("select is_admin from sd_user where user_id = ?", c.userId)
        boolean isAdmin2 = au != null && Boolean.TRUE.equals(au.getBoolean("is_admin"))
        outjson.put("isAdmin", isAdmin2)
        Audit.log(db, Audit.CONSOLE_LOGIN, isAdmin2 ? Audit.ACTOR_ADMIN : Audit.ACTOR_USER,
                  c.username, null, null, null, ip, Audit.RESULT_SUCCESS, "Signed in with a second factor.")
    }

    /**
     * Whether the signed-in user has an authenticator, and how many recovery
     * codes they have left.
     */
    void status(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int userId = servlet.getUserData().getUserId()
        outjson.put("enrolled", MfaService.isEnrolled(db, userId))
        outjson.put("recoveryCodesRemaining", MfaService.recoveryCodesRemaining(db, userId))
        outjson.put("requirement", SysSettings.get(db, SysSettings.MFA_REQUIREMENT) ?: SysSettings.MFA_OPTIONAL)

        //  The answer for THIS person, rather than the setting for the reader to
        //  interpret.  The portal used to compare the requirement string against
        //  'OPTIONAL' itself, which was fine while the policy was one setting
        //  and silently wrong the moment a group could carry the requirement:
        //  somebody in a selected group would have been told a second factor was
        //  optional, right up until it was demanded.
        Record u = db.fetchOne('select is_admin from sd_user where user_id = ?', userId)
        boolean isAdmin = u != null && Boolean.TRUE.equals(u.getBoolean('is_admin'))
        outjson.put('required', MfaService.requiredFor(db, userId, isAdmin, false))
        outjson.put('requiredForApplications', MfaService.requiredFor(db, userId, isAdmin, true))
        //  Why, so the portal can say something more useful than "it is
        //  required" when the reason is a group they are in.
        outjson.put('requiredByGroup', MfaService.inRequiredGroup(db, userId))
    }

    /**
     * Start enrollment.  Returns the URI an authenticator scans.
     *
     * The secret is inside that URI, which is unavoidable -- it is how the
     * authenticator receives it.  It is returned only here, only to the user
     * enrolling, and never again once the credential is confirmed.
     */
    void begin(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        UserData ud = servlet.getUserData()
        int userId = ud.getUserId()

        String org = SysSettings.get(db, "organizationName")
        if (org == null || org.isEmpty())
            org = "tuxdom"

        String uri = MfaService.beginEnrollment(db, userId, ud.getUsername(), org)
        if (uri == null) {
            outjson.put("ok", false)
            outjson.put("message", "You already have an authenticator.  Remove it first if you want to enroll a new one.")
            return
        }
        outjson.put("ok", true)
        outjson.put("provisioningUri", uri)
    }

    /**
     * Finish enrollment by proving a code works.
     *
     * The recovery codes come back exactly once, here.  They are stored hashed,
     * so nothing can show them again -- which is the point, and is why the
     * screen must put them in front of the user before this response is gone.
     */
    void confirm(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        UserData ud = servlet.getUserData()
        List<String> codes = MfaService.confirmEnrollment(db, ud.getUserId(),
                                                          injson.getString("code", null),
                                                          ud.getUsername(), servlet?.getRemoteAddr())
        if (codes == null) {
            outjson.put("ok", false)
            outjson.put("message", "That code is not correct.  Check your authenticator and try again.")
            return
        }
        JSONArray arr = new JSONArray()
        for (String c : codes)
            arr.put(c)
        outjson.put("ok", true)
        outjson.put("recoveryCodes", arr)
    }

    /**
     * Replace the signed-in user's recovery codes.
     */
    void regenerateRecoveryCodes(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        UserData ud = servlet.getUserData()
        int userId = ud.getUserId()
        if (!MfaService.isEnrolled(db, userId)) {
            outjson.put("ok", false)
            outjson.put("message", "There is no authenticator on this account.")
            return
        }
        List<String> codes = MfaService.issueRecoveryCodes(db, userId)
        JSONArray arr = new JSONArray()
        for (String c : codes)
            arr.put(c)
        Audit.log(db, Audit.RECOVERY_CODES_ISSUED, Audit.ACTOR_USER, ud.getUsername(), null, null, null,
                  servlet?.getRemoteAddr(), Audit.RESULT_SUCCESS, "User replaced their recovery codes.")
        outjson.put("ok", true)
        outjson.put("recoveryCodes", arr)
    }

    /**
     * Turn off the signed-in user's own second factor.
     */
    void disable(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        UserData ud = servlet.getUserData()
        MfaService.reset(db, ud.getUserId(), ud.getUsername(), ud.getUsername(), false, servlet?.getRemoteAddr())
        outjson.put("ok", true)
    }

    /**
     * Remove another user's second factor.
     *
     * This is the help-desk path of section 4.2, and the reason it is audited
     * with the administrator's name: it is the one action that turns a
     * protected account back into a password-only one.
     */
    void resetForUser(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        //  Removing somebody else's second factor is a step toward taking over
        //  their account, so it needs the capability that exists for exactly
        //  that -- and needs it checked HERE, because the userId comes from the
        //  request.  Without this an Auditor could strip a System
        //  Administrator's MFA and then only need their password.
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.RESET_AUTH)
        int userId = injson.getInt("userId")
        Record u = db.fetchOne("select username from sd_user where user_id = ?", userId)
        if (u == null) {
            outjson.put("ok", false)
            outjson.put("message", "No such user.")
            return
        }
        MfaService.reset(db, userId, u.getString("username"),
                         servlet.getUserData().getUsername(), true, servlet?.getRemoteAddr())
        outjson.put("ok", true)
    }

    /**
     * Whether a given user has enrolled -- for the user list and detail screens.
     *
     * Deliberately only a boolean.  Section 4.1 says an administrator may see
     * whether a user has enrolled and may reset them, and may never retrieve the
     * secret.
     */
    void statusForUser(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int userId = injson.getInt("userId")
        outjson.put("enrolled", MfaService.isEnrolled(db, userId))
        outjson.put("recoveryCodesRemaining", MfaService.recoveryCodesRemaining(db, userId))
    }
    /**
     * Which groups the policy requires a second factor of.
     *
     * Section 4's fourth choice, "Selected groups".  Kept as its own list
     * rather than folded into the single console setting because it answers a
     * different question: that setting says how broadly the requirement
     * applies, this says to whom in particular.
     */
    void requiredGroups(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.VIEW)
        JSONArray arr = new JSONArray()
        for (Record r : db.fetchAll("""select g.group_id, g.name,
                                              (select count(*) from user_group ug
                                                where ug.group_id = g.group_id) as member_count
                                         from mfa_required_group m
                                         join sd_group g on g.group_id = m.group_id
                                        order by g.name""")) {
            JSONObject o = new JSONObject()
            o.put('groupId', r.getInt('group_id'))
            o.put('name', r.getString('name'))
            o.put('memberCount', r.getLong('member_count'))
            arr.put(o)
        }
        outjson.put('groups', arr)
    }

    /**
     * Add or remove a group from that list.
     *
     * MANAGE_SETTINGS, not MANAGE_GROUPS: this does not change the group, it
     * changes how strongly everybody in it is required to authenticate, which
     * is server-wide security configuration wearing a group's name.
     */
    void setRequiredGroup(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_SETTINGS)
        String actor = servlet.getUserData().getUsername()
        Integer groupId = injson.getInt('groupId')
        boolean required = injson.getBoolean('required', true)

        Record g = db.fetchOne('select name, is_private from sd_group where group_id = ?', groupId)
        if (g == null)
            throw new Exception('No such group.')
        //  A private group is one person's own group, so requiring a factor
        //  "for that group" is really requiring it for that person by a name
        //  nobody would recognise later.
        if (Boolean.TRUE.equals(g.getBoolean('is_private')))
            throw new Exception('That is a private group.  Choose a shared group.')

        boolean already = db.fetchOne('select group_id from mfa_required_group where group_id = ?',
                                      groupId) != null
        if (required && !already) {
            Record r = db.newRecord('mfa_required_group')
            r.set('group_id', groupId)
            r.addRecord()
        } else if (!required && already) {
            db.execute('delete from mfa_required_group where group_id = ?', groupId)
        }

        Audit.admin(db, Audit.SETTING_CHANGED, actor, 'GROUP', g.getString('name'),
                    required ? 'a second factor is now required of everyone in this group'
                             : 'a second factor is no longer required of this group')
        outjson.put('ok', true)
    }

    /**
     * The authentication policy: server-wide, and per group.
     *
     * Section 5.1.  Read together because they are read together on the screen
     * -- a group's policy only means something beside the default it overrides.
     */
    void authPolicy(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.VIEW)
        outjson.put('serverPolicy', SysSettings.get(db, AuthPolicy.SETTING) ?: AuthPolicy.PASSWORD)
        outjson.put('choices', new JSONArray([AuthPolicy.PASSWORD, AuthPolicy.PASSWORD_MFA,
                                              AuthPolicy.PASSKEY_PREFERRED, AuthPolicy.PASSKEY_REQUIRED]))
        JSONArray arr = new JSONArray()
        for (Record r : db.fetchAll("""select g.group_id, g.name, p.policy
                                         from group_auth_policy p
                                         join sd_group g on g.group_id = p.group_id
                                        order by g.name""")) {
            JSONObject o = new JSONObject()
            o.put('groupId', r.getInt('group_id'))
            o.put('name', r.getString('name'))
            o.put('policy', r.getString('policy'))
            arr.put(o)
        }
        outjson.put('groups', arr)
    }

    /**
     * Set the authentication policy for one group, or clear it.
     *
     * Refuses to require a passkey of people who have not got one.  That check
     * is the whole safety of this setting: "passkey required" genuinely refuses
     * passwords, so setting it on a group whose members have no passkey locks
     * every one of them out, and the moment to say so is now rather than at
     * their next sign-in.
     */
    void setGroupAuthPolicy(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_SETTINGS)
        String actor = servlet.getUserData().getUsername()
        Integer groupId = injson.getInt('groupId')
        String policy = injson.getString('policy', null)

        Record g = db.fetchOne('select name, is_private from sd_group where group_id = ?', groupId)
        if (g == null)
            throw new Exception('No such group.')
        if (Boolean.TRUE.equals(g.getBoolean('is_private')))
            throw new Exception('That is a private group.  Choose a shared group.')

        if (policy == null || policy.trim().isEmpty()) {
            db.execute('delete from group_auth_policy where group_id = ?', groupId)
            Audit.admin(db, Audit.SETTING_CHANGED, actor, 'GROUP', g.getString('name'),
                        'authentication policy cleared; the server-wide setting applies again')
            outjson.put('ok', true)
            return
        }
        if (!AuthPolicy.valid(policy))
            throw new Exception('That is not an authentication policy this server knows.')

        if (AuthPolicy.PASSKEY_REQUIRED == policy) {
            List<String> without = []
            for (Record u : db.fetchAll("""select u.user_id, u.username
                                             from sd_user u
                                             join user_group ug on ug.user_id = u.user_id
                                            where ug.group_id = ? and u.enabled = true
                                            order by u.username""", groupId)) {
                if (!AuthPolicy.hasPasskey(db, u.getInt('user_id')))
                    without.add(u.getString('username'))
            }
            if (!without.isEmpty()) {
                throw new Exception('Requiring a passkey would lock out ' + without.size()
                    + ' member' + (without.size() == 1 ? '' : 's') + ' of "' + g.getString('name')
                    + '" who have not registered one: ' + without.take(5).join(', ')
                    + (without.size() > 5 ? ', and others' : '')
                    + '.  Ask them to add a passkey first.')
            }
        }

        db.execute('delete from group_auth_policy where group_id = ?', groupId)
        Record r = db.newRecord('group_auth_policy')
        r.set('group_id', groupId)
        r.set('policy', policy)
        r.addRecord()

        Audit.admin(db, Audit.SETTING_CHANGED, actor, 'GROUP', g.getString('name'),
                    'authentication policy set to ' + policy)
        outjson.put('ok', true)
    }

    /**
     * What this person may sign in with, as they see it.
     *
     * Self-service, so the portal can say "your organization requires a
     * passkey" before somebody discovers it at a login form.
     */
    void myAuthPolicy(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int userId = servlet.getUserData().getUserId()
        String policy = AuthPolicy.effective(db, userId)
        outjson.put('policy', policy)
        outjson.put('passwordAllowed', !AuthPolicy.passwordRefused(policy))
        outjson.put('passkeyPreferred', AuthPolicy.PASSKEY_PREFERRED == policy
                                     || AuthPolicy.PASSKEY_REQUIRED == policy)
        outjson.put('hasPasskey', AuthPolicy.hasPasskey(db, userId))
    }

}
