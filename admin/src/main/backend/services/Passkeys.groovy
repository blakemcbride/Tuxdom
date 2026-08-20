package services

import com.tuxdom.Settings as SysSettings
import com.tuxdom.audit.Audit
import com.tuxdom.auth.AdminRoles
import com.tuxdom.auth.Limits
import com.tuxdom.auth.PasskeyChallenge
import com.tuxdom.auth.RateLimiter
import com.tuxdom.auth.Passkeys as Keys
import com.tuxdom.auth.Sessions
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import org.kissweb.restServer.ProcessServlet
import org.kissweb.restServer.UserCache
import org.kissweb.restServer.UserData

/**
 * Passkeys, as the person using them sees it.
 *
 * Version 2 plan section 5.  "Sign in with a passkey" -- the plan is explicit
 * that the vocabulary of WebAuthn assertions and FIDO2 credentials stays out of
 * the interface, so these methods are named for what somebody is doing rather
 * than for the ceremony underneath.
 *
 * Registering is self-service, like an SSH key: the thing being registered is a
 * public key, and requiring an administrator for it is what makes people keep
 * using passwords instead.
 */
class Passkeys {

    /**
     * Start registering a passkey for the signed-in person.
     *
     * Returns what the browser needs to ask the authenticator, including a
     * challenge this server will insist on seeing signed.
     */
    void beginRegister(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int userId = servlet.getUserData().getUserId()
        String username = servlet.getUserData().getUsername()

        Record u = db.fetchOne('select display_name from sd_user where user_id = ?', userId)
        String challenge = Keys.newChallenge()
        PasskeyChallenge.issue(challenge, userId, 'create')

        outjson.put('challenge', challenge)
        outjson.put('rpId', rpId(servlet))
        outjson.put('rpName', organization(db))
        outjson.put('userId', Base64.urlEncoder.withoutPadding()
                                    .encodeToString(String.valueOf(userId).bytes))
        outjson.put('userName', username)
        outjson.put('userDisplayName', u == null ? username : (u.getString('display_name') ?: username))

        //  The credentials this person already has, so the browser can refuse to
        //  create a second one on the same authenticator.  Without it somebody
        //  taps their key again and quietly ends up with duplicates that all
        //  work, which is confusing rather than harmful but is easy to prevent.
        JSONArray existing = new JSONArray()
        for (Record r : db.fetchAll('select credential_id from passkey where user_id = ?', userId))
            existing.put(r.getString('credential_id'))
        outjson.put('excludeCredentials', existing)
        outjson.put('ok', true)
    }

    /**
     * Finish registering a passkey.
     */
    void finishRegister(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int userId = servlet.getUserData().getUserId()
        String username = servlet.getUserData().getUsername()
        String challenge = injson.getString('challenge', null)

        //  The challenge must be one this server issued, for THIS person, and
        //  must not have been used.  Consumed here whatever happens next, so a
        //  failed attempt cannot be retried against the same challenge.
        PasskeyChallenge c = PasskeyChallenge.consume(challenge)
        if (c == null || c.userId != userId || c.purpose != 'create') {
            outjson.put('ok', false)
            outjson.put('message', 'That registration has expired.  Please try again.')
            return
        }

        Keys.Registration reg
        try {
            reg = Keys.verifyRegistration(injson.getString('clientDataJSON', null),
                                          injson.getString('attestationObject', null),
                                          challenge, origin(servlet), rpId(servlet))
        } catch (Exception e) {
            //  The message is written for the person at the keyboard, so it goes
            //  back as it is.
            outjson.put('ok', false)
            outjson.put('message', e.getMessage())
            return
        }

        if (db.fetchOne('select passkey_id from passkey where credential_id = ?', reg.credentialId) != null) {
            outjson.put('ok', false)
            outjson.put('message', 'That passkey is already registered.')
            return
        }

        String label = (injson.getString('label', '') ?: '').trim()
        if (label.isEmpty())
            label = 'Passkey'
        if (label.length() > 64)
            label = label.substring(0, 64)

        Record r = db.newRecord('passkey')
        r.set('user_id', userId)
        r.set('credential_id', reg.credentialId)
        r.set('public_key', reg.publicKey)
        r.set('label', label)
        r.set('sign_count', reg.signCount)
        r.addRecord()

        Audit.log(db, Audit.PASSKEY_REGISTERED, Audit.ACTOR_USER, username, 'USER', username, null,
                  servlet?.getRemoteAddr(), Audit.RESULT_SUCCESS,
                  'Registered passkey "' + label + '".')
        outjson.put('ok', true)
    }

    /**
     * The caller's own passkeys.
     */
    void mine(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        outjson.put('passkeys', listFor(db, servlet.getUserData().getUserId()))
    }

    /**
     * Remove one of the caller's own passkeys.
     */
    void remove(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int userId = servlet.getUserData().getUserId()
        String username = servlet.getUserData().getUsername()
        int id = injson.getInt('passkeyId')

        Record r = db.fetchOne('select * from passkey where passkey_id = ?', id)
        if (r == null || r.getInt('user_id') != userId) {
            outjson.put('ok', false)
            outjson.put('message', 'That is not one of your passkeys.')
            return
        }
        String label = r.getString('label')
        r.delete()
        Audit.log(db, Audit.PASSKEY_REMOVED, Audit.ACTOR_USER, username, 'USER', username, null,
                  servlet?.getRemoteAddr(), Audit.RESULT_SUCCESS, 'Removed passkey "' + label + '".')
        outjson.put('ok', true)
    }

    /**
     * An administrator's view of somebody's passkeys.
     */
    void forUser(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.VIEW)
        outjson.put('passkeys', listFor(db, injson.getInt('userId')))
    }

    /**
     * An administrator revokes somebody else's passkey.
     *
     * Separate from remove, for the same reason SshKeys.revoke is separate: an
     * administrator whose employee has lost a security key needs to retire that
     * key without retiring the person's whole account.
     */
    void revoke(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_USERS)
        String actor = servlet.getUserData().getUsername()
        Record r = db.fetchOne('select * from passkey where passkey_id = ?', injson.getInt('passkeyId'))
        if (r == null) {
            outjson.put('ok', false)
            outjson.put('message', 'That passkey no longer exists.')
            return
        }
        Record owner = db.fetchOne('select username from sd_user where user_id = ?', r.getInt('user_id'))
        String who = owner == null ? '?' : owner.getString('username')
        String label = r.getString('label')
        r.delete()
        Audit.log(db, Audit.PASSKEY_REMOVED, Audit.ACTOR_ADMIN, actor, 'USER', who, null,
                  servlet?.getRemoteAddr(), Audit.RESULT_SUCCESS,
                  'Revoked ' + who + '\'s passkey "' + label + '".')
        outjson.put('ok', true)
    }

    /* ----------------------------------------------------------- signing in */

    /**
     * Begin signing in with a passkey.
     *
     * Reachable without a session -- it is a way to sign in.  It deliberately
     * does not take a username: a passkey identifies its owner by itself, so
     * asking who you are first would leak which usernames exist for no benefit.
     */
    void beginLogin(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        String challenge = Keys.newChallenge()
        PasskeyChallenge.issue(challenge, 0, 'get')
        outjson.put('challenge', challenge)
        outjson.put('rpId', rpId(servlet))
        outjson.put('ok', true)
    }

    /**
     * Finish signing in with a passkey.
     */
    void finishLogin(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        String ip = servlet?.getRemoteAddr()
        String challenge = injson.getString('challenge', null)
        String credentialId = injson.getString('credentialId', null)

        PasskeyChallenge c = PasskeyChallenge.consume(challenge)
        if (c == null || c.purpose != 'get') {
            outjson.put('ok', false)
            outjson.put('message', 'That sign-in has expired.  Please try again.')
            return
        }

        //  Guessing a credential id is not a realistic attack, but an endpoint
        //  that answers unlimited unauthenticated requests is worth bounding
        //  regardless -- and this one does a signature verification per call.
        String limitKey = Limits.apiTokenKey(ip)
        RateLimiter.Decision d = Limits.shared().check(limitKey)
        if (!d.allowed) {
            outjson.put('ok', false)
            outjson.put('message', 'Too many attempts.  Please wait ' + d.retryAfterSeconds + ' seconds.')
            return
        }

        Record pk = credentialId == null ? null
                  : db.fetchOne('select * from passkey where credential_id = ?', credentialId)
        if (pk == null) {
            Limits.shared().recordFailure(limitKey)
            outjson.put('ok', false)
            outjson.put('message', 'That passkey is not registered here.')
            return
        }

        int userId = pk.getInt('user_id')
        Record u = db.fetchOne('select username, display_name, enabled, is_admin from sd_user where user_id = ?',
                               userId)
        if (u == null || !Boolean.TRUE.equals(u.getBoolean('enabled'))) {
            //  Same message as an unknown passkey: whether an account exists but
            //  is disabled is not something an unauthenticated caller should be
            //  able to determine.
            Limits.shared().recordFailure(limitKey)
            outjson.put('ok', false)
            outjson.put('message', 'That passkey is not registered here.')
            return
        }

        long newCount
        try {
            newCount = Keys.verifyAssertion(injson.getString('clientDataJSON', null),
                                            injson.getString('authenticatorData', null),
                                            injson.getString('signature', null),
                                            pk.getString('public_key'),
                                            challenge, origin(servlet), rpId(servlet),
                                            pk.getLong('sign_count'))
        } catch (Exception e) {
            Limits.shared().recordFailure(limitKey)
            Audit.log(db, Audit.CONSOLE_LOGIN_FAIL, Audit.ACTOR_USER, u.getString('username'),
                      null, null, null, ip, Audit.RESULT_FAILURE,
                      'Passkey sign-in refused: ' + e.getMessage())
            outjson.put('ok', false)
            outjson.put('message', e.getMessage())
            return
        }

        Limits.shared().recordSuccess(limitKey)
        pk.set('sign_count', newCount)
        pk.setDateTime('last_used', new Date())
        pk.update()

        //  A passkey is both factors at once -- something you have, unlocked by
        //  something you are or know on the device itself -- so a second factor
        //  is not asked for on top of it.  That is the point of "passkey
        //  preferred" in section 5.1, not an omission.
        String username = u.getString('username')
        UserData ud = UserCache.newUser(username, null, userId)
        Sessions.record(db, ud.getUuid(), userId, ip, servlet?.getRequest()?.getHeader('User-Agent'))

        boolean isAdmin = Boolean.TRUE.equals(u.getBoolean('is_admin'))
        outjson.put('ok', true)
        outjson.put('uuid', ud.getUuid())
        outjson.put('displayName', u.getString('display_name'))
        outjson.put('isAdmin', isAdmin)
        Audit.log(db, Audit.CONSOLE_LOGIN, isAdmin ? Audit.ACTOR_ADMIN : Audit.ACTOR_USER,
                  username, null, null, null, ip, Audit.RESULT_SUCCESS, 'Signed in with a passkey.')
    }

    /* ------------------------------------------------------------- helpers */

    private static JSONArray listFor(Connection db, int userId) throws Exception {
        JSONArray arr = new JSONArray()
        for (Record r : db.fetchAll('''select passkey_id, label, created, last_used
                                         from passkey where user_id = ? order by created''', userId)) {
            JSONObject o = new JSONObject()
            o.put('passkeyId', r.getInt('passkey_id'))
            o.put('label', r.getString('label'))
            Date c = r.getDateTime('created')
            o.put('created', c == null ? 0L : c.getTime())
            Date l = r.getDateTime('last_used')
            o.put('lastUsed', l == null ? 0L : l.getTime())
            arr.put(o)
        }
        return arr
    }

    /**
     * The relying party id: this server's hostname, without port.
     *
     * A passkey is bound to it, so it must be derived the same way every time --
     * a mismatch between registration and sign-in makes every existing passkey
     * stop working at once, with nothing to show what changed.
     */
    private static String rpId(ProcessServlet servlet) {
        return servlet?.getRequest()?.getServerName() ?: 'localhost'
    }

    private static String origin(ProcessServlet servlet) {
        def req = servlet?.getRequest()
        if (req == null)
            return ''
        String scheme = req.getScheme()
        int port = req.getServerPort()
        boolean standard = ('https' == scheme && port == 443) || ('http' == scheme && port == 80)
        return scheme + '://' + req.getServerName() + (standard ? '' : ':' + port)
    }

    private static String organization(Connection db) throws Exception {
        Record o = db.fetchOne('select name from organization order by organization_id')
        return o == null ? 'tuxdom' : (o.getString('name') ?: 'tuxdom')
    }
}
