package services

import com.tuxdom.Directory
import com.tuxdom.audit.Audit
import com.tuxdom.auth.ConsoleAuth
import com.tuxdom.auth.PasswordPolicy
import com.tuxdom.auth.Sessions
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import org.kissweb.restServer.ProcessServlet

/**
 * A person's own account: their details, their password, and what they have
 * been doing.
 *
 * Version 2 plan section 8 asks for a user portal that is "deliberately small".
 * This is the part of it that does not depend on later phases -- passkeys,
 * applications and SSH keys arrive with the phases that build them.
 *
 * Everything here acts on the caller.  There is no user id parameter anywhere
 * in this file, which is what makes it safe for a person with no administrative
 * role at all to reach: the worst a caller can do is change their own password.
 */
class Profile {

    /**
     * Who the caller is, and what their account looks like.
     */
    void me(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int userId = servlet.getUserData().getUserId()
        Record u = db.fetchOne('''select username, display_name, email, enabled, last_auth
                                    from sd_user where user_id = ?''', userId)
        if (u == null)
            throw new Exception('Your account no longer exists.')

        outjson.put('username', u.getString('username'))
        outjson.put('displayName', u.getString('display_name'))
        outjson.put('email', u.getString('email') ?: '')
        outjson.put('passwordMinLength', PasswordPolicy.minimumLength(db))

        //  last_auth was already being read and then dropped on the floor.  It
        //  is the one fact on this screen that a person can check against their
        //  own memory -- "that was not me" is how a stolen password gets
        //  noticed, and only the account's owner can tell.
        Date la = u.getDateTime('last_auth')
        outjson.put('lastAuth', la == null ? 0L : la.getTime())

        //  Their own groups, which is what decides where they can log in and
        //  which applications they can open.  Private per-user groups are left
        //  out: every person has exactly one, it is an implementation detail of
        //  POSIX ownership, and listing it teaches nobody anything.
        JSONArray gs = new JSONArray()
        for (Record g : db.fetchAll('''select g.name from sd_group g
                                         join user_group ug on ug.group_id = g.group_id
                                        where ug.user_id = ? and g.is_private = false
                                        order by g.name''', userId))
            gs.put(g.getString('name'))
        outjson.put('groups', gs)

        //  The installation's name, shown in the portal sidebar for the same
        //  reason the console shows it: people have a test server as well as a
        //  real one, and knowing which one you are looking at matters.
        Record org = db.fetchOne('select name from organization order by organization_id')
        outjson.put('organization', org == null ? '' : org.getString('name'))
    }

    /**
     * Change the caller's own password.
     *
     * The current password is required even though the caller is already signed
     * in.  A session left open on an unattended machine is the ordinary way an
     * account is taken over, and without this the takeover becomes permanent in
     * one click.
     */
    void changePassword(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        String username = servlet.getUserData().getUsername()
        int userId = servlet.getUserData().getUserId()
        String current = injson.getString('currentPassword', null)
        String next = injson.getString('newPassword', null)
        String ip = servlet?.getRemoteAddr()

        if (ConsoleAuth.authenticate(db, username, current, ip) == null) {
            //  ConsoleAuth has already audited the failure with its reason.
            outjson.put('ok', false)
            outjson.put('message', 'That is not your current password.')
            return
        }

        String problem = PasswordPolicy.check(db, next, username)
        if (problem != null) {
            outjson.put('ok', false)
            outjson.put('message', problem)
            return
        }
        if (next == current) {
            outjson.put('ok', false)
            outjson.put('message', 'That is the password you already have.')
            return
        }

        Directory.setPassword(db, userId, next, username)
        Audit.log(db, Audit.CREDENTIAL_RESET, Audit.ACTOR_USER, username, 'USER', username, null,
                  ip, Audit.RESULT_SUCCESS, 'Changed their own password.')
        outjson.put('ok', true)
    }

    /**
     * The caller's own recent sign-ins.
     *
     * Section 8: "view their own recent login activity".  Read out of the audit
     * log rather than a second table -- the events are already there, and two
     * records of the same fact drift apart.
     */
    void loginHistory(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        String username = servlet.getUserData().getUsername()
        int limit = injson.getInt('limit', 20)
        if (limit < 1 || limit > 200)
            limit = 20

        JSONArray arr = new JSONArray()
        String sql = '''select event_type, result, source_ip, detail, ts
                          from audit_event
                         where actor_id = ?
                           and event_type in (?, ?, ?, ?)
                         order by ts desc
                         limit ''' + limit
        for (Record r : db.fetchAll(sql, username,
                                    Audit.CONSOLE_LOGIN, Audit.CONSOLE_LOGIN_FAIL,
                                    Audit.LOGIN_SUCCESS, Audit.LOGIN_FAILED)) {
            JSONObject o = new JSONObject()
            o.put('what', describe(r.getString('event_type'), r.getString('result')))
            o.put('from', r.getString('source_ip') ?: '')
            o.put('detail', r.getString('detail') ?: '')
            Date when = r.getDateTime('ts')
            o.put('when', when == null ? 0L : when.getTime())
            arr.put(o)
        }
        outjson.put('events', arr)
    }

    /**
     * The caller's own live sessions.
     *
     * Section 37.  Shown with where and when so a person can recognise which
     * one is the browser in front of them -- the whole value of the screen is
     * spotting the one that is not.
     */
    void sessions(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int userId = servlet.getUserData().getUserId()
        String mine = servlet.getUserData().getUuid()

        JSONArray arr = new JSONArray()
        for (Record r : db.fetchAll('''select session_uuid, started, last_seen, source_ip, user_agent
                                      from user_session
                                     where user_id = ? and revoked_at is null
                                     order by last_seen desc''', userId)) {
            JSONObject o = new JSONObject()
            o.put('id', r.getString('session_uuid'))
            o.put('from', r.getString('source_ip') ?: '')
            o.put('browser', r.getString('user_agent') ?: '')
            Date st = r.getDateTime('started')
            Date ls = r.getDateTime('last_seen')
            o.put('started', st == null ? 0L : st.getTime())
            o.put('lastSeen', ls == null ? 0L : ls.getTime())
            o.put('current', r.getString('session_uuid') == mine)
            arr.put(o)
        }
        outjson.put('sessions', arr)
    }

    /**
     * Sign one of the caller's own sessions out.
     *
     * The session must belong to the caller.  Without that check this would be
     * a way for anybody to sign anybody else out, which is a denial of service
     * dressed as a security feature.
     */
    void revokeSession(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int userId = servlet.getUserData().getUserId()
        String target = injson.getString('id', null)

        Record r = db.fetchOne('select user_id from user_session where session_uuid = ?', target)
        if (r == null || r.getInt('user_id') != userId) {
            outjson.put('ok', false)
            outjson.put('message', 'That is not one of your sessions.')
            return
        }

        Sessions.revoke(db, target, servlet.getUserData().getUsername())
        Audit.log(db, Audit.CONSOLE_LOGIN, Audit.ACTOR_USER, servlet.getUserData().getUsername(),
                  null, null, null, servlet?.getRemoteAddr(), Audit.RESULT_SUCCESS,
                  'Signed out one of their own sessions.')
        outjson.put('ok', true)
    }

    private static String describe(String type, String result) {
        boolean good = Audit.RESULT_SUCCESS == result
        if (Audit.CONSOLE_LOGIN == type)      return 'Signed in to this console'
        if (Audit.CONSOLE_LOGIN_FAIL == type) return 'Could not sign in to this console'
        if (Audit.LOGIN_SUCCESS == type)      return 'Signed in to a computer'
        if (Audit.LOGIN_FAILED == type)       return 'Could not sign in to a computer'
        return good ? type : type + ' (refused)'
    }
}
