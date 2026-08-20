package services

import com.tuxdom.audit.Audit
import com.tuxdom.auth.AdminRoles
import com.tuxdom.sso.ApplicationAccess
import org.kissweb.Hash
import org.kissweb.RandomUtil
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import org.kissweb.restServer.ProcessServlet

/**
 * Applications that delegate their login to this server.
 *
 * Version 2 plan sections 7 and 7.1.  An application is a name, where it lives,
 * the addresses it may be sent back to, and which of the organization's existing
 * groups may use it.
 *
 * There is no permission model here.  Section 7.1 is explicit that application
 * access uses the same groups as computer access, so this service writes rows
 * that point at those groups and nothing more.
 */
class Applications {

    /**
     * Every registered application.
     *
     * Never returns a client secret.  Only its hash is stored.
     */
    void list(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_USERS)
        JSONArray arr = new JSONArray()
        for (Record a : db.fetchAll('select * from application order by name')) {
            int id = a.getInt('application_id')
            JSONObject o = new JSONObject()
            o.put('applicationId', id)
            o.put('name', a.getString('name'))
            o.put('description', a.getString('description') ?: '')
            o.put('loginUrl', a.getString('login_url') ?: '')
            o.put('clientId', a.getString('client_id'))
            o.put('redirectUris', a.getString('redirect_uris') ?: '')
            o.put('enabled', a.getBoolean('enabled'))
            o.put('protocol', 'OpenID Connect')

            JSONArray access = new JSONArray()
            for (Record r : db.fetchAll('select * from application_access where application_id = ?', id)) {
                JSONObject ro = new JSONObject()
                ro.put('applicationAccessId', r.getInt('application_access_id'))
                ro.put('targetType', r.getString('target_type'))
                ro.put('targetId', r.getInt('target_id') ?: 0)
                ro.put('describes', describeTarget(db, r.getString('target_type'), r.getInt('target_id')))
                access.put(ro)
            }
            o.put('access', access)
            //  Said plainly, because "no rules" looking like "everyone" is the
            //  mistake this default exists to prevent.
            o.put('reachesNobody', access.length() == 0)
            arr.put(o)
        }
        outjson.put('applications', arr)
    }

    /**
     * Register an application.  The client secret is returned once.
     */
    void create(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        //  MANAGE_SETTINGS, not MANAGE_USERS.  Registering an application, or
        //  granting a group access to one, decides how people authenticate to
        //  something outside this server -- that is server-wide security
        //  configuration, not user administration.  The acceptance
        //  demonstration caught this: a User Administrator, whose remit is
        //  creating and disabling people, could register an OpenID Connect
        //  application and hand it an audience of users.
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_SETTINGS)
        String name = (injson.getString('name', '') ?: '').trim()
        String redirects = (injson.getString('redirectUris', '') ?: '').trim()

        if (name.isEmpty())
            throw new Exception('An application needs a name.')
        if (db.fetchOne('select application_id from application where name = ?', name) != null)
            throw new Exception('There is already an application called "' + name + '".')
        if (redirects.isEmpty())
            throw new Exception('Give at least one redirect address.  It is where this server '
                              + 'sends the user back to after they sign in, and only addresses '
                              + 'listed here will ever be used.')

        for (String line : redirects.split('\r?\n')) {
            String u = line.trim()
            if (u.isEmpty())
                continue
            //  Refused rather than accepted-and-ignored: an administrator who
            //  types a pattern believes it works, and finding out otherwise
            //  means an application that cannot log anybody in.
            if (u.contains('*'))
                throw new Exception('Redirect addresses are matched exactly; "' + u + '" contains '
                                  + 'a wildcard.  Patterns are how authorization codes end up at '
                                  + 'the wrong host, so list each address in full.')
            if (!u.startsWith('https://') && !u.startsWith('http://localhost')
                && !u.startsWith('http://127.0.0.1'))
                throw new Exception('"' + u + '" must use https.  Plain http is accepted only for '
                                  + 'localhost, where a browser is talking to software on the '
                                  + 'same machine.')
        }

        String clientId = 'sd-' + RandomUtil.randomAlphaNumeric(24)
        String secret   = RandomUtil.randomAlphaNumeric(48)

        Record r = db.newRecord('application')
        r.set('name', name)
        r.set('description', injson.getString('description', '') ?: '')
        r.set('login_url', injson.getString('loginUrl', '') ?: '')
        r.set('client_id', clientId)
        r.set('client_secret_hash', Hash.sha256Hex(secret))
        r.set('redirect_uris', redirects)
        r.set('created_by', servlet.getUserData().getUsername())
        r.addRecord()

        Audit.admin(db, Audit.USER_CREATED, servlet.getUserData().getUsername(),
                    'APPLICATION', name, 'Registered application for OpenID Connect.')

        Record saved = db.fetchOne('select application_id from application where name = ?', name)
        outjson.put('applicationId', saved.getInt('application_id'))
        outjson.put('clientId', clientId)
        outjson.put('clientSecret', secret)
        outjson.put('warning', 'This is the only time the client secret will be shown.  '
                             + 'Copy it into the application now.')
    }

    /**
     * Grant access to a group, a user, or everyone.
     */
    void grant(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        //  MANAGE_SETTINGS, not MANAGE_USERS.  Registering an application, or
        //  granting a group access to one, decides how people authenticate to
        //  something outside this server -- that is server-wide security
        //  configuration, not user administration.  The acceptance
        //  demonstration caught this: a User Administrator, whose remit is
        //  creating and disabling people, could register an OpenID Connect
        //  application and hand it an audience of users.
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_SETTINGS)
        int appId = injson.getInt('applicationId')
        String type = (injson.getString('targetType', '') ?: '').trim()
        Integer targetId = injson.getInt('targetId', 0) ?: null

        if (!(type in ['ALL_USERS', 'GROUP', 'USER']))
            throw new Exception('An application is granted to everyone, a group, or one user.')
        if (type != 'ALL_USERS' && targetId == null)
            throw new Exception('Name the group or the user.')

        Record app = db.fetchOne('select name from application where application_id = ?', appId)
        if (app == null)
            throw new Exception('No such application.')

        Record r = db.newRecord('application_access')
        r.set('application_id', appId)
        r.set('target_type', type)
        r.set('target_id', targetId)
        r.addRecord()

        Audit.admin(db, Audit.MEMBERSHIP_CHANGED, servlet.getUserData().getUsername(),
                    'APPLICATION', app.getString('name'),
                    'Granted access to ' + type + (targetId == null ? '' : ' ' + targetId))
        outjson.put('ok', true)
    }

    /**
     * Withdraw one grant.
     */
    void revokeGrant(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        //  MANAGE_SETTINGS, not MANAGE_USERS.  Registering an application, or
        //  granting a group access to one, decides how people authenticate to
        //  something outside this server -- that is server-wide security
        //  configuration, not user administration.  The acceptance
        //  demonstration caught this: a User Administrator, whose remit is
        //  creating and disabling people, could register an OpenID Connect
        //  application and hand it an audience of users.
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_SETTINGS)
        int id = injson.getInt('applicationAccessId')
        db.execute('delete from application_access where application_access_id = ?', id)
        outjson.put('ok', true)
    }

    /**
     * Enable or disable an application.
     */
    void update(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        //  MANAGE_SETTINGS, not MANAGE_USERS.  Registering an application, or
        //  granting a group access to one, decides how people authenticate to
        //  something outside this server -- that is server-wide security
        //  configuration, not user administration.  The acceptance
        //  demonstration caught this: a User Administrator, whose remit is
        //  creating and disabling people, could register an OpenID Connect
        //  application and hand it an audience of users.
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_SETTINGS)
        int id = injson.getInt('applicationId')
        Record a = db.fetchOne('select * from application where application_id = ?', id)
        if (a == null)
            throw new Exception('No such application.')
        if (injson.has('enabled'))
            a.set('enabled', injson.getBoolean('enabled', true))
        if (injson.has('loginUrl'))
            a.set('login_url', injson.getString('loginUrl', '') ?: '')
        if (injson.has('description'))
            a.set('description', injson.getString('description', '') ?: '')
        a.update()
        Audit.admin(db, Audit.USER_MODIFIED, servlet.getUserData().getUsername(),
                    'APPLICATION', a.getString('name'), 'Application updated.')
        outjson.put('ok', true)
    }

    /**
     * Delete an application, its grants, and any outstanding codes.
     */
    void remove(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        //  MANAGE_SETTINGS, not MANAGE_USERS.  Registering an application, or
        //  granting a group access to one, decides how people authenticate to
        //  something outside this server -- that is server-wide security
        //  configuration, not user administration.  The acceptance
        //  demonstration caught this: a User Administrator, whose remit is
        //  creating and disabling people, could register an OpenID Connect
        //  application and hand it an audience of users.
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_SETTINGS)
        int id = injson.getInt('applicationId')
        Record a = db.fetchOne('select name from application where application_id = ?', id)
        if (a == null) {
            outjson.put('ok', true)
            return
        }
        String name = a.getString('name')
        db.execute('delete from application where application_id = ?', id)
        Audit.admin(db, Audit.USER_DELETED, servlet.getUserData().getUsername(),
                    'APPLICATION', name, 'Application removed.')
        outjson.put('ok', true)
    }

    /**
     * The applications the signed-in user may open.
     *
     * Phase 3 lists an "application launcher".  This is its data: the point of
     * single sign-on from a user's side is not having to remember where things
     * live, so the list is of what they can actually use, never of everything
     * that exists.
     */
    void launcher(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int userId = servlet.getUserData().getUserId()
        JSONArray arr = new JSONArray()
        for (Record a : ApplicationAccess.forUser(db, userId)) {
            JSONObject o = new JSONObject()
            o.put('name', a.getString('name'))
            o.put('description', a.getString('description') ?: '')
            o.put('url', a.getString('login_url') ?: '')
            arr.put(o)
        }
        outjson.put('applications', arr)
    }

    private static String describeTarget(Connection db, String type, Integer id) throws Exception {
        if ('ALL_USERS' == type)
            return 'everyone'
        if ('GROUP' == type) {
            Record g = db.fetchOne('select name from sd_group where group_id = ?', id)
            return g == null ? 'a group that no longer exists' : g.getString('name')
        }
        Record u = db.fetchOne('select username from sd_user where user_id = ?', id)
        return u == null ? 'a user who no longer exists' : u.getString('username')
    }
}
