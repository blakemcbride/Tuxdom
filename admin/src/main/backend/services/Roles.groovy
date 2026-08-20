package services

import com.tuxdom.audit.Audit
import com.tuxdom.auth.AdminRoles
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import org.kissweb.restServer.ProcessServlet

/**
 * Who holds which administrator role.
 *
 * Version 2 plan section 30 defines four roles and forbids a general permission
 * editor, so this service assigns roles and reads them back -- it cannot create
 * one, and there is nothing here that edits what a role means.  That lives in
 * com.tuxdom.auth.AdminRoles, in code.
 */
class Roles {

    /**
     * The roles held by the signed-in administrator, and what they imply.
     *
     * Used by the console to decide what to show.  Hiding a control the caller
     * cannot use is a courtesy; the refusal is enforced at each service.
     */
    void mine(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int userId = servlet.getUserData().getUserId()
        JSONArray arr = new JSONArray()
        for (String code : AdminRoles.rolesOf(db, userId))
            arr.put(code)
        outjson.put('roles', arr)
        outjson.put('canManageUsers',    AdminRoles.can(db, userId, AdminRoles.MANAGE_USERS))
        outjson.put('canManageComputers', AdminRoles.can(db, userId, AdminRoles.MANAGE_COMPUTERS))
        outjson.put('canManageSettings', AdminRoles.can(db, userId, AdminRoles.MANAGE_SETTINGS))
        outjson.put('canManageAdmins',   AdminRoles.can(db, userId, AdminRoles.MANAGE_ADMINS))
    }

    /**
     * Every role that exists, for a drop-down.
     */
    void list(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        JSONArray arr = new JSONArray()
        for (Record r : db.fetchAll('select code, name, description from admin_role order by admin_role_id')) {
            JSONObject o = new JSONObject()
            o.put('code', r.getString('code'))
            o.put('name', r.getString('name'))
            o.put('description', r.getString('description'))
            arr.put(o)
        }
        outjson.put('roles', arr)
    }

    /**
     * The roles held by one user.
     */
    void forUser(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        JSONArray arr = new JSONArray()
        for (String code : AdminRoles.rolesOf(db, injson.getInt('userId')))
            arr.put(code)
        outjson.put('roles', arr)
    }

    /**
     * Give a user a role.
     *
     * Needs MANAGE_ADMINS, which only a System Administrator has.  Without that
     * separation anyone who could create a user could promote themselves, and
     * the roles would be decorative.
     */
    void assign(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int actorId = servlet.getUserData().getUserId()
        AdminRoles.require(db, actorId, AdminRoles.MANAGE_ADMINS)

        int userId = injson.getInt('userId')
        String code = injson.getString('role')
        boolean replace = injson.getBoolean('replace', false)

        Record role = db.fetchOne('select admin_role_id, name from admin_role where code = ?', code)
        if (role == null)
            throw new Exception('There is no role called "' + code + '".')

        Record u = db.fetchOne('select username, is_admin from sd_user where user_id = ?', userId)
        if (u == null)
            throw new Exception('No such user.')

        if (replace)
            db.execute('delete from admin_role_assignment where user_id = ?', userId)

        if (db.fetchOne('select user_id from admin_role_assignment where user_id = ? and admin_role_id = ?',
                        userId, role.getInt('admin_role_id')) == null) {
            Record a = db.newRecord('admin_role_assignment')
            a.set('user_id', userId)
            a.set('admin_role_id', role.getInt('admin_role_id'))
            a.addRecord()
        }

        //  Holding a role means nothing if the account cannot reach the console,
        //  so granting one grants that too.  The alternative is an administrator
        //  who has been given a role and still cannot sign in, with nothing
        //  saying why.
        if (!Boolean.TRUE.equals(u.getBoolean('is_admin'))) {
            Record ur = db.fetchOne('select * from sd_user where user_id = ?', userId)
            ur.set('is_admin', true)
            ur.update()
        }

        Audit.admin(db, Audit.USER_MODIFIED, servlet.getUserData().getUsername(),
                    'USER', u.getString('username'),
                    'Given the ' + role.getString('name') + ' role.')
        outjson.put('ok', true)
    }

    /**
     * Take a role away.
     *
     * Removing the last role also removes console access, because an
     * administrator with no role can sign in and do nothing -- which looks like
     * a broken console rather than a decision somebody made.
     */
    void revoke(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int actorId = servlet.getUserData().getUserId()
        AdminRoles.require(db, actorId, AdminRoles.MANAGE_ADMINS)

        int userId = injson.getInt('userId')
        String code = injson.getString('role')

        Record u = db.fetchOne('select username from sd_user where user_id = ?', userId)
        if (u == null)
            throw new Exception('No such user.')

        //  The last System Administrator may not be removed, by anyone,
        //  including themselves.  There has to be somebody who can change
        //  server settings and other administrators, or the installation is
        //  locked out of its own configuration with no way back.
        if (AdminRoles.SYSTEM_ADMINISTRATOR.equals(code)) {
            long others = db.fetchCount('select a.user_id from admin_role_assignment a'
                                      + ' join admin_role r on r.admin_role_id = a.admin_role_id'
                                      + ' join sd_user u on u.user_id = a.user_id'
                                      + ' where r.code = ? and a.user_id <> ? and u.enabled = true',
                                        AdminRoles.SYSTEM_ADMINISTRATOR, userId)
            if (others == 0)
                throw new Exception('That is the last System Administrator.  Give the role to '
                                  + 'somebody else first, or this installation would have nobody '
                                  + 'who can change settings or administrators.')
        }

        db.execute('delete from admin_role_assignment a using admin_role r'
                 + ' where a.admin_role_id = r.admin_role_id and a.user_id = ? and r.code = ?',
                   userId, code)

        if (db.fetchOne('select user_id from admin_role_assignment where user_id = ?', userId) == null) {
            Record ur = db.fetchOne('select * from sd_user where user_id = ?', userId)
            ur.set('is_admin', false)
            ur.update()
        }

        Audit.admin(db, Audit.USER_MODIFIED, servlet.getUserData().getUsername(),
                    'USER', u.getString('username'), 'Role ' + code + ' removed.')
        outjson.put('ok', true)
    }
}
