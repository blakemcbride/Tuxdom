package services

import com.tuxdom.Settings as SysSettings
import com.tuxdom.audit.Audit
import com.tuxdom.auth.AdminRoles
import com.tuxdom.auth.SshKeys as Keys
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import org.kissweb.restServer.ProcessServlet

/**
 * A person's SSH public keys.
 *
 * Version 2 plan section 9.  Registering a key is self-service -- it is the
 * public half, and requiring an administrator for it is the thing that makes
 * people copy authorized_keys files around by hand instead.
 *
 * Whether those keys open any particular server is a separate question, decided
 * by access rules with the SSH permission.  Registering a key grants nothing.
 */
class SshKeys {

    /**
     * The caller's own keys.
     */
    void mine(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int userId = servlet.getUserData().getUserId()
        outjson.put('keys', listFor(db, userId))

        Record u = db.fetchOne('select ssh_enabled from sd_user where user_id = ?', userId)
        outjson.put('sshEnabled', u != null && Boolean.TRUE.equals(u.getBoolean('ssh_enabled')))
    }

    /**
     * Register a key for the caller.
     */
    void add(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int userId = servlet.getUserData().getUserId()
        String username = servlet.getUserData().getUsername()
        String label = (injson.getString('label', '') ?: '').trim()
        String text = injson.getString('key', null)

        if (label.isEmpty())
            label = 'Key'
        if (label.length() > 64)
            label = label.substring(0, 64)

        Keys.Parsed p
        try {
            p = Keys.parse(text)
        } catch (Keys.Invalid e) {
            //  The message is written for the person pasting, so it goes back
            //  unchanged rather than being replaced by something generic.
            outjson.put('ok', false)
            outjson.put('message', e.getMessage())
            return
        }

        if (db.fetchOne('select ssh_public_key_id from ssh_public_key where user_id = ? and fingerprint = ?',
                        userId, p.fingerprint) != null) {
            outjson.put('ok', false)
            outjson.put('message', 'That key is already registered on your account.')
            return
        }

        Record r = db.newRecord('ssh_public_key')
        r.set('user_id', userId)
        r.set('label', label)
        r.set('key_type', p.type)
        r.set('public_key', p.body)
        r.set('fingerprint', p.fingerprint)
        r.addRecord()

        //  Keys travel in the policy snapshot, so a change that did not bump the
        //  version would reach computers that check in later and not the ones
        //  already out there.
        SysSettings.bumpPolicyVersion(db)

        Audit.log(db, Audit.SSH_KEY_ADDED, Audit.ACTOR_USER, username, 'USER', username, null,
                  servlet?.getRemoteAddr(), Audit.RESULT_SUCCESS,
                  'Registered SSH key "' + label + '" (' + p.fingerprint + ').')
        outjson.put('ok', true)
        outjson.put('fingerprint', p.fingerprint)
    }

    /**
     * Remove one of the caller's own keys.
     *
     * Section 9.2: removing a key centrally stops it working on managed
     * computers at the next policy refresh.
     */
    void remove(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int userId = servlet.getUserData().getUserId()
        String username = servlet.getUserData().getUsername()
        int keyId = injson.getInt('keyId')

        Record r = db.fetchOne('select * from ssh_public_key where ssh_public_key_id = ?', keyId)
        if (r == null || r.getInt('user_id') != userId) {
            outjson.put('ok', false)
            outjson.put('message', 'That is not one of your keys.')
            return
        }
        String label = r.getString('label')
        String fp = r.getString('fingerprint')
        r.delete()
        SysSettings.bumpPolicyVersion(db)

        Audit.log(db, Audit.SSH_KEY_REMOVED, Audit.ACTOR_USER, username, 'USER', username, null,
                  servlet?.getRemoteAddr(), Audit.RESULT_SUCCESS,
                  'Removed SSH key "' + label + '" (' + fp + ').')
        outjson.put('ok', true)
    }

    /**
     * An administrator revokes somebody else's key.
     *
     * Separate from {@link #remove}, which is self-service and deliberately
     * refuses to touch a key belonging to anybody but the caller.
     *
     * Without this an administrator whose employee has just lost a laptop has
     * only one lever -- switching that person's SSH access off entirely -- which
     * also stops the keys that are not compromised, on the machines they still
     * need. The acceptance demonstration found it: the plan asks the
     * administrator to revoke Bob's key, and there was no way to do it.
     *
     * Recorded as an administrator's action against the key's owner, not as the
     * owner removing their own key, because months later the difference between
     * "they retired it" and "we revoked it" is the whole story.
     */
    void revoke(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_USERS)
        String adminName = servlet.getUserData().getUsername()
        int keyId = injson.getInt('keyId')

        Record r = db.fetchOne('select * from ssh_public_key where ssh_public_key_id = ?', keyId)
        if (r == null) {
            outjson.put('ok', false)
            outjson.put('message', 'That key no longer exists.')
            return
        }
        Record owner = db.fetchOne('select username from sd_user where user_id = ?', r.getInt('user_id'))
        String who = owner == null ? '?' : owner.getString('username')
        String label = r.getString('label')
        String fp = r.getString('fingerprint')
        r.delete()
        SysSettings.bumpPolicyVersion(db)

        Audit.log(db, Audit.SSH_KEY_REMOVED, Audit.ACTOR_ADMIN, adminName, 'USER', who, null,
                  servlet?.getRemoteAddr(), Audit.RESULT_SUCCESS,
                  'Revoked ' + who + '\'s SSH key "' + label + '" (' + fp + ').')
        outjson.put('ok', true)
        outjson.put('username', who)
    }

    /**
     * An administrator's view of somebody's keys.
     */
    void forUser(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.VIEW)
        int userId = injson.getInt('userId')
        outjson.put('keys', listFor(db, userId))
        Record u = db.fetchOne('select ssh_enabled from sd_user where user_id = ?', userId)
        outjson.put('sshEnabled', u != null && Boolean.TRUE.equals(u.getBoolean('ssh_enabled')))
    }

    /**
     * Switch all of somebody's SSH access on or off.
     *
     * Section 9.2 asks for exactly this, and asks for it to be separate from
     * disabling the account: a person who must not reach servers over SSH today
     * may still need to log in to the machine on their desk.
     */
    void setEnabled(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_USERS)
        int userId = injson.getInt('userId')
        boolean on = injson.getBoolean('enabled')

        Record u = db.fetchOne('select * from sd_user where user_id = ?', userId)
        if (u == null)
            throw new Exception('No such user.')
        u.set('ssh_enabled', on)
        u.update()
        SysSettings.bumpPolicyVersion(db)

        Audit.admin(db, on ? Audit.SSH_ENABLED : Audit.SSH_DISABLED,
                    servlet.getUserData().getUsername(), 'USER', u.getString('username'),
                    on ? 'SSH access switched on.'
                       : 'All SSH access switched off.  Their desktop login is unaffected.')
        outjson.put('ok', true)
    }

    private static JSONArray listFor(Connection db, int userId) throws Exception {
        JSONArray arr = new JSONArray()
        for (Record r : db.fetchAll('''select ssh_public_key_id, label, key_type, fingerprint, created, last_used
                                         from ssh_public_key where user_id = ? order by created''', userId)) {
            JSONObject o = new JSONObject()
            o.put('keyId', r.getInt('ssh_public_key_id'))
            o.put('label', r.getString('label'))
            o.put('type', r.getString('key_type'))
            o.put('fingerprint', r.getString('fingerprint'))
            Date c = r.getDateTime('created')
            o.put('created', c == null ? 0L : c.getTime())
            arr.put(o)
        }
        return arr
    }
}
