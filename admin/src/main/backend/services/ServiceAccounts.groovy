package services

import com.tuxdom.api.ApiCredentials
import com.tuxdom.api.ApiScopes
import com.tuxdom.audit.Audit
import com.tuxdom.auth.AdminRoles
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import org.kissweb.restServer.ProcessServlet

/**
 * Identities used by software rather than people, and their API credentials.
 *
 * Version 2 plan sections 31 and 32.
 *
 * A service account is never a POSIX user here -- see Migration013 for why the
 * "cannot log in interactively" guarantee is structural rather than a flag.
 * Nothing in this file can create a login, because there is no code path from
 * this table to a policy document.
 */
class ServiceAccounts {

    /**
     * Every service account, with its credentials.
     *
     * Never returns a token.  There is nothing to return: only the SHA-256 is
     * stored.
     */
    void list(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_USERS)
        JSONArray arr = new JSONArray()
        for (Record a : db.fetchAll('select * from service_account order by name')) {
            int id = a.getInt('service_account_id')
            JSONObject o = new JSONObject()
            o.put('serviceAccountId', id)
            o.put('name', a.getString('name'))
            o.put('purpose', a.getString('purpose'))
            o.put('enabled', a.getBoolean('enabled'))
            o.put('expires', a.getDateOnly('expires')?.toString() ?: '')
            o.put('expired', isExpired(a.getDateOnly('expires')))
            //  Section 31: "clearly identified as non-human identities".  Said
            //  in the data rather than left to each screen to remember.
            o.put('kind', 'SERVICE_ACCOUNT')
            o.put('canLogIn', false)

            JSONArray creds = new JSONArray()
            for (Record c : db.fetchAll('select * from api_credential where service_account_id = ?'
                                      + ' order by created desc', id)) {
                JSONObject co = new JSONObject()
                co.put('apiCredentialId', c.getInt('api_credential_id'))
                co.put('name', c.getString('name'))
                co.put('tokenPrefix', c.getString('token_prefix') + '...')
                co.put('scopes', c.getString('scopes'))
                co.put('expires', c.getDateOnly('expires')?.toString() ?: '')
                co.put('created', c.getDateTime('created')?.toString() ?: '')
                co.put('lastUsed', c.getDateTime('last_used')?.toString() ?: 'never')
                co.put('revoked', c.getDateTime('revoked') != null)
                creds.put(co)
            }
            o.put('credentials', creds)
            arr.put(o)
        }
        outjson.put('accounts', arr)
    }

    /**
     * The permissions a credential may be given.
     */
    void scopes(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        JSONArray arr = new JSONArray()
        for (ApiScopes.Scope s : ApiScopes.all()) {
            JSONObject o = new JSONObject()
            o.put('name', s.name)
            o.put('label', s.label)
            o.put('help', s.help)
            arr.put(o)
        }
        outjson.put('scopes', arr)
        //  Stated rather than implied.  A console that shows four read
        //  permissions and no write ones should say that is the whole list, not
        //  leave an administrator hunting for the section that grants writing.
        outjson.put('note', 'Every API permission is read-only.  This server does not '
                          + 'offer a credential that can change anything.')
    }

    /**
     * Create a service account.
     */
    void create(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_USERS)
        String name    = (injson.getString('name', '') ?: '').trim()
        String purpose = (injson.getString('purpose', '') ?: '').trim()

        if (!name.matches('[a-z][a-z0-9_-]{1,63}'))
            throw new Exception('A service account name uses lower-case letters, digits, '
                              + 'underscore and hyphen, and starts with a letter.')
        //  Required, not optional.  Section 31 asks for an explicit purpose, and
        //  the reason to enforce it is the service account nobody can safely
        //  delete two years later because nobody remembers what it was for.
        if (purpose.isEmpty())
            throw new Exception('Say what this service account is for.  It is the only thing '
                              + 'that will explain it to whoever finds it later.')
        if (db.fetchOne('select service_account_id from service_account where name = ?', name) != null)
            throw new Exception('There is already a service account called "' + name + '".')
        if (db.fetchOne('select user_id from sd_user where username = ?', name) != null)
            throw new Exception('There is already a person with that login name.')

        Record r = db.newRecord('service_account')
        r.set('name', name)
        r.set('purpose', purpose)
        r.set('created_by', servlet.getUserData().getUsername())
        String expires = (injson.getString('expires', '') ?: '').trim()
        if (!expires.isEmpty())
            r.setDateTime('expires', java.sql.Date.valueOf(expires))
        r.addRecord()

        Audit.admin(db, Audit.USER_CREATED, servlet.getUserData().getUsername(),
                    'SVC_ACCOUNT', name, 'Service account created: ' + purpose)
        Record saved = db.fetchOne('select service_account_id from service_account where name = ?', name)
        outjson.put('serviceAccountId', saved.getInt('service_account_id'))
    }

    /**
     * Enable, disable, or set an expiry.
     */
    void update(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_USERS)
        int id = injson.getInt('serviceAccountId')
        Record a = db.fetchOne('select * from service_account where service_account_id = ?', id)
        if (a == null)
            throw new Exception('No such service account.')

        if (injson.has('enabled'))
            a.set('enabled', injson.getBoolean('enabled', true))
        if (injson.has('purpose')) {
            String p = (injson.getString('purpose', '') ?: '').trim()
            if (p.isEmpty())
                throw new Exception('A service account still needs a purpose.')
            a.set('purpose', p)
        }
        if (injson.has('expires')) {
            String e = (injson.getString('expires', '') ?: '').trim()
            if (e.isEmpty())
                a.set('expires', null)
            else
                a.setDateTime('expires', java.sql.Date.valueOf(e))
        }
        a.update()

        Audit.admin(db, Audit.USER_MODIFIED, servlet.getUserData().getUsername(),
                    'SVC_ACCOUNT', a.getString('name'), 'Service account updated.')
        outjson.put('ok', true)
    }

    /**
     * Issue a credential.  The token is returned here and never again.
     */
    void issueCredential(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_USERS)
        int id = injson.getInt('serviceAccountId')
        String name = (injson.getString('name', '') ?: '').trim()
        String scopeCsv = (injson.getString('scopes', '') ?: '').trim()

        Record a = db.fetchOne('select * from service_account where service_account_id = ?', id)
        if (a == null)
            throw new Exception('No such service account.')
        if (name.isEmpty())
            throw new Exception('Give the credential a name, so it can be recognised later.')

        Set<String> scopes = ApiScopes.parse(scopeCsv)
        if (scopes.isEmpty())
            throw new Exception('Choose at least one permission.  A credential with no '
                              + 'permissions can do nothing, which is not the same as safe -- '
                              + 'it is a secret to look after for no benefit.')

        java.util.Date expires = null
        String e = (injson.getString('expires', '') ?: '').trim()
        if (!e.isEmpty())
            expires = java.sql.Date.valueOf(e)

        ApiCredentials.Issued issued = ApiCredentials.issue(db, id, name,
                                                            String.join(',', scopes),
                                                            expires,
                                                            servlet.getUserData().getUsername())

        //  The token goes in the response and NOWHERE else.  Not the audit
        //  detail, not a log line: an audit trail that records secrets is a
        //  second copy of every secret, in the one table most likely to be
        //  exported wholesale.
        Audit.admin(db, Audit.CREDENTIAL_RESET, servlet.getUserData().getUsername(),
                    'API_CRED', a.getString('name'),
                    'Issued API credential "' + name + '" with ' + String.join(', ', scopes))

        outjson.put('token', issued.token)
        outjson.put('apiCredentialId', issued.credentialId)
        outjson.put('warning', 'This is the only time this token will be shown.  Copy it now; '
                             + 'if it is lost, issue another and revoke this one.')
    }

    /**
     * Revoke a credential.  Immediate: the next request with it fails.
     */
    void revokeCredential(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_USERS)
        int id = injson.getInt('apiCredentialId')
        Record c = db.fetchOne('select * from api_credential where api_credential_id = ?', id)
        if (c == null)
            throw new Exception('No such credential.')
        c.setDateTime('revoked', new java.util.Date())
        c.update()

        Record a = db.fetchOne('select name from service_account where service_account_id = ?',
                               c.getInt('service_account_id'))
        Audit.admin(db, Audit.CREDENTIAL_RESET, servlet.getUserData().getUsername(),
                    'API_CRED', a == null ? '?' : a.getString('name'),
                    'Revoked API credential "' + c.getString('name') + '"')
        outjson.put('ok', true)
    }

    /**
     * Delete a service account and every credential it had.
     */
    void remove(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_USERS)
        int id = injson.getInt('serviceAccountId')
        Record a = db.fetchOne('select name from service_account where service_account_id = ?', id)
        if (a == null) {
            outjson.put('ok', true)
            return
        }
        String name = a.getString('name')
        db.execute('delete from service_account where service_account_id = ?', id)
        Audit.admin(db, Audit.USER_DELETED, servlet.getUserData().getUsername(),
                    'SVC_ACCOUNT', name, 'Service account deleted with its credentials.')
        outjson.put('ok', true)
    }

    private static boolean isExpired(java.util.Date d) {
        return d != null && d.before(new java.util.Date())
    }
}
