package services

import com.tuxdom.Settings as SysSettings
import com.tuxdom.audit.Audit
import com.tuxdom.auth.AdminRoles
import com.tuxdom.auth.Kerberos as Krb
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import org.kissweb.restServer.ProcessServlet

/**
 * The organization's Kerberos realm, from the console.
 *
 * One screen, two questions -- what is the realm called, and what name will
 * computers reach it by -- and then nothing further for a person to do.  That
 * is the entire claim this phase makes, and tests/vm/kerberos-test.sh is what
 * decides whether it is true.
 */
class Kerberos {

    /**
     * What state the realm is in.
     */
    void status(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.VIEW)
        String realm = Krb.realm(db)
        outjson.put('realm', realm ?: '')
        outjson.put('kdcHost', Krb.kdcHost(db) ?: '')
        outjson.put('configured', realm != null)

        Krb.Result r = Krb.status()
        outjson.put('helperOk', r.ok)
        //  Parsed into plain answers rather than handed over raw: an
        //  administrator should not have to read a KDC's status output.
        boolean dbPresent = r.output.contains('database=present')
        boolean running = r.output.contains('kdc=active')
        outjson.put('databasePresent', dbPresent)
        outjson.put('running', running)
        outjson.put('summary', !r.ok      ? 'This server cannot manage Kerberos.  The helper did not run.'
                             : !dbPresent ? 'No realm has been created on this server yet.'
                             : running    ? 'The realm is running.'
                                          : 'The realm exists but the KDC is not running.')
        if (!r.ok && r.error)
            outjson.put('detail', r.error)
    }

    /**
     * Create the realm.
     *
     * MANAGE_SETTINGS: this is the most consequential single action in the
     * product -- it creates a credential database every machine will depend on,
     * and a master key that must be backed up from this moment on.
     */
    void createRealm(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_SETTINGS)
        String actor = servlet.getUserData().getUsername()

        String realm = (injson.getString('realm', '') ?: '').trim().toUpperCase()
        String kdcHost = (injson.getString('kdcHost', '') ?: '').trim()

        if (!(realm ==~ /^[A-Z0-9][A-Z0-9.\-]{1,253}$/))
            throw new Exception('A realm name looks like an upper-case domain, for example ACME.INTERNAL.')
        if (!(kdcHost ==~ /^[a-zA-Z0-9][a-zA-Z0-9._\-]{0,253}$/))
            throw new Exception('That is not a valid host name.')
        //  The prerequisite that catches everybody.  A realm whose KDC is named
        //  by IP address cannot work: Kerberos principals are built from host
        //  NAMES, and every later failure will say something other than this.
        if (kdcHost ==~ /^\d+\.\d+\.\d+\.\d+$/) {
            throw new Exception('Kerberos needs a host name, not an IP address.  Give this server a name'
                              + ' that its computers can resolve, and use that.')
        }

        String existing = Krb.realm(db)
        if (existing != null && existing != realm) {
            throw new Exception('This server already runs the realm ' + existing + '.  A second realm'
                              + ' cannot be created here; every machine and every principal belongs to'
                              + ' the first one.')
        }

        Krb.Result r = Krb.createRealm(realm, kdcHost)
        if (!r.ok)
            throw new Exception('The realm could not be created.  ' + (r.error ?: ''))

        SysSettings.put(db, Krb.REALM_SETTING, realm)
        SysSettings.put(db, Krb.KDC_SETTING, kdcHost)

        int provisioned = Krb.provisionExistingUsers(db, realm)

        Audit.admin(db, Audit.SETTING_CHANGED, actor, 'SETTING', 'kerberos_realm',
                    'created the Kerberos realm ' + realm + ' with its KDC at ' + kdcHost)

        outjson.put('ok', true)
        outjson.put('realm', realm)
        outjson.put('created', r.output.contains('already-present') ? false : true)
        outjson.put('principalsCreated', provisioned)
        //  Said at the moment of creation, because it is true from now on and
        //  there is no later moment when anybody would think to ask.
        outjson.put('warning', 'Back up ' + '/var/kerberos/krb5kdc' + ' on this server, including the'
                             + ' hidden master key file.  Without it, every Kerberos credential in the'
                             + ' organization is unrecoverable.')
        outjson.put('note', provisioned + ' existing user(s) were given a principal.  They can use'
                          + ' Kerberos from the next time they set their password: their current'
                          + ' passwords are stored as one-way hashes and cannot be copied into the realm.')
    }
    /**
     * What is wrong with the realm, in sentences.
     *
     * Every finding here exists because its natural failure reports something
     * other than its cause.  A clock five minutes out makes every Kerberos
     * operation fail with a message about credentials; a keytab whose key no
     * longer matches makes one machine fail with a message about tickets; a
     * principal with no account behind it is invisible until somebody uses it.
     * An administrator should learn these from a list, not from a week of
     * debugging the wrong thing.
     */
    void health(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.VIEW)
        JSONArray findings = new JSONArray()
        String realm = Krb.realm(db)

        if (realm == null) {
            outjson.put('realm', '')
            outjson.put('findings', findings)
            outjson.put('ok', true)
            outjson.put('summary', 'This organization does not use Kerberos.')
            return
        }

        //  Is the KDC actually answering?  Everything else is moot if not, and
        //  the symptom people report is "I cannot log in to anything".
        Krb.Result st = Krb.status()
        boolean running = st.ok && st.output.contains('kdc=active')
        if (!running) {
            findings.put(finding('KDC_DOWN', 'serious',
                'The Kerberos server is not running.  People who already hold tickets can carry on'
              + ' until those expire; nobody can obtain a new one.'))
        }

        //  Principals with no account behind them.  Left by a deletion that
        //  could not reach the realm, and they outlive the person.
        if (running) {
            Krb.Result all = Krb.listPrincipals()
            if (all.ok) {
                List<String> orphans = []
                for (String line : all.output.split('\n')) {
                    String p = line.trim()
                    if (p.isEmpty() || p.contains('/'))
                        continue            // service and admin principals
                    String name = p.contains('@') ? p.substring(0, p.indexOf('@')) : p
                    if (name == 'K' || name == 'admin')
                        continue
                    if (db.fetchOne('select user_id from sd_user where username = ?', name) == null)
                        orphans.add(name)
                }
                if (!orphans.isEmpty()) {
                    findings.put(finding('ORPHAN_PRINCIPALS', 'attention',
                        orphans.size() + ' Kerberos principal(s) have no account here: '
                      + orphans.take(5).join(', ') + (orphans.size() > 5 ? ', and others' : '')
                      + '.  They can still obtain tickets.  Each is a deletion that did not reach'
                      + ' the realm.'))
                }
            }
        }

        //  People who cannot use Kerberos yet.  Not a fault -- it is what
        //  turning Kerberos on after the fact looks like -- but it is invisible
        //  otherwise.
        long pending = db.fetchCount('select 1 from sd_user where enabled = true and kerberos_pending = true')
        if (pending > 0) {
            findings.put(finding('PASSWORD_NOT_YET_SET', 'information',
                pending + ' person(s) predate this realm and cannot use Kerberos until they next set'
              + ' their password.  Their existing passwords are stored as one-way hashes and cannot'
              + ' be copied into it.'))
        }

        //  Clocks.  Kerberos refuses anything more than five minutes out and
        //  calls it an authentication failure, so a drifting clock sends an
        //  administrator to look at passwords.  Reported at four minutes, to
        //  leave a margin before things actually break.
        //
        //  Nothing extra is collected for this: every signed agent request
        //  already carries the agent's own timestamp, because the signature
        //  covers it to stop replays.
        List<String> drifting = []
        for (Record c : db.fetchAll("""select hostname, clock_offset_seconds
                                         from computer
                                        where enabled = true and clock_offset_seconds is not null
                                          and abs(clock_offset_seconds) > 240
                                        order by abs(clock_offset_seconds) desc""")) {
            drifting.add(c.getString('hostname') + ' (' + c.getInt('clock_offset_seconds') + 's)')
        }
        if (!drifting.isEmpty()) {
            findings.put(finding('CLOCK_SKEW', 'serious',
                drifting.size() + ' computer(s) have clocks more than four minutes from this server: '
              + drifting.take(5).join(', ') + '.  Kerberos refuses anything beyond five minutes and'
              + ' reports it as an authentication failure, not as a clock problem.'))
        }

        outjson.put('realm', realm)
        outjson.put('findings', findings)
        outjson.put('ok', findings.length() == 0)
        outjson.put('summary', findings.length() == 0
            ? 'The realm is healthy.'
            : findings.length() + ' thing(s) need attention.')
    }

    private static JSONObject finding(String code, String severity, String sentence) {
        JSONObject o = new JSONObject()
        o.put('code', code)
        o.put('severity', severity)
        o.put('sentence', sentence)
        return o
    }

}
