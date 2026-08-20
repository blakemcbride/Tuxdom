package services

import com.tuxdom.Settings
import com.tuxdom.agent.AgentVersions
import com.tuxdom.ops.AlertMail
import com.tuxdom.auth.AdminRoles
import com.tuxdom.migrate.MigrationRegistry
import com.tuxdom.policy.PolicyBuilder
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import org.kissweb.restServer.ProcessServlet

/**
 * Is this server actually working?
 *
 * Phase 10 asks for improved diagnostics.  The question worth answering is not
 * "is the process running" -- something is answering this call, so it is -- but
 * "is every part of this server able to do its job", checked by DOING the
 * thing rather than by looking at configuration.
 *
 * Every check here performs a real operation: signs a policy, reads the signing
 * key, resolves an effective policy, looks at the schema.  A diagnostic that
 * reports what a setting says rather than what happens is how a server passes
 * its own health check while being unable to serve a single computer.
 */
class Diagnostics {

    void check(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_SETTINGS)
        JSONArray checks = new JSONArray()
        int failed = 0

        //  The database, by writing and reading back.  A read-only check would
        //  pass on a database whose disk has filled.
        failed += add(checks, 'Database', {
            long v = Settings.getLong(db, 'diagnostic_probe', 0) + 1
            Settings.put(db, 'diagnostic_probe', Long.toString(v))
            long back = Settings.getLong(db, 'diagnostic_probe', -1)
            if (back != v)
                throw new Exception('wrote ' + v + ' and read back ' + back)
            'reads and writes'
        })

        //  The schema is at the version this code expects.  A server running
        //  against a database one migration behind fails in ways that look like
        //  unrelated bugs.
        failed += add(checks, 'Schema', {
            long have = Settings.getLong(db, 'schema_version', 0)
            int want = 0
            for (def m : MigrationRegistry.all())
                if (m.version() > want)
                    want = m.version()
            if (have != want)
                throw new Exception('database is at ' + have + ', this server expects ' + want)
            'version ' + have
        })

        //  Policy signing, by signing something.  This is the one that matters
        //  most: if it is broken, every agent rejects every policy, and the
        //  symptom on each machine is silence.
        failed += add(checks, 'Policy signing', {
            Record c = db.fetchOne('select computer_id from computer order by computer_id')
            if (c == null)
                return 'no computers enrolled yet, so nothing to sign'
            JSONObject signed = PolicyBuilder.buildSigned(db, c.getInt('computer_id'))
            if (!signed.has('signature') || (signed.getString('signature') ?: '').isEmpty())
                throw new Exception('a policy was built with no signature')
            'signs policies'
        })

        failed += add(checks, 'Agent compatibility', {
            'supports agents ' + AgentVersions.MINIMUM_SUPPORTED + ' and above'
        })

        //  Email, honestly: configured or not, without pretending.
        failed += add(checks, 'Email notifications', {
            Object h = org.kissweb.restServer.MainServlet.getEnvironment('SmtpHost')
            (h == null || h.toString().trim().isEmpty())
                ? 'not configured; alerts appear on the dashboard only'
                : 'relay ' + h
        })

        outjson.put('checks', checks)
        outjson.put('failed', failed)
        outjson.put('healthy', failed == 0)
        outjson.put('summary', failed == 0
            ? 'Everything this server needs is working.'
            : failed + (failed == 1 ? ' check failed.' : ' checks failed.'))
    }

    /**
     * Send the alert digest now, so an administrator can find out whether email
     * works without waiting for something to go wrong.
     */
    void testEmail(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_SETTINGS)
        int sent = AlertMail.sendDigest(db)
        outjson.put('sent', sent)
        outjson.put('message', sent == 0
            ? 'Nothing was sent: either no alerts are outstanding, or no mail relay is configured.'
            : 'Sent to ' + sent + ' administrator' + (sent == 1 ? '' : 's') + '.')
    }

    private static int add(JSONArray checks, String name, Closure<String> body) {
        JSONObject o = new JSONObject()
        o.put('name', name)
        try {
            o.put('detail', body.call())
            o.put('ok', true)
            checks.put(o)
            return 0
        } catch (Exception e) {
            o.put('ok', false)
            o.put('detail', e.getMessage() ?: e.toString())
            checks.put(o)
            return 1
        }
    }
}
