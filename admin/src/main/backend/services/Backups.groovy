package services

import com.tuxdom.audit.Audit
import com.tuxdom.auth.AdminRoles
import com.tuxdom.ops.Backups as Ops
import org.kissweb.database.Connection
import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import org.kissweb.restServer.ProcessServlet

/**
 * Backups, from the console.
 *
 * The day-to-day value here is not the buttons -- it is being able to see that
 * the backups are good without restoring one to find out.  A backup missing the
 * policy signing key restores cleanly and silently strands every enrolled
 * computer; one missing the Kerberos master key restores to a realm nobody can
 * open.  Both are visible in the manifest, and neither is visible any other way.
 */
class Backups {

    /**
     * What backups exist, and when the last one ran.
     */
    void list(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_SETTINGS)

        Ops.Result r = Ops.list()
        JSONArray arr = new JSONArray()
        if (r.ok) {
            for (String line : r.output.split('\n')) {
                String[] p = line.split('\t')
                if (p.length < 3)
                    continue
                JSONObject o = new JSONObject()
                o.put('name', p[0])
                o.put('bytes', Long.parseLong(p[1]))
                o.put('when', Long.parseLong(p[2]) * 1000L)
                arr.put(o)
            }
        }
        outjson.put('backups', arr)
        outjson.put('ok', r.ok)
        outjson.put('summary', !r.ok ? 'This server cannot reach its backup helper.'
                             : arr.length() == 0 ? 'There are no backups on this server.'
                             : arr.length() + ' backup(s), newest first.')
        if (!r.ok)
            outjson.put('detail', r.output)
    }

    /**
     * Take one now.
     */
    void backupNow(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_SETTINGS)
        String actor = servlet.getUserData().getUsername()

        Ops.Result r = Ops.backupNow()
        Audit.admin(db, Audit.SETTING_CHANGED, actor, 'SERVER', 'backup',
                    r.ok ? 'took a backup from the console' : 'a console backup failed')
        outjson.put('ok', r.ok)
        outjson.put('output', r.output)
    }

    /**
     * Say what is inside a backup, without restoring it.
     */
    void verify(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_SETTINGS)
        String name = (injson.getString('name', '') ?: '').trim()

        Ops.Result r = Ops.verify(name)
        outjson.put('ok', r.ok)
        outjson.put('manifest', r.output)

        //  Turned into plain answers rather than left as a file for somebody to
        //  read: these two lines are the difference between a backup that works
        //  and one that looks like it does.
        boolean signing = r.output.contains('signing_key_included: yes')
        boolean krbDb = r.output.contains('kerberos: included')
        boolean krbKey = r.output.contains('kerberos_master_key: included')
        outjson.put('signingKeyIncluded', signing)
        outjson.put('kerberosIncluded', krbDb)

        List<String> warnings = []
        if (r.ok && !signing) {
            warnings.add('This backup has no policy signing key.  Restoring it would require every'
                       + ' computer to enroll again.')
        }
        if (r.ok && krbDb && !krbKey) {
            warnings.add('This backup has a Kerberos database but not its master key, so the realm'
                       + ' could not be opened after restoring.')
        }
        outjson.put('warnings', new JSONArray(warnings))
    }

    /**
     * Replace this server's data with a backup.
     *
     * The caller must repeat the archive's name.  That is not ceremony: this is
     * the one operation whose blast radius is the entire organization, and a
     * dialog somebody clicks through without reading is not a decision.
     */
    void restore(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_SETTINGS)
        String actor = servlet.getUserData().getUsername()
        String name = (injson.getString('name', '') ?: '').trim()
        String confirm = (injson.getString('confirm', '') ?: '').trim()

        if (name.isEmpty())
            throw new Exception('Say which backup.')
        if (confirm != name) {
            throw new Exception('To restore, type the backup\'s name exactly:  ' + name)
        }

        //  Audited BEFORE it runs, because afterwards this database is the one
        //  from the backup -- and will contain no record that a restore
        //  happened at all.  The line survives in the journal even though the
        //  table it was written to is about to be replaced.
        Audit.admin(db, Audit.SETTING_CHANGED, actor, 'SERVER', 'restore',
                    'restoring this server from ' + name + '; every session will end')

        Ops.Result r = Ops.restore(name)
        outjson.put('ok', r.ok)
        outjson.put('output', r.output)
        outjson.put('note', 'The server has been restored and must be restarted before it is used'
                          + ' again.  Everyone, including you, has been signed out.')
    }
}
