package services

import com.tuxdom.Settings
import com.tuxdom.agent.AgentVersions
import com.tuxdom.ops.Alerts
import com.tuxdom.policy.PolicyBuilder
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import org.kissweb.restServer.ProcessServlet

/**
 * Overall health, in the time it takes to read a screen.
 *
 * Version 2 plan section 41: "The administrator should be able to understand
 * overall health within seconds", with a worked example that is entirely counts
 * and exceptions.
 *
 * This screen existed in Version 1 and its shape is preserved: the front end
 * reads specific field names, and a dashboard that silently stops filling half
 * its panels is worse than one that was never built.  Version 2 ADDS the
 * aggregated alert list of section 34 alongside what was already there, rather
 * than replacing it.
 *
 * What is deliberately still absent is a chart.  Section 11.1 warns against
 * dashboards full of statistics; every number here is one an administrator
 * might act on, and the agent-version line is a sentence rather than a graph
 * for the same reason.
 */
class Dashboard {

    void summary(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {

        Record org = db.fetchOne('select name from organization order by organization_id')
        outjson.put('organization', org == null ? '' : org.getString('name'))

        outjson.put('usersActive',   (int) db.fetchCount('select user_id from sd_user where enabled = true'))
        outjson.put('usersDisabled', (int) db.fetchCount('select user_id from sd_user where enabled = false'))
        outjson.put('admins',        (int) db.fetchCount('select user_id from sd_user where is_admin = true and enabled = true'))
        outjson.put('groups',        (int) db.fetchCount('select group_id from sd_group'))

        //  Members of the synthetic sudo group, which is how sudo is granted.
        int sudoers = 0
        Record sg = db.fetchOne('select group_id from sd_group where name = ?', PolicyBuilder.SUDO_GROUP)
        if (sg != null)
            sudoers = (int) db.fetchCount('select user_id from user_group where group_id = ?', sg.getInt('group_id'))
        outjson.put('sudoers', sudoers)

        int computers = 0, online = 0, disabled = 0, cached = 0, healthy = 0
        Map<String, Integer> versions = new LinkedHashMap<>()
        for (Record c : db.fetchAll('select * from computer')) {
            if (!c.getBoolean('enabled')) {
                disabled++
                continue
            }
            computers++
            com.tuxdom.policy.Compliance.Status st = com.tuxdom.policy.Compliance.forComputer(db, c)
            if ('ONLINE' == st.reachability)
                online++
            if ('COMPLIANT' == st.compliance)
                healthy++
            if (Boolean.TRUE == c.getBoolean('has_cached_credentials'))
                cached++
            String v = c.getString('agent_version') ?: 'unknown'
            versions.put(v, (versions.get(v) ?: 0) + 1)
        }
        outjson.put('computers', computers)
        outjson.put('computersOnline', online)
        outjson.put('computersDisabled', disabled)
        outjson.put('computersWithCachedCredentials', cached)

        JSONArray agentVersions = new JSONArray()
        for (Map.Entry<String, Integer> e : versions.entrySet()) {
            JSONObject o = new JSONObject()
            o.put('version', e.key)
            o.put('computers', e.value)
            o.put('behind', 'unknown' != e.key
                            && AgentVersions.compare(e.key, AgentVersions.NEWEST_KNOWN) < 0)
            agentVersions.put(o)
        }
        outjson.put('agentVersions', agentVersions)

        outjson.put('failedLogins24h', (int) db.fetchCount(
            "select audit_event_id from audit_event where event_type = 'CONSOLE_LOGIN_FAIL'"
          + " and ts > CURRENT_TIMESTAMP - interval '24 hours'"))

        outjson.put('policyVersion', Settings.getLong(db, Settings.POLICY_VERSION, 1))
        outjson.put('schemaVersion', Settings.getLong(db, 'schema_version', 0))

        //  Backup: reported as unknown rather than guessed.  A dashboard that
        //  says "6 hours ago" because nothing told it otherwise is worse than
        //  one that admits it does not know.
        JSONObject backup = new JSONObject()
        String last = Settings.get(db, 'last_backup')
        backup.put('known', last != null && !last.trim().isEmpty())
        if (backup.getBoolean('known')) {
            backup.put('when', last)
            try {
                long ms = Long.parseLong(last.trim())
                backup.put('ageHours', (int) ((System.currentTimeMillis() - ms) / 3600000L))
            } catch (NumberFormatException ignored) {
                backup.put('ageHours', -1)
            }
        }
        outjson.put('backup', backup)

        //  The attention list the Version 1 screen renders, now fed by the
        //  Version 2 alert engine so there is ONE definition of "needs
        //  attention" rather than two that can disagree.
        JSONArray attention = new JSONArray()
        JSONArray alerts = new JSONArray()
        int security = 0
        for (Alerts.Alert a : Alerts.current(db)) {
            attention.put(a.sentence)
            JSONObject o = new JSONObject()
            o.put('kind', a.kind)
            o.put('count', a.count)
            o.put('sentence', a.sentence)
            o.put('action', a.action)
            o.put('category', a.category)
            alerts.put(o)
            if ('SECURITY' == a.category)
                security++
        }
        outjson.put('attention', attention)
        outjson.put('alerts', alerts)
        outjson.put('securityAlerts', security)

        JSONArray recent = new JSONArray()
        int seen = 0
        for (Record e : db.fetchAll("select event_type, actor_id, target_type, target_id, detail,"
                                  + " ts from audit_event where actor_type = 'ADMIN'"
                                  + " order by audit_event_id desc")) {
            if (seen++ >= 8)
                break
            JSONObject o = new JSONObject()
            o.put('ts', e.getDateTime('ts')?.getTime() ?: 0)
            o.put('eventType', e.getString('event_type'))
            o.put('actor', e.getString('actor_id') ?: '')
            o.put('targetType', e.getString('target_type') ?: '')
            o.put('target', e.getString('target_id') ?: '')
            o.put('detail', e.getString('detail') ?: '')
            recent.put(o)
        }
        outjson.put('recentChanges', recent)

        //  Version 2 additions, alongside everything above.
        JSONObject counts = new JSONObject()
        for (Map.Entry<String, Integer> e : Alerts.summary(db).entrySet())
            counts.put(e.key, e.value)
        outjson.put('counts', counts)

        outjson.put('allClear', alerts.length() == 0)
        outjson.put('headline', alerts.length() == 0
            ? 'Nothing needs attention.'
            : alerts.length() + (alerts.length() == 1 ? ' thing needs' : ' things need') + ' attention.')
    }
}
