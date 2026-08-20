package services

import com.tuxdom.Settings
import com.tuxdom.agent.AgentReleases
import com.tuxdom.agent.AgentRollout
import com.tuxdom.agent.AgentVersions
import com.tuxdom.audit.Audit
import com.tuxdom.auth.AdminRoles
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import org.kissweb.restServer.ProcessServlet

/**
 * Coordinating agent upgrades.
 *
 * Version 2 plan sections 25 to 27.
 *
 * The two administrator choices from section 25 -- "install automatically" or
 * "notify me first" -- are one setting, and the staged rollout is a list of
 * stages with a number saying how far it has been advanced. Advancing is an
 * explicit act: there is no scheduler here, because an upgrade that begins at
 * 2am because a row said so is an upgrade nobody is watching, and this is the
 * one feature in the system that can take a fleet's logins away.
 */
class AgentUpdates {

    /**
     * Published releases, the current mode, the rollout, and where every
     * computer stands.
     */
    void status(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        JSONArray rels = new JSONArray()
        for (Record r : db.fetchAll('select * from agent_release order by platform, version')) {
            JSONObject o = new JSONObject()
            o.put('agentReleaseId', r.getInt('agent_release_id'))
            o.put('version', r.getString('version'))
            o.put('platform', r.getString('platform'))
            o.put('filename', r.getString('filename'))
            o.put('sha256', r.getString('sha256'))
            o.put('sizeBytes', r.getLong('size_bytes') ?: 0)
            o.put('minUpgradeFrom', r.getString('min_upgrade_from') ?: '')
            o.put('present', AgentReleases.fileFor(r.getString('filename'))?.isFile() ?: false)
            rels.put(o)
        }
        outjson.put('releases', rels)

        String mode = Settings.get(db, AgentRollout.UPDATE_MODE)
        outjson.put('mode', (mode == null || mode.trim().isEmpty()) ? 'NOTIFY' : mode)
        outjson.put('rolloutStage', Settings.getLong(db, AgentRollout.ROLLOUT_STAGE, 0))

        JSONArray stages = new JSONArray()
        for (Record st : db.fetchAll('select * from agent_rollout_stage order by stage_order')) {
            JSONObject o = new JSONObject()
            o.put('agentRolloutStageId', st.getInt('agent_rollout_stage_id'))
            o.put('stageOrder', st.getInt('stage_order'))
            o.put('targetType', st.getString('target_type'))
            o.put('targetId', st.getInt('target_id') ?: 0)
            o.put('describes', describeTarget(db, st.getString('target_type'), st.getInt('target_id')))
            stages.put(o)
        }
        outjson.put('stages', stages)

        //  Section 27: "the administration console should clearly identify
        //  agents approaching unsupported versions."  Reported per computer,
        //  with the sentence, so the console never has to re-derive the rule.
        JSONArray comps = new JSONArray()
        for (Record c : db.fetchAll('select * from computer order by hostname')) {
            int id = c.getInt('computer_id')
            String v = c.getString('agent_version')
            AgentRollout.Offer offer = AgentRollout.forComputer(db, id)
            JSONObject o = new JSONObject()
            o.put('computerId', id)
            o.put('hostname', c.getString('hostname'))
            o.put('agentVersion', v ?: '')
            o.put('support', AgentVersions.supportFor(v).name())
            o.put('supportSentence', AgentVersions.sentenceFor(v) ?: '')
            o.put('offered', offer.release == null ? '' : offer.release.getString('version'))
            o.put('why', offer.why ?: '')
            comps.put(o)
        }
        outjson.put('computers', comps)

        outjson.put('minimumSupported', AgentVersions.MINIMUM_SUPPORTED)
        outjson.put('newestKnown', AgentVersions.NEWEST_KNOWN)
    }

    /**
     * Publish a package that is already in the release directory.
     *
     * The hash is computed here, from the file, rather than accepted from the
     * caller.  A hash somebody types is a hash that can be wrong, and this one
     * is the only thing standing between an agent and installing whatever it
     * was handed.
     */
    void publish(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        String version  = (injson.getString('version', '') ?: '').trim()
        String platform = (injson.getString('platform', '') ?: '').trim()
        String filename = (injson.getString('filename', '') ?: '').trim()
        String minFrom  = (injson.getString('minUpgradeFrom', '') ?: '').trim()

        if (version.isEmpty() || platform.isEmpty() || filename.isEmpty())
            throw new Exception('A release needs a version, a platform, and a filename.')
        if (!(platform in ['fedora', 'debian']))
            throw new Exception('The platform is fedora or debian.')

        File f = AgentReleases.fileFor(filename)
        if (f == null)
            throw new Exception('"' + filename + '" is not a plain filename.')
        if (!f.isFile())
            throw new Exception('There is no file called "' + filename + '" in '
                              + AgentReleases.directory().getAbsolutePath() + '.')

        String sha = AgentReleases.sha256(f)

        db.execute('delete from agent_release where version = ? and platform = ?', version, platform)
        Record r = db.newRecord('agent_release')
        r.set('version', version)
        r.set('platform', platform)
        r.set('filename', filename)
        r.set('sha256', sha)
        r.set('size_bytes', f.length())
        if (!minFrom.isEmpty())
            r.set('min_upgrade_from', minFrom)
        r.set('notes', injson.getString('notes', '') ?: '')
        r.addRecord()

        //  Publishing changes what computers are told, so agents must refetch.
        Settings.bumpPolicyVersion(db)
        Audit.admin(db, Audit.AGENT_UPGRADED, servlet.getUserData().getUsername(),
                    'AGENT_RELEASE', version,
                    'Published agent ' + version + ' for ' + platform + ' (sha256 ' + sha.substring(0, 12) + '...)')

        outjson.put('sha256', sha)
        outjson.put('sizeBytes', f.length())
    }

    /**
     * Install automatically, or notify first.
     */
    void setMode(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        String mode = (injson.getString('mode', '') ?: '').trim()
        if (!(mode in ['AUTOMATIC', 'NOTIFY']))
            throw new Exception('Agent updates are installed automatically or notified first.')
        Settings.put(db, AgentRollout.UPDATE_MODE, mode)
        Settings.bumpPolicyVersion(db)
        Audit.admin(db, Audit.AGENT_UPGRADED, servlet.getUserData().getUsername(),
                    'AGENT_UPDATE', mode, 'Agent updates set to ' + mode)
        outjson.put('ok', true)
    }

    /**
     * Define the stages of a rollout, in order.
     */
    void setStages(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        JSONArray stages = injson.getJSONArray('stages')
        db.execute('delete from agent_rollout_stage')
        for (int i = 0; stages != null && i < stages.length(); i++) {
            JSONObject st = stages.getJSONObject(i)
            String type = st.getString('targetType', '')
            if (!(type in ['ALL_COMPUTERS', 'COMPUTER_GROUP', 'COMPUTER']))
                throw new Exception('A stage targets all computers, a computer group, or one computer.')
            Record r = db.newRecord('agent_rollout_stage')
            r.set('stage_order', st.getInt('stageOrder', i + 1))
            r.set('target_type', type)
            if (type != 'ALL_COMPUTERS')
                r.set('target_id', st.getInt('targetId', 0))
            r.addRecord()
        }
        //  Redefining the stages resets how far the rollout has gone.  Keeping
        //  the old number against a new list would advance the rollout to a
        //  stage that means something different from the one an administrator
        //  approved.
        Settings.put(db, AgentRollout.ROLLOUT_STAGE, '0')
        Settings.bumpPolicyVersion(db)
        outjson.put('ok', true)
    }

    /**
     * Advance the rollout to the next stage, or to a given one.
     */
    void advance(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        long to = injson.getLong('stage', 0L)
        if (to <= 0)
            to = Settings.getLong(db, AgentRollout.ROLLOUT_STAGE, 0) + 1
        Settings.put(db, AgentRollout.ROLLOUT_STAGE, Long.toString(to))
        Settings.bumpPolicyVersion(db)
        Audit.admin(db, Audit.AGENT_UPGRADED, servlet.getUserData().getUsername(),
                    'AGENT_ROLLOUT', String.valueOf(to), 'Rollout advanced to stage ' + to)
        outjson.put('stage', to)
    }

    /**
     * What has been attempted, and how it went.
     */
    void history(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        JSONArray arr = new JSONArray()
        for (Record a : db.fetchAll('select a.*, c.hostname from agent_upgrade_attempt a'
                                  + ' join computer c on c.computer_id = a.computer_id'
                                  + ' order by a.started desc')) {
            JSONObject o = new JSONObject()
            o.put('hostname', a.getString('hostname'))
            o.put('toVersion', a.getString('to_version') ?: '')
            o.put('outcome', a.getString('outcome'))
            o.put('detail', a.getString('detail') ?: '')
            o.put('started', a.getDateTime('started')?.toString() ?: '')
            arr.put(o)
        }
        outjson.put('attempts', arr)
    }

    private static String describeTarget(Connection db, String type, Integer id) throws Exception {
        if ('ALL_COMPUTERS' == type)
            return 'all computers'
        if ('COMPUTER_GROUP' == type) {
            Record g = db.fetchOne('select name from computer_group where computer_group_id = ?', id)
            return g == null ? 'a computer group that no longer exists' : g.getString('name')
        }
        Record c = db.fetchOne('select hostname from computer where computer_id = ?', id)
        return c == null ? 'a computer that no longer exists' : c.getString('hostname')
    }
}
