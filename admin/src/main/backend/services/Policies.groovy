package services

import com.tuxdom.Settings as SysSettings
import com.tuxdom.audit.Audit
import com.tuxdom.auth.AdminRoles
import com.tuxdom.policy.EffectivePolicy
import com.tuxdom.policy.SettingCatalog
import com.tuxdom.policy.SoftwareCatalog
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import org.kissweb.restServer.ProcessServlet

/**
 * Computer policies.
 *
 * Version 2 plan sections 11 to 15.  A policy is a named set of settings drawn
 * from a fixed catalogue and assigned to all computers, to computer groups, or
 * to individual computers.
 *
 * There is nothing here that creates a setting.  Section 11 forbids a
 * general-purpose configuration language, so the catalogue is code and this
 * service can only choose from it.
 */
class Policies {

    /**
     * The settings a policy may contain.
     *
     * The console needs this to build its editor, and it is worth returning the
     * "enforced" flag with each one: a setting the console offers and no agent
     * applies would otherwise tell an administrator their fleet is configured
     * when it is not.
     */
    void catalog(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        JSONArray arr = new JSONArray()
        for (SettingCatalog.Entry e : SettingCatalog.all()) {
            JSONObject o = new JSONObject()
            o.put('key', e.key)
            o.put('label', e.label)
            o.put('category', e.category)
            o.put('kind', e.kind.name())
            o.put('defaultValue', e.defaultValue)
            o.put('enforced', e.enforced)
            o.put('help', e.help)
            arr.put(o)
        }
        outjson.put('settings', arr)
    }

    /**
     * Every policy, with what it sets and where it applies.
     */
    void list(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        JSONArray arr = new JSONArray()
        for (Record p : db.fetchAll('select * from policy order by name')) {
            int id = p.getInt('policy_id')
            JSONObject o = new JSONObject()
            o.put('policyId', id)
            o.put('name', p.getString('name'))
            o.put('description', p.getString('description') ?: '')
            o.put('enabled', p.getBoolean('enabled'))

            JSONArray settings = new JSONArray()
            for (Record s : db.fetchAll('select setting_key, setting_value from policy_setting where policy_id = ? order by setting_key', id)) {
                JSONObject so = new JSONObject()
                so.put('key', s.getString('setting_key'))
                so.put('value', s.getString('setting_value'))
                SettingCatalog.Entry e = SettingCatalog.get(s.getString('setting_key'))
                so.put('label', e == null ? s.getString('setting_key') : e.label)
                settings.put(so)
            }
            o.put('settings', settings)

            JSONArray software = new JSONArray()
            for (Record w : db.fetchAll('select software_name, disposition from policy_software where policy_id = ? order by software_name', id)) {
                JSONObject wo = new JSONObject()
                wo.put('name', w.getString('software_name'))
                wo.put('disposition', w.getString('disposition'))
                SoftwareCatalog.Entry se = SoftwareCatalog.get(w.getString('software_name'))
                wo.put('label', se == null ? w.getString('software_name') : se.label)
                wo.put('catalogued', se != null)
                software.put(wo)
            }
            o.put('software', software)
            o.put('appliesTo', assignmentSentences(db, id))
            arr.put(o)
        }
        outjson.put('policies', arr)
    }

    /**
     * Create a policy.
     */
    void create(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        String name = (injson.getString('name', '') ?: '').trim()
        if (name.isEmpty())
            throw new Exception('A policy needs a name.')
        if (db.fetchOne('select policy_id from policy where name = ?', name) != null)
            throw new Exception('There is already a policy called "' + name + '".')

        Record p = db.newRecord('policy')
        p.set('name', name)
        p.set('description', injson.getString('description', '') ?: '')
        p.addRecord()

        Record saved = db.fetchOne('select policy_id from policy where name = ?', name)
        Audit.admin(db, Audit.POLICY_CREATED, servlet.getUserData().getUsername(),
                    'POLICY', name, 'Policy created.')
        outjson.put('policyId', saved.getInt('policy_id'))
    }

    /**
     * Set or clear one setting on a policy.
     *
     * Clearing is not the same as setting the default: a policy that does not
     * mention a setting says nothing about it, which is what lets a more
     * general policy still decide it.
     */
    void setSetting(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        int policyId = injson.getInt('policyId')
        String key = injson.getString('key')
        String value = injson.getString('value', null)

        Record p = db.fetchOne('select name from policy where policy_id = ?', policyId)
        if (p == null)
            throw new Exception('No such policy.')

        if (value == null) {
            db.execute('delete from policy_setting where policy_id = ? and setting_key = ?', policyId, key)
        } else {
            String problem = SettingCatalog.check(key, value)
            if (problem != null)
                throw new Exception(problem)

            Record existing = db.fetchOne('select * from policy_setting where policy_id = ? and setting_key = ?',
                                          policyId, key)
            if (existing == null) {
                Record s = db.newRecord('policy_setting')
                s.set('policy_id', policyId)
                s.set('setting_key', key)
                s.set('setting_value', value)
                s.addRecord()
            } else {
                existing.set('setting_value', value)
                existing.update()
            }
        }

        SysSettings.bumpPolicyVersion(db)
        Audit.admin(db, Audit.POLICY_MODIFIED, servlet.getUserData().getUsername(),
                    'POLICY', p.getString('name'),
                    value == null ? 'Stopped setting ' + key : 'Set ' + key + ' to ' + value)
        outjson.put('ok', true)
    }

    /**
     * The software this server knows how to name on each distribution.
     *
     * Section 18 asks administrators to work with logical names.  That is only
     * reasonable if the console can show them the list, so it returns what each
     * name resolves to as well -- an administrator choosing "OpenJDK 21" can see
     * it means java-21-openjdk-devel here and openjdk-21-jdk there, which is the
     * whole reason not to type either one.
     */
    void softwareCatalog(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        JSONArray arr = new JSONArray()
        for (SoftwareCatalog.Entry e : SoftwareCatalog.all()) {
            JSONObject o = new JSONObject()
            o.put('name', e.name)
            o.put('label', e.label)
            o.put('category', e.category)
            o.put('fedora', e.packageFor(SoftwareCatalog.FEDORA) ?: '')
            o.put('debian', e.packageFor(SoftwareCatalog.DEBIAN) ?: '')
            o.put('removable', !SoftwareCatalog.isProtected(e.name))
            arr.put(o)
        }
        outjson.put('software', arr)
        outjson.put('neverRemove', new JSONArray(SoftwareCatalog.NEVER_REMOVE as List))
    }

    /**
     * Require, prohibit, or stop mentioning one piece of software.
     *
     * A null disposition removes the entry, which is not the same as prohibiting
     * it: a policy that does not mention software says nothing about it, and
     * something already installed stays installed.
     */
    void setSoftware(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        int policyId = injson.getInt('policyId')
        String name = (injson.getString('name', '') ?: '').trim()
        String disposition = injson.getString('disposition', null)

        Record p = db.fetchOne('select name from policy where policy_id = ?', policyId)
        if (p == null)
            throw new Exception('No such policy.')

        if (disposition == null) {
            db.execute('delete from policy_software where policy_id = ? and lower(software_name) = lower(?)',
                       policyId, name)
        } else {
            if (!(disposition in ['REQUIRED', 'PROHIBITED']))
                throw new Exception('Software is either required or prohibited.')
            String problem = SoftwareCatalog.check(name, disposition)
            if (problem != null)
                throw new Exception(problem)

            db.execute('delete from policy_software where policy_id = ? and lower(software_name) = lower(?)',
                       policyId, name)
            Record r = db.newRecord('policy_software')
            r.set('policy_id', policyId)
            r.set('software_name', name)
            r.set('disposition', disposition)
            r.addRecord()
        }

        SysSettings.bumpPolicyVersion(db)
        Audit.admin(db, Audit.POLICY_MODIFIED, servlet.getUserData().getUsername(),
                    'POLICY', p.getString('name'),
                    disposition == null ? 'Stopped mentioning ' + name
                                        : name + ' is now ' + disposition.toLowerCase())
        outjson.put('ok', true)
    }

    /**
     * Assign a policy to all computers, a computer group, or one computer.
     */
    void assign(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        int policyId = injson.getInt('policyId')
        String type = injson.getString('targetType')
        Integer targetId = injson.getInt('targetId', 0) ?: null

        if (!(type in ['ALL_COMPUTERS', 'COMPUTER_GROUP', 'COMPUTER']))
            throw new Exception('A policy applies to all computers, a computer group, or one computer.')
        if (type != 'ALL_COMPUTERS' && targetId == null)
            throw new Exception('Name the computer group or computer.')

        Record p = db.fetchOne('select name from policy where policy_id = ?', policyId)
        if (p == null)
            throw new Exception('No such policy.')

        Record a = db.newRecord('policy_assignment')
        a.set('policy_id', policyId)
        a.set('target_type', type)
        a.set('target_id', targetId)
        a.addRecord()

        SysSettings.bumpPolicyVersion(db)
        Audit.admin(db, Audit.POLICY_ASSIGNED, servlet.getUserData().getUsername(),
                    'POLICY', p.getString('name'), 'Assigned to ' + type
                    + (targetId == null ? '' : ' ' + targetId))
        outjson.put('ok', true)
    }

    /**
     * Delete a policy, and everything it set and applied to.
     *
     * Deleting a policy changes what computers are told, so the version has to
     * move -- otherwise machines that check in later get the new answer and the
     * ones already out there keep the old one, which is the worst kind of
     * half-applied change because nothing looks wrong.
     */
    void remove(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        int policyId = injson.getInt('policyId')
        Record p = db.fetchOne('select name from policy where policy_id = ?', policyId)
        if (p == null) {
            outjson.put('ok', true)      // already gone; nothing to do and nothing to report
            return
        }
        String name = p.getString('name')
        db.execute('delete from policy where policy_id = ?', policyId)
        SysSettings.bumpPolicyVersion(db)
        Audit.admin(db, Audit.POLICY_MODIFIED, servlet.getUserData().getUsername(),
                    'POLICY', name, 'Policy deleted.')
        outjson.put('ok', true)
    }

    /**
     * What one computer's policy actually works out to, and where each value
     * came from.
     *
     * Section 15: "the administrator should never need to manually calculate
     * inherited policy".  The origin travels with the value because it is
     * computed with it -- a separate explanation could disagree with the policy
     * actually sent, and an explanation that can be wrong is worse than none.
     */
    void effective(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int computerId = injson.getInt('computerId')
        Record c = db.fetchOne('select hostname from computer where computer_id = ?', computerId)
        if (c == null)
            throw new Exception('No such computer.')

        JSONArray arr = new JSONArray()
        for (EffectivePolicy.Resolved r : EffectivePolicy.forComputer(db, computerId).values()) {
            SettingCatalog.Entry e = SettingCatalog.get(r.key)
            JSONObject o = new JSONObject()
            o.put('key', r.key)
            o.put('label', e == null ? r.key : e.label)
            o.put('category', e == null ? '' : e.category)
            o.put('value', r.value)
            o.put('source', r.source)
            o.put('level', r.level)
            o.put('enforced', e != null && e.enforced)
            arr.put(o)
        }
        JSONArray sw = new JSONArray()
        for (EffectivePolicy.Resolved r : EffectivePolicy.softwareFor(db, computerId).values()) {
            SoftwareCatalog.Entry se = SoftwareCatalog.get(r.key)
            JSONObject o = new JSONObject()
            o.put('name', r.key)
            o.put('label', se == null ? r.key : se.label)
            o.put('disposition', r.value)
            o.put('source', r.source)
            o.put('level', r.level)
            arr2Package(o, se, db, computerId)
            sw.put(o)
        }

        outjson.put('hostname', c.getString('hostname'))
        outjson.put('settings', arr)
        outjson.put('software', sw)
    }

    //  What this software is actually called on this particular computer, so
    //  the Effective Policy view shows the machine's own vocabulary rather than
    //  a name the administrator would have to translate.
    private static void arr2Package(JSONObject o, SoftwareCatalog.Entry se,
                                    Connection db, int computerId) throws Exception {
        Record c = db.fetchOne('select os_name from computer where computer_id = ?', computerId)
        String family = SoftwareCatalog.familyOf(c == null ? null : c.getString('os_name'))
        o.put('packageName', SoftwareCatalog.resolve(o.getString('name'), family))
    }

    /**
     * What a policy WOULD do, without doing it.
     *
     * Phase 10 asks for policy simulation.  The question an administrator
     * actually has before saving is "which computers does this reach, and what
     * changes for them" -- and the reason to answer it here rather than by
     * trying it on one machine is that a policy assigned to ALL_COMPUTERS
     * cannot be tried on one machine.
     *
     * This resolves against the real inheritance, for every computer, and
     * reports only what would CHANGE.  A list of everything that would stay the
     * same is the same information with the answer hidden in it.
     */
    void simulate(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int policyId = injson.getInt('policyId')
        String targetType = (injson.getString('targetType', '') ?: '').trim()
        Integer targetId = injson.getInt('targetId', 0) ?: null

        Record p = db.fetchOne('select * from policy where policy_id = ?', policyId)
        if (p == null)
            throw new Exception('No such policy.')

        //  What the policy sets.
        Map<String, String> proposed = new LinkedHashMap<>()
        for (Record st : db.fetchAll('select setting_key, setting_value from policy_setting where policy_id = ?', policyId))
            proposed.put(st.getString('setting_key'), st.getString('setting_value'))

        JSONArray affected = new JSONArray()
        int wouldChange = 0, alreadyMatches = 0
        for (Record c : db.fetchAll('select * from computer where enabled = true order by hostname')) {
            int cid = c.getInt('computer_id')
            if (!wouldReach(db, targetType, targetId, cid))
                continue

            Map<String, EffectivePolicy.Resolved> now = EffectivePolicy.forComputer(db, cid)
            JSONArray changes = new JSONArray()
            for (Map.Entry<String, String> e : proposed.entrySet()) {
                EffectivePolicy.Resolved r = now.get(e.key)
                String currently = r == null ? '' : r.value
                if (currently == e.value)
                    continue
                JSONObject ch = new JSONObject()
                ch.put('key', e.key)
                ch.put('from', currently)
                ch.put('fromSource', r == null ? '' : r.source)
                ch.put('to', e.value)
                changes.put(ch)
            }

            JSONObject o = new JSONObject()
            o.put('hostname', c.getString('hostname'))
            o.put('changes', changes)
            if (changes.length() > 0) {
                wouldChange++
                affected.put(o)
            } else {
                alreadyMatches++
            }
        }

        outjson.put('policyName', p.getString('name'))
        outjson.put('wouldChange', wouldChange)
        outjson.put('alreadyMatches', alreadyMatches)
        outjson.put('computers', affected)
        outjson.put('summary', wouldChange == 0
            ? 'No computer would change.'
            : wouldChange + (wouldChange == 1 ? ' computer would change' : ' computers would change')
              + (alreadyMatches > 0 ? '; ' + alreadyMatches + ' already match.' : '.'))
    }

    /**
     * Why one computer has the value it has.
     *
     * Phase 10 asks for policy explanation.  Section 15 already requires the
     * effective view to name the policy a value came from; this adds the rest of
     * the story -- every policy that had something to say about the setting, in
     * precedence order, and which one won.  "Where did this come from" and "why
     * did the other one not apply" are different questions, and an administrator
     * chasing a surprise is usually asking the second.
     */
    void explain(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int computerId = injson.getInt('computerId')
        String key = injson.getString('key')

        Record c = db.fetchOne('select hostname from computer where computer_id = ?', computerId)
        if (c == null)
            throw new Exception('No such computer.')
        if (SettingCatalog.get(key) == null)
            throw new Exception('"' + key + '" is not a setting this server knows about.')

        JSONArray steps = new JSONArray()
        JSONObject dflt = new JSONObject()
        dflt.put('level', 'DEFAULT')
        dflt.put('source', 'Default')
        dflt.put('value', SettingCatalog.get(key).defaultValue)
        dflt.put('applied', true)
        dflt.put('note', 'Where every setting starts.')
        steps.put(dflt)

        //  Least specific first, the same order the resolver uses.  Walking it
        //  in the resolver's order is what makes the explanation match the
        //  answer: an explanation computed a different way could disagree with
        //  the value, and a wrong explanation is worse than none.
        List<Object[]> levels = new ArrayList<>()
        levels.add(['ALL_COMPUTERS', null] as Object[])
        for (Record g : db.fetchAll('select computer_group_id from computer_group_member where computer_id = ? order by computer_group_id', computerId))
            levels.add(['COMPUTER_GROUP', g.getInt('computer_group_id')] as Object[])
        levels.add(['COMPUTER', computerId] as Object[])

        String winning = SettingCatalog.get(key).defaultValue
        String winningSource = 'Default'
        for (Object[] lv : levels) {
            String type = (String) lv[0]
            Integer id = (Integer) lv[1]
            //  The + stays at the END of each line.  Groovy ends a statement at
            //  a newline when what precedes it is a complete expression, so a
            //  line beginning with + is unary plus applied to a String -- which
            //  fails at runtime with "No signature of method:
            //  java.lang.String.positive()", nowhere near anything that looks
            //  like string concatenation.
            String sql = 'select p.name, s.setting_value from policy p' +
                         ' join policy_assignment a on a.policy_id = p.policy_id' +
                         ' join policy_setting s on s.policy_id = p.policy_id' +
                         ' where p.enabled = true and s.setting_key = ? and a.target_type = ?' +
                         (id == null ? ' and a.target_id is null' : ' and a.target_id = ?') +
                         ' order by p.policy_id'
            Iterable<Record> rows = id == null ? db.fetchAll(sql, key, type)
                                               : db.fetchAll(sql, key, type, id)
            for (Record r : rows) {
                JSONObject st = new JSONObject()
                st.put('level', type)
                st.put('source', r.getString('name'))
                st.put('value', r.getString('setting_value'))
                st.put('applied', true)
                st.put('note', 'Overrides what came before it.')
                steps.put(st)
                winning = r.getString('setting_value')
                winningSource = r.getString('name')
            }
        }

        //  Mark everything that was later overridden, so the winner is obvious.
        for (int i = 0; i < steps.length() - 1; i++)
            steps.getJSONObject(i).put('applied', false)

        outjson.put('hostname', c.getString('hostname'))
        outjson.put('key', key)
        outjson.put('value', winning)
        outjson.put('source', winningSource)
        outjson.put('steps', steps)
        outjson.put('explanation', '"' + SettingCatalog.get(key).label + '" is ' + winning +
                                   ' on ' + c.getString('hostname') + ', from ' + winningSource + '.')
    }

    private static boolean wouldReach(Connection db, String targetType, Integer targetId, int computerId) throws Exception {
        if ('ALL_COMPUTERS' == targetType)
            return true
        if ('COMPUTER' == targetType)
            return targetId != null && targetId == computerId
        if ('COMPUTER_GROUP' == targetType && targetId != null)
            return db.fetchOne('select 1 as present from computer_group_member' +
                               ' where computer_group_id = ? and computer_id = ?',
                               targetId, computerId) != null
        return false
    }

    private static JSONArray assignmentSentences(Connection db, int policyId) throws Exception {
        JSONArray arr = new JSONArray()
        for (Record a : db.fetchAll('select target_type, target_id from policy_assignment where policy_id = ?', policyId)) {
            String t = a.getString('target_type')
            Integer id = a.getInt('target_id')
            String sentence
            if (t == 'ALL_COMPUTERS') {
                sentence = 'all computers'
            } else if (t == 'COMPUTER_GROUP') {
                Record g = db.fetchOne('select name from computer_group where computer_group_id = ?', id)
                sentence = g == null ? 'a computer group that no longer exists' : g.getString('name')
            } else {
                Record c = db.fetchOne('select hostname from computer where computer_id = ?', id)
                sentence = c == null ? 'a computer that no longer exists' : c.getString('hostname')
            }
            arr.put(sentence)
        }
        return arr
    }
}
