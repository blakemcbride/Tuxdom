package services

import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import com.tuxdom.auth.AdminRoles
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.restServer.ProcessServlet
import com.tuxdom.Settings
import com.tuxdom.audit.Audit
import com.tuxdom.policy.AccessRules

/**
 * Access rules -- who may log in to which computers.
 *
 * The product plan asks for rules an administrator can read as sentences, so
 * the sentence is produced by the same class that evaluates the rule
 * (com.tuxdom.policy.AccessRules). Rendering the rule in one place and
 * enforcing it in another is how a console ends up confidently describing
 * access it does not actually grant.
 */
class Access {

    /**
     * Every rule, each rendered as a sentence, with what it currently covers.
     */
    void list(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        JSONArray rows = new JSONArray()
        for (Record r : db.fetchAll("select * from access_rule order by permission, access_rule_id")) {
            Integer ruleId = r.getInt("access_rule_id")
            JSONObject o = new JSONObject()
            o.put("ruleId", ruleId)
            o.put("permission", r.getString("permission"))
            o.put("enabled", r.getBoolean("enabled"))
            o.put("description", r.getString("description"))
            o.put("sentence", AccessRules.sentence(db, ruleId))

            //  What the rule nominally says and what it currently affects are
            //  different things.  An administrator needs the second one.
            o.put("computersCovered", AccessRules.computersCovered(db, ruleId).size())
            rows.put(o)
        }
        outjson.put("rules", rows)

        //  Everything the rule builder needs to offer choices, in the same call
        //  as the rules themselves.
        JSONArray users = new JSONArray()
        for (Record u : db.fetchAll("select user_id, username, display_name from sd_user order by username")) {
            JSONObject o = new JSONObject()
            o.put("userId", u.getInt("user_id"))
            o.put("username", u.getString("username"))
            o.put("displayName", u.getString("display_name"))
            users.put(o)
        }
        outjson.put("users", users)

        JSONArray groups = new JSONArray()
        for (Record g : db.fetchAll("select group_id, name from sd_group where is_private = false order by name")) {
            JSONObject o = new JSONObject()
            o.put("groupId", g.getInt("group_id"))
            o.put("name", g.getString("name"))
            groups.put(o)
        }
        outjson.put("groups", groups)

        JSONArray computers = new JSONArray()
        for (Record c : db.fetchAll("select computer_id, hostname from computer order by hostname")) {
            JSONObject o = new JSONObject()
            o.put("computerId", c.getInt("computer_id"))
            o.put("hostname", c.getString("hostname"))
            computers.put(o)
        }
        outjson.put("computers", computers)

        JSONArray cgroups = new JSONArray()
        for (Record g : db.fetchAll("select computer_group_id, name from computer_group order by name")) {
            JSONObject o = new JSONObject()
            o.put("computerGroupId", g.getInt("computer_group_id"))
            o.put("name", g.getString("name"))
            cgroups.put(o)
        }
        outjson.put("computerGroups", cgroups)
    }

    /**
     * Create a rule.
     *
     * subjects and targets are arrays of {type, id}. A rule with no subject or
     * no target is refused: it would be a sentence with a missing half, and
     * would silently grant nothing while looking like a rule.
     */
    void create(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_ACCESS)
        String actor = servlet.getUserData().getUsername()
        String permission = injson.getString("permission", "LOGIN")

        //  Version 2 plan section 10 expands the vocabulary to include SSH and
        //  warns against a generic ACL engine, so this stays an explicit list.
        if (!(permission in ['LOGIN', 'DENY', 'SUDO', 'SSH']))
            throw new Exception("Unknown permission \"" + permission + "\".")

        JSONArray subjects = injson.getJSONArray("subjects", true)
        JSONArray targets  = injson.getJSONArray("targets", true)
        if (subjects.length() == 0)
            throw new Exception("Choose who this rule is about.")
        if (targets.length() == 0)
            throw new Exception("Choose which computers this rule applies to.")

        Record r = db.newRecord("access_rule")
        r.set("permission", permission)
        r.set("description", injson.getString("description"))
        r.addRecord()

        Record saved = db.fetchOne("select max(access_rule_id) as id from access_rule")
        Integer ruleId = saved.getInt("id")

        for (int i = 0; i < subjects.length(); i++) {
            JSONObject s = subjects.getJSONObject(i)
            Record rec = db.newRecord("access_rule_subject")
            rec.set("access_rule_id", ruleId)
            rec.set("subject_type", s.getString("type"))
            rec.set("subject_id", s.getString("type") == "ALL_USERS" ? null : s.getInt("id"))
            rec.addRecord()
        }
        for (int i = 0; i < targets.length(); i++) {
            JSONObject t = targets.getJSONObject(i)
            Record rec = db.newRecord("access_rule_target")
            rec.set("access_rule_id", ruleId)
            rec.set("target_type", t.getString("type"))
            rec.set("target_id", t.getString("type") == "ALL_COMPUTERS" ? null : t.getInt("id"))
            rec.addRecord()
        }

        Settings.bumpPolicyVersion(db)
        //  A sudo grant is recorded under its own event type -- see Audit.
        Audit.admin(db, permission == AccessRules.SUDO ? Audit.SUDO_GRANTED : Audit.ACCESS_RULE_CREATED,
                    actor, "RULE", String.valueOf(ruleId), AccessRules.sentence(db, ruleId))

        outjson.put("ruleId", ruleId)
        outjson.put("sentence", AccessRules.sentence(db, ruleId))
    }

    /**
     * Turn a rule on or off.
     *
     * A disabled rule is ignored entirely, including a disabled DENY. Turning a
     * rule off is a way to test the effect of removing it without losing how it
     * was written.
     */
    void setEnabled(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_ACCESS)
        String actor = servlet.getUserData().getUsername()
        Integer ruleId = injson.getInt("ruleId")
        boolean enabled = injson.getBoolean("enabled")

        Record r = db.fetchOne("select * from access_rule where access_rule_id = ?", ruleId)
        if (r == null)
            throw new Exception("No such rule.")
        r.set("enabled", enabled)
        r.setDateTime("modified", new java.util.Date())
        r.update()

        Settings.bumpPolicyVersion(db)
        Audit.admin(db, enabled ? Audit.ACCESS_RULE_ENABLED : Audit.ACCESS_RULE_DISABLED, actor,
                    "RULE", String.valueOf(ruleId), AccessRules.sentence(db, ruleId))
    }

    /**
     * Delete a rule.
     */
    void delete(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_ACCESS)
        String actor = servlet.getUserData().getUsername()
        Integer ruleId = injson.getInt("ruleId")

        Record r = db.fetchOne("select * from access_rule where access_rule_id = ?", ruleId)
        if (r == null)
            throw new Exception("No such rule.")

        //  Capture the sentence and the permission before the rule is gone;
        //  afterwards there is nothing left to describe in the audit trail.
        String sentence = AccessRules.sentence(db, ruleId)
        String permission = r.getString("permission")
        r.delete()

        Settings.bumpPolicyVersion(db)
        Audit.admin(db, permission == AccessRules.SUDO ? Audit.SUDO_REVOKED : Audit.ACCESS_RULE_DELETED,
                    actor, "RULE", String.valueOf(ruleId), sentence)
    }

    /**
     * Who can use one computer, and why.
     *
     * This is the "who can use this computer" half of the Computers screen's
     * question.
     */
    void forComputer(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        Integer computerId = injson.getInt("computerId")
        Record c = db.fetchOne("select hostname from computer where computer_id = ?", computerId)
        if (c == null)
            throw new Exception("No such computer.")

        Set<Integer> allowed = AccessRules.usersWhoMayLogIn(db, computerId)
        Set<Integer> sudoers = AccessRules.usersWhoMaySudo(db, computerId)

        JSONArray rows = new JSONArray()
        for (Record u : db.fetchAll("select user_id, username, display_name, enabled"
                                    + " from sd_user order by username")) {
            Integer id = u.getInt("user_id")
            if (!allowed.contains(id))
                continue
            JSONObject o = new JSONObject()
            o.put("userId", id)
            o.put("username", u.getString("username"))
            o.put("displayName", u.getString("display_name"))
            o.put("enabled", u.getBoolean("enabled"))
            o.put("canSudo", sudoers.contains(id))
            rows.put(o)
        }
        outjson.put("users", rows)
        outjson.put("hostname", c.getString("hostname"))
    }

    /**
     * Which computers one person can use.
     *
     * The "what can this person access" half of the Users screen's question.
     */
    void forUser(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        Integer userId = injson.getInt("userId")
        Record u = db.fetchOne("select username from sd_user where user_id = ?", userId)
        if (u == null)
            throw new Exception("No such user.")

        JSONArray rows = new JSONArray()
        for (Record c : db.fetchAll("select computer_id, hostname from computer order by hostname")) {
            Integer cid = c.getInt("computer_id")
            boolean may = AccessRules.usersWhoMayLogIn(db, cid).contains(userId)
            if (!may)
                continue
            JSONObject o = new JSONObject()
            o.put("computerId", cid)
            o.put("hostname", c.getString("hostname"))
            o.put("canSudo", AccessRules.usersWhoMaySudo(db, cid).contains(userId))
            rows.put(o)
        }
        outjson.put("computers", rows)
        outjson.put("username", u.getString("username"))
    }

    /**
     * Explain one person's access to one computer.
     *
     * Answering "why" is what an administrator actually needs when a login is
     * refused unexpectedly -- and default-deny produces no rule at all, which is
     * the most confusing outcome unless it is said out loud.
     */
    void explain(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        outjson.put("explanation",
                    AccessRules.explain(db, injson.getInt("userId"), injson.getInt("computerId")))
    }
}
