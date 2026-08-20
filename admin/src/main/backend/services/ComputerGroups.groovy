package services

import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import com.tuxdom.auth.AdminRoles
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.restServer.ProcessServlet
import com.tuxdom.Settings
import com.tuxdom.audit.Audit

/**
 * Computer group administration.
 *
 * Computer groups exist so access rules can name a set of machines once --
 * "Developer Workstations" -- instead of being rewritten every time a computer
 * is added. A computer may belong to several groups.
 */
class ComputerGroups {

    /**
     * List computer groups with their member counts.
     */
    void list(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        JSONArray rows = new JSONArray()
        for (Record g : db.fetchAll("""select g.computer_group_id, g.name, g.description,
                                              (select count(*) from computer_group_member m
                                                where m.computer_group_id = g.computer_group_id) as member_count
                                         from computer_group g
                                        order by g.name""")) {
            JSONObject o = new JSONObject()
            o.put("computerGroupId", g.getInt("computer_group_id"))
            o.put("name", g.getString("name"))
            o.put("description", g.getString("description"))
            o.put("memberCount", g.getLong("member_count"))
            rows.put(o)
        }
        outjson.put("computerGroups", rows)
    }

    /**
     * One group, with members and non-members together so the membership
     * editor can be filled from a single call.
     */
    void get(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        Integer groupId = injson.getInt("computerGroupId")
        Record g = db.fetchOne("select * from computer_group where computer_group_id = ?", groupId)
        if (g == null)
            throw new Exception("No such computer group.")

        JSONObject o = new JSONObject()
        o.put("computerGroupId", g.getInt("computer_group_id"))
        o.put("name", g.getString("name"))
        o.put("description", g.getString("description"))
        outjson.put("computerGroup", o)

        JSONArray computers = new JSONArray()
        for (Record c : db.fetchAll("""select c.computer_id, c.hostname, c.display_name,
                                              (select count(*) from computer_group_member m
                                                where m.computer_group_id = ? and m.computer_id = c.computer_id) as is_member
                                         from computer c
                                        order by c.hostname""", groupId)) {
            JSONObject jc = new JSONObject()
            jc.put("computerId", c.getInt("computer_id"))
            jc.put("hostname", c.getString("hostname"))
            jc.put("displayName", c.getString("display_name"))
            jc.put("member", c.getLong("is_member") > 0)
            computers.put(jc)
        }
        outjson.put("computers", computers)
    }

    /**
     * Create a computer group.
     */
    void create(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        String actor = servlet.getUserData().getUsername()
        String name = (injson.getString("name") ?: "").trim()

        if (name.isEmpty())
            throw new Exception("Enter a name for the group.")
        if (name.length() > 64)
            throw new Exception("Computer group names must be 64 characters or fewer.")
        if (db.fetchOne("select computer_group_id from computer_group where lower(name) = ?", name.toLowerCase()) != null)
            throw new Exception("There is already a computer group named \"" + name + "\".")

        Record g = db.newRecord("computer_group")
        g.set("name", name)
        g.set("description", injson.getString("description"))
        g.addRecord()

        Record saved = db.fetchOne("select computer_group_id from computer_group where name = ?", name)
        Settings.bumpPolicyVersion(db)
        Audit.admin(db, Audit.COMPUTER_GROUP_CREATED, actor, "GROUP", name, null)
        outjson.put("computerGroupId", saved.getInt("computer_group_id"))
    }

    /**
     * Rename or re-describe a computer group.
     *
     * Unlike a POSIX group name, this one is safe to rename: it appears only in
     * access rules on the server and never in file ownership on a managed
     * computer, so nothing on disk points at it.
     */
    void update(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        String actor = servlet.getUserData().getUsername()
        Integer groupId = injson.getInt("computerGroupId")

        Record g = db.fetchOne("select * from computer_group where computer_group_id = ?", groupId)
        if (g == null)
            throw new Exception("No such computer group.")

        String name = (injson.getString("name", g.getString("name")) ?: "").trim()
        if (name.isEmpty())
            throw new Exception("Enter a name for the group.")
        Record clash = db.fetchOne("select computer_group_id from computer_group"
                                   + " where lower(name) = ? and computer_group_id <> ?",
                                   name.toLowerCase(), groupId)
        if (clash != null)
            throw new Exception("There is already a computer group named \"" + name + "\".")

        g.set("name", name)
        g.set("description", injson.getString("description", g.getString("description")))
        g.setDateTime("modified", new java.util.Date())
        g.update()

        Settings.bumpPolicyVersion(db)
        Audit.admin(db, Audit.COMPUTER_GROUP_MODIFIED, actor, "GROUP", name, null)
    }

    /**
     * Delete a computer group.
     *
     * Refused while any access rule still names it. Deleting it silently would
     * change what that rule grants without the rule appearing to change --
     * which is exactly the kind of invisible authorization shift that makes
     * access control impossible to reason about.
     */
    void delete(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        String actor = servlet.getUserData().getUsername()
        Integer groupId = injson.getInt("computerGroupId")

        Record g = db.fetchOne("select * from computer_group where computer_group_id = ?", groupId)
        if (g == null)
            throw new Exception("No such computer group.")

        long used = db.fetchCount("select 1 from access_rule_target"
                                  + " where target_type = 'COMPUTER_GROUP' and target_id = ?", groupId)
        if (used > 0) {
            throw new Exception("\"" + g.getString("name") + "\" is used by " + used
                + " access rule" + (used == 1 ? "" : "s") + ".  Change or remove "
                + (used == 1 ? "that rule" : "those rules") + " first.")
        }

        String name = g.getString("name")
        g.delete()

        Settings.bumpPolicyVersion(db)
        Audit.admin(db, Audit.COMPUTER_GROUP_DELETED, actor, "GROUP", name, null)
    }

    /**
     * Add or remove a computer from a group.
     */
    void setMembership(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        String actor = servlet.getUserData().getUsername()
        Integer groupId = injson.getInt("computerGroupId")
        Integer computerId = injson.getInt("computerId")
        boolean member = injson.getBoolean("member")

        Record g = db.fetchOne("select name from computer_group where computer_group_id = ?", groupId)
        Record c = db.fetchOne("select hostname from computer where computer_id = ?", computerId)
        if (g == null || c == null)
            throw new Exception("No such computer group or computer.")

        boolean already = db.fetchOne("select 1 from computer_group_member"
                                      + " where computer_group_id = ? and computer_id = ?",
                                      groupId, computerId) != null
        if (member && !already) {
            Record m = db.newRecord("computer_group_member")
            m.set("computer_group_id", groupId)
            m.set("computer_id", computerId)
            m.addRecord()
        } else if (!member && already) {
            db.execute("delete from computer_group_member where computer_group_id = ? and computer_id = ?",
                       groupId, computerId)
        } else {
            return
        }

        //  Group membership changes what an access rule covers, so every
        //  affected machine needs the new policy.
        Settings.bumpPolicyVersion(db)
        Audit.admin(db, Audit.COMPUTER_GROUP_MEMBERSHIP, actor, "GROUP", g.getString("name"),
                    (member ? "Added " : "Removed ") + c.getString("hostname"))
    }
}
