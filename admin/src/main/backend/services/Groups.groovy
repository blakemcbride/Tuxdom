package services

import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import com.tuxdom.auth.AdminRoles
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.restServer.ProcessServlet
import com.tuxdom.Directory
import com.tuxdom.Settings
import com.tuxdom.audit.Audit

/**
 * Group administration.
 *
 * Groups are the primary way access is granted (product plan section 5.3), so
 * these methods deliberately expose membership as a first-class operation
 * rather than something buried in a user edit form.
 *
 * Private groups -- the per-user group that is a user's primary group -- are
 * never listed or editable here.  They follow their user, and showing them
 * would double the group list with entries an administrator must not touch.
 */
class Groups {

    /**
     * List shared groups with their member counts.
     */
    void list(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        String search = injson.getString("search", "")

        List<Record> recs
        String base = """select g.group_id, g.name, g.description, g.enabled, g.posix_gid, g.created,
                                (select count(*) from user_group ug where ug.group_id = g.group_id) as member_count
                           from sd_group g
                          where g.is_private = false"""
        if (search == null || search.trim().isEmpty()) {
            recs = db.fetchAll(base + " order by g.name")
        } else {
            String like = "%" + search.trim().toLowerCase() + "%"
            recs = db.fetchAll(base + """ and (lower(g.name) like ? or lower(coalesce(g.description,'')) like ?)
                                          order by g.name""", like, like)
        }

        JSONArray rows = new JSONArray()
        for (Record g : recs) {
            JSONObject o = new JSONObject()
            o.put("groupId", g.getInt("group_id"))
            o.put("name", g.getString("name"))
            o.put("description", g.getString("description"))
            o.put("enabled", g.getBoolean("enabled"))
            o.put("gid", g.getLong("posix_gid"))
            o.put("memberCount", g.getLong("member_count"))
            rows.put(o)
        }
        outjson.put("groups", rows)
    }

    /**
     * One group with its members, and the users who are not members.
     *
     * Both lists come back together so the membership editor can be populated
     * from a single call -- two round trips would let the two halves disagree
     * if someone else changed membership in between.
     */
    void get(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        Integer groupId = injson.getInt("groupId")
        Record g = db.fetchOne("select * from sd_group where group_id = ? and is_private = false", groupId)
        if (g == null)
            throw new Exception("No such group.")

        JSONObject o = new JSONObject()
        o.put("groupId", g.getInt("group_id"))
        o.put("name", g.getString("name"))
        o.put("description", g.getString("description"))
        o.put("enabled", g.getBoolean("enabled"))
        o.put("gid", g.getLong("posix_gid"))
        outjson.put("group", o)

        JSONArray members = new JSONArray()
        for (Record u : db.fetchAll("""select u.user_id, u.username, u.display_name, u.enabled
                                         from sd_user u
                                         join user_group ug on ug.user_id = u.user_id
                                        where ug.group_id = ?
                                        order by u.username""", groupId)) {
            JSONObject ju = new JSONObject()
            ju.put("userId", u.getInt("user_id"))
            ju.put("username", u.getString("username"))
            ju.put("displayName", u.getString("display_name"))
            ju.put("enabled", u.getBoolean("enabled"))
            members.put(ju)
        }
        outjson.put("members", members)

        JSONArray available = new JSONArray()
        for (Record u : db.fetchAll("""select u.user_id, u.username, u.display_name
                                         from sd_user u
                                        where u.user_id not in (select user_id from user_group where group_id = ?)
                                        order by u.username""", groupId)) {
            JSONObject ju = new JSONObject()
            ju.put("userId", u.getInt("user_id"))
            ju.put("username", u.getString("username"))
            ju.put("displayName", u.getString("display_name"))
            available.put(ju)
        }
        outjson.put("available", available)
    }

    /**
     * Create a shared group.
     */
    void create(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_GROUPS)
        String actor = servlet.getUserData().getUsername()
        Integer id = Directory.createGroup(db,
                                           injson.getString("name"),
                                           injson.getString("description"),
                                           actor)
        outjson.put("groupId", id)
    }

    /**
     * Change a group's description or enabled state.
     *
     * The name is deliberately not editable.  A group name is a POSIX group
     * name that appears in file ownership and in sudoers-style rules on every
     * managed computer; renaming it centrally would leave those references
     * pointing at a name that no longer exists.
     */
    void update(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_GROUPS)
        String actor = servlet.getUserData().getUsername()
        Integer groupId = injson.getInt("groupId")

        Record g = db.fetchOne("select * from sd_group where group_id = ? and is_private = false", groupId)
        if (g == null)
            throw new Exception("No such group.")

        g.set("description", injson.getString("description", g.getString("description")))
        if (injson.has("enabled"))
            g.set("enabled", injson.getBoolean("enabled"))
        g.setDateTime("modified", new java.util.Date())
        g.update()

        Settings.bumpPolicyVersion(db)
        Audit.admin(db, Audit.GROUP_MODIFIED, actor, "GROUP", g.getString("name"), null)
    }

    /**
     * Delete a group.
     *
     * Memberships cascade.  A group with members is refused rather than
     * silently stripping access from everyone in it -- the administrator should
     * see who is affected and decide, which is what the member count on the
     * list screen is for.
     */
    void delete(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_GROUPS)
        String actor = servlet.getUserData().getUsername()
        Integer groupId = injson.getInt("groupId")

        Record g = db.fetchOne("select * from sd_group where group_id = ? and is_private = false", groupId)
        if (g == null)
            throw new Exception("No such group.")

        long members = db.fetchCount("select 1 from user_group where group_id = ?", groupId)
        if (members > 0) {
            throw new Exception("\"" + g.getString("name") + "\" still has " + members
                + " member" + (members == 1 ? "" : "s") + ".  Remove them before deleting the group.")
        }

        String name = g.getString("name")

        //  The same tidying Computers.delete does for the target side of a rule.
        //  Without it the group vanishes and the rules naming it stay, where the
        //  console renders them as "a deleted group may log in to ..." -- a
        //  sentence that tells an administrator nothing about who that was or
        //  whether it still matters.  The rules are inert either way (group ids
        //  are never reused, so nothing can fall into one), which makes this
        //  legibility rather than a security fix.
        List<Record> orphaned = db.fetchAll("""select r.access_rule_id
                                                 from access_rule r
                                                 join access_rule_subject s on s.access_rule_id = r.access_rule_id
                                                where s.subject_type = 'GROUP' and s.subject_id = ?""",
                                            groupId)
        db.execute("delete from access_rule_subject where subject_type = 'GROUP' and subject_id = ?", groupId)

        //  Shared-directory permissions naming this group go the same way, and
        //  for the same reason: left behind, the console renders them as "a
        //  deleted group may read it", which tells an administrator nothing
        //  about who that was or whether it still matters.
        //
        //  Unlike the access rules above, this one is not merely tidying: the
        //  permission is what the exporting machine turns into an ACL entry, so
        //  a permission that outlives its group is access that outlives it too.
        long sharePerms = db.fetchCount("select 1 from file_share_permission"
                                      + " where subject_type = 'GROUP' and subject_id = ?", groupId)
        if (sharePerms > 0) {
            db.execute("delete from file_share_permission where subject_type = 'GROUP' and subject_id = ?",
                       groupId)
            Audit.admin(db, Audit.ACCESS_RULE_DISABLED, actor, "GROUP", name,
                        "removed " + sharePerms + " shared-directory permission(s) naming this group")
        }

        //  A rule left with nobody in it grants nothing to anyone.  Say so, so
        //  that a rule which looks live and is not can be found later.
        for (Record o : orphaned) {
            Integer ruleId = o.getInt("access_rule_id")
            if (db.fetchCount("select 1 from access_rule_subject where access_rule_id = ?", ruleId) == 0) {
                //  Actually disable it, rather than only recording that it was.
                //  A rule with no subjects renders as "Nobody may log in to X",
                //  which reads like a deliberate denial sitting in the list --
                //  the opposite of what it is.  Disabled, it is plainly spent.
                db.execute("update access_rule set enabled = false where access_rule_id = ?", ruleId)
                Audit.admin(db, Audit.ACCESS_RULE_DISABLED, actor, "RULE", String.valueOf(ruleId),
                            "no longer applies to anybody: its only subject was the group " + name)
            }
        }

        g.delete()

        Settings.bumpPolicyVersion(db)
        Audit.admin(db, Audit.GROUP_DELETED, actor, "GROUP", name, null)
    }

    /**
     * Add or remove a member.
     */
    void setMembership(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_GROUPS)
        String actor = servlet.getUserData().getUsername()
        Directory.setMembership(db, injson.getInt("userId"), injson.getInt("groupId"),
                                injson.getBoolean("member"), actor)
    }
}
