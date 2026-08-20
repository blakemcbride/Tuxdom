package services

import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import com.tuxdom.auth.AdminRoles
import com.tuxdom.auth.Kerberos as Krb
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.restServer.ProcessServlet
import com.tuxdom.Directory
import com.tuxdom.Settings
import com.tuxdom.audit.Audit

/**
 * User administration.
 *
 * A user page has to answer one question -- who is this person and what can
 * they access (product plan section 11.2) -- so these methods return the whole
 * answer rather than making the front end assemble it from several calls.
 */
class Users {

    /**
     * List users, optionally filtered by a search term.
     */
    void list(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        String search = injson.getString("search", "")
        String sql = """select u.user_id, u.username, u.display_name, u.email, u.enabled, u.is_admin,
                               u.posix_uid, u.posix_gid, u.last_auth, u.created
                          from sd_user u"""
        List<Record> recs
        if (search == null || search.trim().isEmpty()) {
            recs = db.fetchAll(sql + " order by u.username")
        } else {
            String like = "%" + search.trim().toLowerCase() + "%"
            recs = db.fetchAll(sql + """ where lower(u.username) like ?
                                            or lower(u.display_name) like ?
                                            or lower(coalesce(u.email,'')) like ?
                                         order by u.username""", like, like, like)
        }

        JSONArray rows = new JSONArray()
        for (Record r : recs) {
            JSONObject o = new JSONObject()
            o.put("userId", r.getInt("user_id"))
            o.put("username", r.getString("username"))
            o.put("displayName", r.getString("display_name"))
            o.put("email", r.getString("email"))
            o.put("enabled", r.getBoolean("enabled"))
            o.put("isAdmin", r.getBoolean("is_admin"))
            o.put("uid", r.getLong("posix_uid"))
            o.put("gid", r.getLong("posix_gid"))
            o.put("lastAuth", r.getDateTime("last_auth"))
            rows.put(o)
        }
        outjson.put("users", rows)
    }

    /**
     * Everything the user detail page shows: the record, its groups, and recent
     * authentication activity.
     */
    void get(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        Integer userId = injson.getInt("userId")
        Record u = db.fetchOne("select * from sd_user where user_id = ?", userId)
        if (u == null)
            throw new Exception("No such user.")

        JSONObject o = new JSONObject()
        o.put("userId", u.getInt("user_id"))
        o.put("username", u.getString("username"))
        o.put("displayName", u.getString("display_name"))
        o.put("email", u.getString("email"))
        o.put("enabled", u.getBoolean("enabled"))
        o.put("isAdmin", u.getBoolean("is_admin"))
        o.put("uid", u.getLong("posix_uid"))
        o.put("gid", u.getLong("posix_gid"))
        o.put("shell", u.getString("login_shell"))
        o.put("notes", u.getString("notes"))
        o.put("lastAuth", u.getDateTime("last_auth"))
        o.put("expires", u.getDateTime("expires"))
        o.put("hasPassword", db.fetchOne("select user_id from credential where user_id = ?", userId) != null)
        outjson.put("user", o)

        //  Every shared group, flagged with whether this user is in it, so the
        //  membership editor needs no second call.
        JSONArray allGroups = new JSONArray()
        for (Record g : db.fetchAll("""select g.group_id, g.name,
                                              (select count(*) from user_group ug
                                                where ug.group_id = g.group_id and ug.user_id = ?) as is_member
                                         from sd_group g
                                        where g.is_private = false and g.enabled = true
                                        order by g.name""", userId)) {
            JSONObject jg = new JSONObject()
            jg.put("groupId", g.getInt("group_id"))
            jg.put("name", g.getString("name"))
            jg.put("member", g.getLong("is_member") > 0)
            allGroups.put(jg)
        }
        outjson.put("allGroups", allGroups)

        JSONArray groups = new JSONArray()
        for (Record g : db.fetchAll("""select g.group_id, g.name
                                         from sd_group g
                                         join user_group ug on ug.group_id = g.group_id
                                        where ug.user_id = ? and g.is_private = false
                                        order by g.name""", userId)) {
            JSONObject jg = new JSONObject()
            jg.put("groupId", g.getInt("group_id"))
            jg.put("name", g.getString("name"))
            groups.put(jg)
        }
        outjson.put("groups", groups)

        JSONArray activity = new JSONArray()
        for (Record a : db.fetchAll(20, """select ts, event_type, result, detail, source_ip
                                             from audit_event
                                            where target_type = 'USER' and target_id = ?
                                            order by ts desc""", u.getString("username"))) {
            JSONObject ja = new JSONObject()
            ja.put("ts", a.getDateTime("ts"))
            ja.put("eventType", a.getString("event_type"))
            ja.put("result", a.getString("result"))
            ja.put("detail", a.getString("detail"))
            ja.put("sourceIp", a.getString("source_ip"))
            activity.put(ja)
        }
        outjson.put("activity", activity)
    }

    /**
     * Create a user.
     */
    void create(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        //  Section 30.  Checked at the service, not in the screen.
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_USERS)
        String actor = servlet.getUserData().getUsername()
        Integer id = Directory.createUser(db,
                                          injson.getString("username"),
                                          injson.getString("displayName"),
                                          injson.getString("email"),
                                          injson.getString("password"),
                                          injson.getBoolean("isAdmin", false),
                                          actor)
        outjson.put("userId", id)
    }

    /**
     * Enable or disable a user.
     *
     * Disabling is the single obvious action the product plan asks for
     * (section 35), so it is its own method rather than a flag buried in a
     * general update.
     */
    void setEnabled(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        //  Section 30.  Checked at the service, not in the screen.
        AdminRoles.requireMayModifyUser(db, servlet.getUserData().getUserId(), injson.getInt('userId'))
        String actor = servlet.getUserData().getUsername()
        Directory.setEnabled(db, injson.getInt("userId"), injson.getBoolean("enabled"), actor)
    }

    /**
     * Set a user's password.
     */
    void setPassword(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        //  Section 30.  Checked at the service, not in the screen.
        AdminRoles.requireMayModifyUser(db, servlet.getUserData().getUserId(), injson.getInt('userId'))
        String actor = servlet.getUserData().getUsername()
        Directory.setPassword(db, injson.getInt("userId"), injson.getString("password"), actor)
    }

    /**
     * Add or remove a group membership.
     */
    void setMembership(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        //  Section 30.  Checked at the service, not in the screen.
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_GROUPS)
        String actor = servlet.getUserData().getUsername()
        Directory.setMembership(db, injson.getInt("userId"), injson.getInt("groupId"),
                                injson.getBoolean("member"), actor)
    }

    /**
     * Edit a user's descriptive fields.
     *
     * The login name is deliberately not editable.  It is a POSIX user name
     * that appears in file ownership on every managed computer; changing it
     * centrally would orphan every file the person owns.
     */
    void update(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        //  Section 30.  Checked at the service, not in the screen.
        AdminRoles.requireMayModifyUser(db, servlet.getUserData().getUserId(), injson.getInt('userId'))
        String actor = servlet.getUserData().getUsername()
        Integer userId = injson.getInt("userId")

        Record u = db.fetchOne("select * from sd_user where user_id = ?", userId)
        if (u == null)
            throw new Exception("No such user.")

        u.set("display_name", injson.getString("displayName", u.getString("display_name")))
        u.set("email",        injson.getString("email",       u.getString("email")))
        u.set("notes",        injson.getString("notes",       u.getString("notes")))
        u.set("login_shell",  injson.getString("shell",       u.getString("login_shell")))

        //  Promoting or demoting an administrator is a security-relevant change,
        //  so it is recorded separately from the rest of the edit.
        boolean adminChanged = false
        if (injson.has("isAdmin")) {
            boolean wasAdmin = u.getBoolean("is_admin")
            boolean nowAdmin = injson.getBoolean("isAdmin")
            if (wasAdmin != nowAdmin) {
                //  Refuse to remove the last administrator: an organization with
                //  none cannot be administered again without database surgery.
                if (wasAdmin && !nowAdmin) {
                    long remaining = db.fetchCount(
                        "select 1 from sd_user where is_admin = true and enabled = true and user_id <> ?", userId)
                    if (remaining == 0)
                        throw new Exception("This is the only administrator.  Make someone else an administrator first.")
                }
                u.set("is_admin", nowAdmin)
                adminChanged = true
            }
        }

        u.setDateTime("modified", new java.util.Date())
        u.update()

        Settings.bumpPolicyVersion(db)
        Audit.admin(db, Audit.USER_MODIFIED, actor, "USER", u.getString("username"),
                    adminChanged ? ("administrator: " + u.getBoolean("is_admin")) : null)
    }

    /**
     * Delete a user and their private group.
     *
     * Their POSIX uid is never handed out again (see PosixIds), so files they
     * left behind on managed computers stay orphaned rather than being silently
     * inherited by the next person created.
     */
    void delete(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        //  Section 30.  Checked at the service, not in the screen.
        AdminRoles.requireMayModifyUser(db, servlet.getUserData().getUserId(), injson.getInt('userId'))
        String actor = servlet.getUserData().getUsername()
        Integer userId = injson.getInt("userId")

        Record u = db.fetchOne("select * from sd_user where user_id = ?", userId)
        if (u == null)
            throw new Exception("No such user.")

        String username = u.getString("username")
        if (username == actor)
            throw new Exception("You cannot delete your own account.")

        if (u.getBoolean("is_admin")) {
            long remaining = db.fetchCount(
                "select 1 from sd_user where is_admin = true and enabled = true and user_id <> ?", userId)
            if (remaining == 0)
                throw new Exception("This is the only administrator.  Make someone else an administrator first.")
        }

        //  The Kerberos principal does not cascade either -- it lives in a
        //  different database entirely.  Left behind, it outlives the account,
        //  and recreating the same username later would silently inherit the
        //  old principal and whatever password it had.
        String krbRealm = Krb.realm(db)
        if (krbRealm != null) {
            Krb.Result kr = Krb.deleteUser(username, krbRealm)
            if (!kr.ok) {
                //  Reported, not fatal: the account must still go.  A principal
                //  with no account behind it is found by the compliance check
                //  rather than being lost.
                Audit.admin(db, Audit.USER_DELETED, actor, "USER", username,
                            "the account was deleted but its Kerberos principal could not be removed;"
                          + " it will appear as a principal with no account")
            }
        }

        //  Shared-directory permissions naming this person.  These cannot
        //  cascade in the database: subject_id is polymorphic -- it holds a user
        //  id or a group id depending on subject_type -- so no foreign key can
        //  be declared on it, and nothing removes them automatically.
        long sharePerms = db.fetchCount("select 1 from file_share_permission"
                                      + " where subject_type = 'USER' and subject_id = ?", userId)
        if (sharePerms > 0) {
            db.execute("delete from file_share_permission where subject_type = 'USER' and subject_id = ?",
                       userId)
            Audit.admin(db, Audit.USER_DELETED, actor, "USER", username,
                        "removed " + sharePerms + " shared-directory permission(s) naming this person")
        }

        //  credential and user_group cascade; the private group does not, since
        //  nothing references it by foreign key.
        db.execute("delete from sd_group where name = ? and is_private = true", username)
        u.delete()

        Settings.bumpPolicyVersion(db)
        Audit.admin(db, Audit.USER_DELETED, actor, "USER", username,
                    "uid " + u.getLong("posix_uid") + " is retired and will not be reused")
    }
}
