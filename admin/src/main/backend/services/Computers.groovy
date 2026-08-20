package services

import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import com.tuxdom.auth.AdminRoles
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.restServer.ProcessServlet
import com.tuxdom.Settings
import com.tuxdom.audit.Audit
import com.tuxdom.enroll.Enrollment

/**
 * Computer administration and enrollment codes.
 *
 * A computer page has to answer one question -- what is this computer and who
 * can use it (product plan section 11.3).  The "who" half arrives with access
 * rules in Phase 3; until then this covers identity, health, and the central
 * cutoff.
 */
class Computers {

    /** Checked in this recently: online. */
    private static final int ONLINE_SECONDS = 600

    /** Not seen for this long while enabled: needs attention. */
    private static final int STALE_DAYS = 7

    /**
     * Health, as one word an administrator can sort and filter on.
     *
     * Four states rather than two, because "we cut it off", "it is fine but
     * quiet", and "it should be talking to us and is not" call for completely
     * different responses.
     */
    private static String health(Record c, long now, long policyVersion) {
        if (!c.getBoolean("enabled"))
            return "Disabled"
        Date last = c.getDateTime("last_checkin")
        if (last == null)
            return "Never checked in"
        long age = now - last.getTime()
        if (age < ONLINE_SECONDS * 1000L) {
            Long applied = c.getLong("policy_version_applied")
            if (applied == null || applied < policyVersion)
                return "Updating"
            return "Online"
        }
        if (age > STALE_DAYS * 86400000L)
            return "Not seen recently"
        return "Offline"
    }

    private static JSONObject toJson(Record c, long now, long policyVersion) {
        JSONObject o = new JSONObject()
        o.put("computerId", c.getInt("computer_id"))
        o.put("machineId", c.getString("machine_id"))
        o.put("hostname", c.getString("hostname"))
        o.put("displayName", c.getString("display_name"))
        o.put("osName", c.getString("os_name"))
        o.put("osVersion", c.getString("os_version"))
        o.put("kernelVersion", c.getString("kernel_version"))
        o.put("agentVersion", c.getString("agent_version"))
        o.put("enabled", c.getBoolean("enabled"))
        o.put("lastIp", c.getString("last_ip"))
        o.put("hasCachedCredentials", c.getBoolean("has_cached_credentials"))
        o.put("policyVersionApplied", c.getLong("policy_version_applied"))
        o.put("enrolled", c.getDateTime("enrolled"))
        o.put("lastCheckin", c.getDateTime("last_checkin"))
        o.put("health", health(c, now, policyVersion))
        return o
    }

    /**
     * List enrolled computers.
     */
    void list(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        String search = injson.getString("search", "")
        long now = System.currentTimeMillis()
        long policyVersion = Settings.getLong(db, Settings.POLICY_VERSION, 1)

        List<Record> recs
        if (search == null || search.trim().isEmpty()) {
            recs = db.fetchAll("select * from computer order by hostname")
        } else {
            String like = "%" + search.trim().toLowerCase() + "%"
            recs = db.fetchAll("""select * from computer
                                   where lower(hostname) like ?
                                      or lower(coalesce(display_name,'')) like ?
                                      or lower(coalesce(os_name,'')) like ?
                                      or lower(coalesce(last_ip,'')) like ?
                                   order by hostname""", like, like, like, like)
        }

        JSONArray rows = new JSONArray()
        for (Record c : recs)
            rows.put(toJson(c, now, policyVersion))

        outjson.put("computers", rows)
        outjson.put("policyVersion", policyVersion)
    }

    /**
     * One computer, with its recent activity.
     */
    void get(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        Integer computerId = injson.getInt("computerId")
        Record c = db.fetchOne("select * from computer where computer_id = ?", computerId)
        if (c == null)
            throw new Exception("No such computer.")

        long policyVersion = Settings.getLong(db, Settings.POLICY_VERSION, 1)
        outjson.put("computer", toJson(c, System.currentTimeMillis(), policyVersion))
        outjson.put("policyVersion", policyVersion)

        Record cred = db.fetchOne("""select created, revoked from machine_credential
                                      where computer_id = ? order by machine_credential_id desc""", computerId)
        if (cred != null) {
            outjson.put("credentialCreated", cred.getDateTime("created"))
            outjson.put("credentialRevoked", cred.getDateTime("revoked"))
        }

        JSONArray activity = new JSONArray()
        for (Record a : db.fetchAll(25, """select ts, event_type, actor_id, result, detail, source_ip
                                             from audit_event
                                            where computer_id = ?
                                            order by ts desc""", computerId)) {
            JSONObject ja = new JSONObject()
            ja.put("ts", a.getDateTime("ts"))
            ja.put("eventType", a.getString("event_type"))
            ja.put("actorId", a.getString("actor_id"))
            ja.put("result", a.getString("result"))
            ja.put("detail", a.getString("detail"))
            ja.put("sourceIp", a.getString("source_ip"))
            activity.put(ja)
        }
        outjson.put("activity", activity)
    }

    /**
     * Change a computer's description.
     *
     * The hostname is reported by the machine itself and is not editable here;
     * editing it would make the console disagree with what the computer calls
     * itself, which is exactly the field an administrator uses to find it.
     */
    void update(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        String actor = servlet.getUserData().getUsername()
        Integer computerId = injson.getInt("computerId")

        Record c = db.fetchOne("select * from computer where computer_id = ?", computerId)
        if (c == null)
            throw new Exception("No such computer.")

        c.set("display_name", injson.getString("displayName", c.getString("display_name")))
        c.update()

        Audit.admin(db, Audit.COMPUTER_MODIFIED, actor, "COMPUTER", c.getString("hostname"), null)
    }

    /**
     * Produce a single-use enrollment code.
     *
     * The plaintext is returned here and nowhere else -- only its hash is
     * stored, so it cannot be shown again after this call returns.
     */
    void createEnrollmentCode(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        //  An enrollment code is how a new computer joins the organization.
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        Integer adminId = servlet.getUserData().getUserId()
        String actor = servlet.getUserData().getUsername()
        String note = injson.getString("note", null)

        String code = Enrollment.create(db, adminId, note)
        Audit.admin(db, Audit.ENROLL_CODE_CREATED, actor, "COMPUTER", note, null)

        outjson.put("code", code)
        outjson.put("expiresInMinutes", (int) (Enrollment.ttlSeconds() / 60))
    }

    /**
     * Outstanding enrollment codes.
     *
     * Only unused, unexpired ones, and never the code itself -- the database
     * holds a hash and nothing here can recover the plaintext.  What an
     * administrator needs is whether an unclaimed code is still out there, and
     * the ability to cancel it.
     */
    void listEnrollmentCodes(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        //  VIEW, deliberately, and not the MANAGE_COMPUTERS its two siblings
        //  require.
        //
        //  An outstanding enrollment code is a pending grant of membership in
        //  this organization, and noticing that three of them are unclaimed --
        //  and who created them, and when -- is exactly an auditor's job.
        //  Requiring MANAGE_COMPUTERS to read the list would mean the one role
        //  whose whole purpose is looking could not see them, while the role
        //  that can quietly create more is the only one that can.
        //
        //  Reading this discloses no secret: the plaintext exists only in the
        //  response to createEnrollmentCode, the database holds a hash, and
        //  nothing here can recover it.  What is refused is doing something --
        //  creating and revoking, which change who may join.
        //
        //  Stated rather than assumed, because until now this method had no
        //  check at all and was reachable by any administrator purely because
        //  nobody had written one.  That was an accident of "holding a session
        //  meant being an administrator", not a decision.
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.VIEW)

        JSONArray rows = new JSONArray()
        for (Record e : db.fetchAll("""select e.enrollment_code_id, e.created, e.expires, e.note,
                                              u.username as created_by
                                         from enrollment_code e
                                         left join sd_user u on u.user_id = e.created_by
                                        where e.used_at is null and e.expires > CURRENT_TIMESTAMP
                                        order by e.created desc""")) {
            JSONObject o = new JSONObject()
            o.put("codeId", e.getInt("enrollment_code_id"))
            o.put("created", e.getDateTime("created"))
            o.put("expires", e.getDateTime("expires"))
            o.put("note", e.getString("note"))
            o.put("createdBy", e.getString("created_by"))
            rows.put(o)
        }
        outjson.put("codes", rows)
    }

    /**
     * Cancel an outstanding enrollment code.
     *
     * Marked used rather than deleted, so the audit trail still shows that a
     * code existed and what became of it.
     */
    void revokeEnrollmentCode(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        String actor = servlet.getUserData().getUsername()
        Integer codeId = injson.getInt("codeId")

        Record e = db.fetchOne("select * from enrollment_code where enrollment_code_id = ?", codeId)
        if (e == null)
            throw new Exception("No such enrollment code.")
        if (e.getDateTime("used_at") != null)
            throw new Exception("That code has already been used.")

        e.setDateTime("used_at", new java.util.Date())
        e.update()

        Audit.admin(db, Audit.ENROLL_CODE_REVOKED, actor, "COMPUTER", e.getString("note"),
                    "cancelled before use")
    }

    /**
     * Enable or disable a computer.
     *
     * Disabling revokes the machine's credential, so its next request fails
     * authentication and the agent stops serving central users.  This is the
     * central cutoff for a lost or decommissioned machine.
     */
    void setEnabled(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        String actor = servlet.getUserData().getUsername()
        Integer computerId = injson.getInt("computerId")
        boolean enabled = injson.getBoolean("enabled")

        Record c = db.fetchOne("select * from computer where computer_id = ?", computerId)
        if (c == null)
            throw new Exception("No such computer.")
        c.set("enabled", enabled)
        c.update()

        if (!enabled) {
            db.execute("update machine_credential set revoked = CURRENT_TIMESTAMP where computer_id = ? and revoked is null", computerId)
        }

        Audit.admin(db, enabled ? Audit.COMPUTER_ENABLED : Audit.COMPUTER_DISABLED, actor,
                    "COMPUTER", c.getString("hostname"),
                    enabled ? "re-enrollment required; the credential stays revoked" : "credential revoked")

        //  Re-enabling restores the record but not the credential.  Say so, so
        //  the console can tell the administrator rather than letting them
        //  believe the machine is working again.
        outjson.put("requiresReEnrollment", enabled)
    }

    /**
     * Remove a computer entirely.
     *
     * For a machine that is gone -- scrapped, stolen, rebuilt.  The audit
     * history is preserved: audit_event.computer_id is ON DELETE SET NULL, so
     * the events survive with their detail text naming the machine.
     */
    void remove(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        AdminRoles.require(db, servlet.getUserData().getUserId(), AdminRoles.MANAGE_COMPUTERS)
        String actor = servlet.getUserData().getUsername()
        Integer computerId = injson.getInt("computerId")

        Record c = db.fetchOne("select * from computer where computer_id = ?", computerId)
        if (c == null)
            throw new Exception("No such computer.")

        String hostname = c.getString("hostname")
        String machineId = c.getString("machine_id")

        //  Audit before deleting: afterwards there is no row to name.
        Audit.admin(db, Audit.COMPUTER_REMOVED, actor, "COMPUTER", hostname,
                    "machine " + machineId + " removed from the organization")

        //  access_rule_target.target_id is polymorphic -- it holds either a
        //  computer id or a computer-group id -- so it cannot carry a foreign
        //  key and nothing cleans it up automatically.  Left alone, a removed
        //  machine leaves rules reading "Everyone may log in to a removed
        //  computer", which accumulate and make the Access screen harder to
        //  trust.  They grant nothing (computer ids are serial and never
        //  reused), so this is clarity rather than a security fix.
        List<Record> orphaned = db.fetchAll("""select r.access_rule_id
                                                 from access_rule r
                                                 join access_rule_target t on t.access_rule_id = r.access_rule_id
                                                where t.target_type = 'COMPUTER' and t.target_id = ?""",
                                            computerId)
        db.execute("delete from access_rule_target where target_type = 'COMPUTER' and target_id = ?", computerId)

        //  A rule whose last target just disappeared now applies to nothing.
        //  Say so rather than leaving a rule that looks active and is not.
        for (Record o : orphaned) {
            Integer ruleId = o.getInt("access_rule_id")
            if (db.fetchCount("select 1 from access_rule_target where access_rule_id = ?", ruleId) == 0) {
                //  See Groups.delete: the event says DISABLED, so disable it.
                db.execute("update access_rule set enabled = false where access_rule_id = ?", ruleId)
                Audit.admin(db, Audit.ACCESS_RULE_DISABLED, actor, "RULE", String.valueOf(ruleId),
                            "no longer applies to any computer: its only target was " + hostname)
            }
        }

        //  machine_credential cascades.  The computer keeps its local files and
        //  its PAM configuration until someone runs "tuxdom leave" on it,
        //  so removing a machine that still exists strands it.
        c.delete()

        Settings.bumpPolicyVersion(db)
    }
}
