package services

import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.restServer.ProcessServlet

/**
 * The audit trail.
 *
 * Audit data has to be searchable (product plan section 12) or it is only
 * useful to someone who already knows what they are looking for.  The filters
 * here are the ones an administrator actually starts from: a person, a kind of
 * event, or a time window.
 *
 * There is no method to delete or edit an audit event, and that is deliberate.
 */
class Audit {

    /** Event types offered as a filter, grouped so the list reads sensibly. */
    private static final List<String> FILTERABLE = [
        'USER_CREATED', 'USER_MODIFIED', 'USER_ENABLED', 'USER_DISABLED', 'USER_DELETED',
        'CREDENTIAL_RESET', 'GROUP_CREATED', 'GROUP_MODIFIED', 'GROUP_DELETED',
        'MEMBERSHIP_CHANGED', 'COMPUTER_ENROLLED', 'COMPUTER_ENABLED', 'COMPUTER_DISABLED',
        'COMPUTER_LEFT', 'COMPUTER_MODIFIED', 'COMPUTER_REMOVED',
        'ENROLL_CODE_CREATED', 'ENROLL_CODE_USED', 'ENROLL_CODE_REVOKED', 'ENROLL_FAILED',
        'COMPUTER_GROUP_CREATED', 'COMPUTER_GROUP_MODIFIED', 'COMPUTER_GROUP_DELETED',
        'COMPUTER_GROUP_MEMBERSHIP',
        'ACCESS_RULE_CREATED', 'ACCESS_RULE_DELETED', 'ACCESS_RULE_ENABLED', 'ACCESS_RULE_DISABLED',
        'SUDO_GRANTED', 'SUDO_REVOKED',
        'LOGIN_SUCCESS', 'LOGIN_FAILED', 'LOGIN_DENIED', 'LOGIN_THROTTLED',
        'CONSOLE_LOGIN', 'CONSOLE_LOGIN_FAIL', 'AGENT_ERROR'
    ]

    /**
     * Search the audit trail.
     */
    void search(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        String text      = injson.getString("search", "")
        String eventType = injson.getString("eventType", "")
        String result    = injson.getString("result", "")
        int hours        = injson.getInt("hours", 0)
        int max          = injson.getInt("max", 300)
        if (max > 2000)
            max = 2000

        StringBuilder sql = new StringBuilder("select * from audit_event where 1 = 1")
        List<Object> args = []

        if (eventType != null && !eventType.trim().isEmpty()) {
            sql.append(" and event_type = ?")
            args.add(eventType.trim())
        }
        if (result != null && !result.trim().isEmpty()) {
            sql.append(" and result = ?")
            args.add(result.trim())
        }
        if (hours > 0) {
            sql.append(" and ts > ?")
            args.add(new java.sql.Timestamp(System.currentTimeMillis() - (long) hours * 3600000L))
        }
        if (text != null && !text.trim().isEmpty()) {
            String like = "%" + text.trim().toLowerCase() + "%"
            sql.append(""" and (lower(coalesce(actor_id,'')) like ?
                             or lower(coalesce(target_id,'')) like ?
                             or lower(coalesce(detail,'')) like ?
                             or lower(coalesce(source_ip,'')) like ?)""")
            args.add(like); args.add(like); args.add(like); args.add(like)
        }
        sql.append(" order by ts desc")

        JSONArray rows = new JSONArray()
        for (Record a : db.fetchAll(max, sql.toString(), args.toArray())) {
            JSONObject o = new JSONObject()
            o.put("ts", a.getDateTime("ts"))
            o.put("eventType", a.getString("event_type"))
            o.put("actorType", a.getString("actor_type"))
            o.put("actorId", a.getString("actor_id"))
            o.put("targetType", a.getString("target_type"))
            o.put("targetId", a.getString("target_id"))
            o.put("result", a.getString("result"))
            o.put("sourceIp", a.getString("source_ip"))
            o.put("detail", a.getString("detail"))
            rows.put(o)
        }
        outjson.put("events", rows)
        outjson.put("returned", rows.length())
        outjson.put("truncated", rows.length() >= max)
    }

    /**
     * The event types available as filters, for populating the drop-down.
     */
    void eventTypes(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        JSONArray types = new JSONArray()
        for (String t : FILTERABLE)
            types.put(t)
        outjson.put("eventTypes", types)
    }
}
