package services

import com.tuxdom.auth.AdminRoles
import com.tuxdom.policy.Compliance
import org.kissweb.database.Connection
import org.kissweb.database.Record
import org.kissweb.json.JSONArray
import org.kissweb.json.JSONObject
import org.kissweb.restServer.ProcessServlet

/**
 * What the computers are, and which of them need attention.
 *
 * Version 2 plan sections 22 to 24.  Two sentences in the plan shape this
 * whole file:
 *
 *   - section 23: "Use ordinary filters in the web UI.  A special query
 *     language is unnecessary."  So {@link #search} takes named filters that
 *     each answer one of the plan's own example questions, and there is no
 *     parser anywhere.  A query language is a feature that has to be learned,
 *     documented, escaped, and defended against injection, to replace four
 *     drop-downs.
 *
 *   - section 24: "The dashboard should emphasize exceptions rather than
 *     produce large amounts of noise."  So {@link #dashboard} returns the
 *     computers that need attention and a count of the ones that do not.  A
 *     list of two hundred healthy machines is not a dashboard; it is a haystack
 *     with the needles mixed in.
 */
class Inventory {

    /**
     * Every computer, with its inventory and current status.
     *
     * The filters correspond one for one with the questions section 23 asks:
     * running a particular OS, low on disk, agent out of date, not seen
     * recently.  Each is optional; omitting them all returns everything.
     */
    void search(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        String os          = (injson.getString('os', '') ?: '').trim()
        int    freeUnderGb = injson.getInt('freeUnderGb', 0)
        int    notSeenDays = injson.getInt('notSeenDays', 0)
        String agentBelow  = (injson.getString('agentBelow', '') ?: '').trim()
        String state       = (injson.getString('state', '') ?: '').trim()

        JSONArray arr = new JSONArray()
        int compliant = 0

        for (Record c : db.fetchAll('select * from computer order by hostname')) {
            Compliance.Status st = Compliance.forComputer(db, c)

            //  Filters are applied here rather than in SQL because two of them
            //  -- the compliance state and "agent older than" -- are computed,
            //  not stored.  Pushing half the filtering into SQL and leaving the
            //  rest here is how a list ends up disagreeing with its own count.
            if (!os.isEmpty()) {
                String have = ((c.getString('os_name') ?: '') + ' ' + (c.getString('os_version') ?: '')).toLowerCase()
                if (!have.contains(os.toLowerCase()))
                    continue
            }
            if (freeUnderGb > 0) {
                Long free = c.getLong('storage_free_bytes')
                if (free == null || free >= (long) freeUnderGb * 1024L * 1024L * 1024L)
                    continue
            }
            if (notSeenDays > 0) {
                if (st.minutesSinceCheckin >= 0 && st.minutesSinceCheckin < notSeenDays * 24L * 60L)
                    continue
            }
            if (!agentBelow.isEmpty()) {
                String v = c.getString('agent_version') ?: ''
                if (v.isEmpty() || compareVersions(v, agentBelow) >= 0)
                    continue
            }
            if (!state.isEmpty()) {
                if (state != st.reachability && state != st.compliance)
                    continue
            }

            if ('COMPLIANT' == st.compliance)
                compliant++
            arr.put(describe(c, st))
        }

        outjson.put('computers', arr)
        outjson.put('compliantCount', compliant)
    }

    /**
     * The exceptions, and nothing else.
     *
     * Returns only computers needing attention, plus the counts an
     * administrator needs to know the rest are fine.  Section 24's "emphasize
     * exceptions" is a instruction about what NOT to return.
     */
    void dashboard(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        JSONArray needing = new JSONArray()
        int total = 0, online = 0, compliant = 0
        Map<String, Integer> byKind = new LinkedHashMap<>()

        for (Record c : db.fetchAll('select * from computer order by hostname')) {
            total++
            Compliance.Status st = Compliance.forComputer(db, c)
            if ('ONLINE' == st.reachability)
                online++
            if ('COMPLIANT' == st.compliance) {
                compliant++
                continue
            }
            for (Compliance.Finding f : st.findings)
                byKind.put(f.kind, (byKind.get(f.kind) ?: 0) + 1)
            needing.put(describe(c, st))
        }

        JSONArray kinds = new JSONArray()
        for (Map.Entry<String, Integer> e : byKind.entrySet()) {
            JSONObject o = new JSONObject()
            o.put('kind', e.key)
            o.put('count', e.value)
            kinds.put(o)
        }

        outjson.put('needingAttention', needing)
        outjson.put('byKind', kinds)
        outjson.put('total', total)
        outjson.put('online', online)
        outjson.put('compliant', compliant)
    }

    /**
     * Everything known about one computer, for its detail screen.
     */
    void detail(JSONObject injson, JSONObject outjson, Connection db, ProcessServlet servlet) {
        int computerId = injson.getInt('computerId')
        Record c = db.fetchOne('select * from computer where computer_id = ?', computerId)
        if (c == null)
            throw new Exception('No such computer.')

        Compliance.Status st = Compliance.forComputer(db, c)
        JSONObject o = describe(c, st)

        JSONArray pkgs = new JSONArray()
        for (Record p : db.fetchAll('select package_name from computer_package where computer_id = ?'
                                  + ' order by package_name', computerId))
            pkgs.put(p.getString('package_name'))
        o.put('policyPackagesInstalled', pkgs)

        outjson.put('computer', o)
    }

    private static JSONObject describe(Record c, Compliance.Status st) {
        JSONObject o = new JSONObject()
        o.put('computerId', c.getInt('computer_id'))
        o.put('hostname', c.getString('hostname'))
        o.put('osName', c.getString('os_name') ?: '')
        o.put('osVersion', c.getString('os_version') ?: '')
        o.put('kernelVersion', c.getString('kernel_version') ?: '')
        o.put('architecture', c.getString('architecture') ?: '')
        o.put('cpuModel', c.getString('cpu_model') ?: '')
        o.put('cpuCount', c.getInt('cpu_count') ?: 0)
        o.put('agentVersion', c.getString('agent_version') ?: '')
        o.put('primaryIp', c.getString('primary_ip') ?: '')
        o.put('packageCount', c.getInt('package_count') ?: 0)
        o.put('securityUpdates', c.getInt('security_updates') ?: 0)

        Long mem = c.getLong('memory_bytes')
        o.put('memory', mem == null || mem == 0 ? '' : Compliance.humanBytes(mem))
        Long tot = c.getLong('storage_bytes')
        Long fre = c.getLong('storage_free_bytes')
        o.put('storage', tot == null || tot == 0 ? '' : Compliance.humanBytes(tot))
        o.put('storageFree', fre == null ? '' : Compliance.humanBytes(fre))

        o.put('lastBoot', c.getDateTime('last_boot')?.toString() ?: '')
        o.put('lastCheckin', c.getDateTime('last_checkin')?.toString() ?: '')
        o.put('minutesSinceCheckin', st.minutesSinceCheckin)
        o.put('reachability', st.reachability)
        o.put('compliance', st.compliance)

        JSONArray findings = new JSONArray()
        for (Compliance.Finding f : st.findings) {
            JSONObject fo = new JSONObject()
            fo.put('kind', f.kind)
            fo.put('sentence', f.sentence)
            findings.put(fo)
        }
        o.put('findings', findings)
        return o
    }

    /**
     * Compare two dotted version strings.
     *
     * Written out rather than compared as strings because "0.10.0" sorts before
     * "0.9.0" alphabetically, which would report every up-to-date agent as
     * outdated the first time a component reached double digits.
     */
    private static int compareVersions(String a, String b) {
        String[] as = a.split('[.-]')
        String[] bs = b.split('[.-]')
        int n = Math.max(as.length, bs.length)
        for (int i = 0; i < n; i++) {
            int ai = i < as.length ? toInt(as[i]) : 0
            int bi = i < bs.length ? toInt(bs[i]) : 0
            if (ai != bi)
                return ai < bi ? -1 : 1
        }
        return 0
    }

    /**
     * The leading digits of a version component, as a number.
     *
     * Character.digit rather than comparing against '0' and '9'.  In Groovy a
     * single-quoted literal is a String, not a char, so "ch >= '0'" compares a
     * Character with a String and "ch - '0'" is not the arithmetic it looks
     * like.  Written the Java way it compiled, ran, and quietly returned zero
     * for every component -- which made every version compare EQUAL, so the
     * "agents older than X" filter excluded the whole fleet and looked like a
     * filter that simply matched nothing.
     */
    private static int toInt(String s) {
        int v = 0
        for (int i = 0; i < s.length(); i++) {
            int d = Character.digit(s.charAt(i), 10)
            if (d < 0)
                break
            v = v * 10 + d
        }
        return v
    }
}
