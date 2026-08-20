package com.tuxdom.policy;

import org.kissweb.database.Connection;
import org.kissweb.database.Record;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * What one computer's policy actually works out to, and where each value came
 * from.
 * <br><br>
 * Version 2 plan section 14 defines the precedence:
 * <pre>
 *   Organization defaults  →  Computer Group policies  →  Individual Computer
 * </pre>
 * "When a setting conflicts, the more specific assignment wins."
 * <br><br>
 * <b>Every value is returned with its origin, always.</b> Section 15 asks for
 * an Effective Policy view that says "Screen lock: 15 minutes, <i>from Standard
 * Security</i>", and adds that "the administrator should never need to manually
 * calculate inherited policy". Carrying the origin alongside the value is what
 * makes that possible without a second, parallel calculation that could
 * disagree with the first -- and a policy explanation that can disagree with
 * the policy is worse than none.
 * <br><br>
 * The same object answers both questions. {@link Resolved#value} is what the
 * agent is told; {@link Resolved#source} is what the administrator is shown.
 * They cannot drift because they are computed together.
 */
public class EffectivePolicy {

    /** One setting's final value, and why. */
    public static class Resolved {
        public final String key;
        public final String value;
        /** The policy it came from, or "Default" when nothing set it. */
        public final String source;
        /** ALL_COMPUTERS, COMPUTER_GROUP, COMPUTER, or DEFAULT. */
        public final String level;

        Resolved(String key, String value, String source, String level) {
            this.key = key;
            this.value = value;
            this.source = source;
            this.level = level;
        }
    }

    private EffectivePolicy() {
    }

    /**
     * Resolve every catalogue setting for one computer.
     *
     * @param db         the database connection
     * @param computerId the computer
     * @return every setting, in catalogue order, with its value and origin
     * @throws Exception on database error
     */
    public static Map<String, Resolved> forComputer(Connection db, Integer computerId) throws Exception {
        Map<String, Resolved> out = new LinkedHashMap<>();

        //  Start from the catalogue defaults, so every setting has an answer and
        //  the view never has a blank row an administrator has to interpret.
        for (SettingCatalog.Entry e : SettingCatalog.all())
            out.put(e.key, new Resolved(e.key, e.defaultValue, "Default", "DEFAULT"));

        //  Least specific first: each level overwrites what the last one said.
        //  Section 14's precedence is exactly this order, and expressing it as
        //  three passes rather than one clever query is deliberate -- the order
        //  is the rule, and it should be readable as the order.
        applyLevel(db, out, "ALL_COMPUTERS", null);

        for (Record g : db.fetchAll("select computer_group_id from computer_group_member"
                                  + " where computer_id = ? order by computer_group_id", computerId)) {
            applyLevel(db, out, "COMPUTER_GROUP", g.getInt("computer_group_id"));
        }

        applyLevel(db, out, "COMPUTER", computerId);

        return out;
    }

    /**
     * What software one computer's policy asks for, and where each entry came
     * from.
     * <br><br>
     * <b>Software inherits differently from settings, and it has to.</b> A
     * setting resolves by override -- the more specific assignment replaces the
     * general one, because a screen lock cannot be both 15 minutes and 30. A
     * software list resolves by <i>union</i>: "all computers require Firefox"
     * and "Developer Workstations require git" must produce both, on a developer
     * workstation. Treating software like a setting would silently drop one of
     * them, and the administrator would have no reason to suspect it -- each
     * policy would look correct on its own screen.
     * <br><br>
     * Precedence still exists, but only where there is a genuine conflict: when
     * one level requires something and another prohibits it, the more specific
     * assignment wins, the same rule as settings. That is the only case where
     * two policies cannot both be honoured.
     *
     * @param db         the database connection
     * @param computerId the computer
     * @return every named piece of software, with its disposition and origin
     * @throws Exception on database error
     */
    public static Map<String, Resolved> softwareFor(Connection db, Integer computerId) throws Exception {
        Map<String, Resolved> out = new LinkedHashMap<>();

        applySoftwareLevel(db, out, "ALL_COMPUTERS", null);

        for (Record g : db.fetchAll("select computer_group_id from computer_group_member"
                                  + " where computer_id = ? order by computer_group_id", computerId)) {
            applySoftwareLevel(db, out, "COMPUTER_GROUP", g.getInt("computer_group_id"));
        }

        applySoftwareLevel(db, out, "COMPUTER", computerId);

        return out;
    }

    private static void applySoftwareLevel(Connection db, Map<String, Resolved> out,
                                           String targetType, Integer targetId) throws Exception {
        for (Record p : policiesAt(db, targetType, targetId)) {
            String name = p.getString("name");
            for (Record s : db.fetchAll("select software_name, disposition from policy_software"
                                      + " where policy_id = ?", p.getInt("policy_id"))) {
                String software = s.getString("software_name");
                //  Union, not override: a name already required by a more
                //  general policy stays required.  The put() only changes
                //  anything when the disposition differs, which is the conflict
                //  case the more specific level is entitled to settle.
                out.put(software.toLowerCase(),
                        new Resolved(software, s.getString("disposition"), name, targetType));
            }
        }
    }

    /**
     * Apply every enabled policy assigned at one level.
     * <br><br>
     * Two policies at the same level that set the same thing differently is a
     * genuine ambiguity, and this resolves it by policy id -- last wins. That is
     * arbitrary, which is why the console shows which policy a value came from:
     * an administrator who sees a value they did not expect can see who set it
     * without reasoning about precedence at all.
     */
    private static Iterable<Record> policiesAt(Connection db, String targetType,
                                               Integer targetId) throws Exception {
        String sql = "select p.policy_id, p.name from policy p"
                   + " join policy_assignment a on a.policy_id = p.policy_id"
                   + " where p.enabled = true and a.target_type = ?"
                   + (targetId == null ? " and a.target_id is null" : " and a.target_id = ?")
                   + " order by p.policy_id";

        return targetId == null
            ? db.fetchAll(sql, targetType)
            : db.fetchAll(sql, targetType, targetId);
    }

    private static void applyLevel(Connection db, Map<String, Resolved> out,
                                   String targetType, Integer targetId) throws Exception {
        for (Record p : policiesAt(db, targetType, targetId)) {
            String name = p.getString("name");
            for (Record s : db.fetchAll("select setting_key, setting_value from policy_setting"
                                      + " where policy_id = ?", p.getInt("policy_id"))) {
                String key = s.getString("setting_key");
                //  A setting that has left the catalogue is ignored rather than
                //  sent onward: the agent would not know what to do with it, and
                //  silently forwarding unknown keys is how a fixed catalogue
                //  stops being fixed.
                if (SettingCatalog.get(key) == null)
                    continue;
                out.put(key, new Resolved(key, s.getString("setting_value"), name, targetType));
            }
        }
    }
}
