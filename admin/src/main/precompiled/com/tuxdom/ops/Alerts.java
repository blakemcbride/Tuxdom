package com.tuxdom.ops;

import com.tuxdom.agent.AgentVersions;
import com.tuxdom.policy.Compliance;
import org.kissweb.database.Connection;
import org.kissweb.database.Record;

import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * What an administrator needs to do something about, and nothing else.
 * <br><br>
 * Version 2 plan section 34: "Version 2 should notify administrators only about
 * actionable issues… Avoid constant informational notifications." Its examples
 * are all counts -- "12 computers have not checked in for 7 days" -- which is
 * the shape this produces: <b>one alert per kind, not one per computer</b>.
 * Twelve separate notifications about twelve silent machines is the same
 * information arranged so that nobody reads any of it.
 * <br><br>
 * <b>Alerts are computed, never stored.</b> There is no alert table, no raise,
 * no clear, no acknowledge. Those exist to manage the lifecycle of a record,
 * and a record has a lifecycle only because it can outlive the thing it
 * describes -- which is exactly the failure that teaches people to ignore
 * alerts. Computed from current state, an alert cannot be stale: fix the
 * machine and the alert is gone the next time anybody looks, without anybody
 * having to remember to dismiss it.
 * <br><br>
 * The cost is that "when did this start" cannot be answered from here. That is
 * a real loss and the audit log is where it belongs, because the audit log is
 * already the thing that records history and is already trusted to.
 */
public class Alerts {

    /** A computer unheard from for this long is worth mentioning. */
    private static final long SILENT_DAYS = 7;

    /** One actionable thing, in the words an administrator would use. */
    public static class Alert {
        /** A stable identifier for the kind, for the console to key on. */
        public final String kind;
        /** How many things are affected. */
        public final int count;
        /** The sentence to show. */
        public final String sentence;
        /** What to do about it, when that is not obvious from the sentence. */
        public final String action;
        /** ATTENTION or SECURITY -- two, because more would be a ranking nobody agreed. */
        public final String category;

        Alert(String kind, int count, String sentence, String action, String category) {
            this.kind = kind;
            this.count = count;
            this.sentence = sentence;
            this.action = action;
            this.category = category;
        }
    }

    private Alerts() {
    }

    /**
     * Everything currently worth an administrator's attention.
     *
     * @param db the database connection
     * @return the alerts, most affected first; empty when nothing needs doing
     * @throws Exception on database error
     */
    public static List<Alert> current(Connection db) throws Exception {
        List<Alert> out = new ArrayList<>();

        int silent = 0, policyFailed = 0, diskFull = 0, missingPackage = 0;
        int unsupportedAgent = 0, approachingAgent = 0, staleAgent = 0;

        long silentCutoffMinutes = SILENT_DAYS * 24 * 60;

        for (Record c : db.fetchAll("select * from computer where enabled = true")) {
            Compliance.Status st = Compliance.forComputer(db, c);

            if (st.minutesSinceCheckin < 0 || st.minutesSinceCheckin > silentCutoffMinutes)
                silent++;

            for (Compliance.Finding f : st.findings) {
                if ("POLICY_FAILED".equals(f.kind))
                    policyFailed++;
                else if ("DISK_FULL".equals(f.kind))
                    diskFull++;
                else if ("PACKAGE_MISSING".equals(f.kind))
                    missingPackage++;
            }

            String v = c.getString("agent_version");
            switch (AgentVersions.supportFor(v)) {
                case UNSUPPORTED:
                    unsupportedAgent++;
                    break;
                case APPROACHING:
                    approachingAgent++;
                    break;
                default:
                    break;
            }
        }

        //  An agent release is published and computers have not taken it.
        for (Record rel : db.fetchAll("select * from agent_release")) {
            String platform = rel.getString("platform");
            for (Record c : db.fetchAll("select os_name, agent_version from computer where enabled = true")) {
                String have = c.getString("agent_version");
                if (have == null)
                    continue;
                if (!platform.equals(com.tuxdom.policy.SoftwareCatalog.familyOf(c.getString("os_name"))))
                    continue;
                if (AgentVersions.compare(have, rel.getString("version")) < 0)
                    staleAgent++;
            }
        }

        if (silent > 0)
            out.add(new Alert("COMPUTERS_SILENT", silent,
                plural(silent, "computer has", "computers have")
                    + " not checked in for " + SILENT_DAYS + " days.",
                "They may be switched off, off the network, or no longer in use.  "
                    + "Remove the ones that have gone for good so they stop being counted.",
                "ATTENTION"));

        if (policyFailed > 0)
            out.add(new Alert("POLICY_FAILED", policyFailed,
                plural(policyFailed, "computer", "computers") + " failed to apply policy.",
                "Each one reports why on its own page.", "ATTENTION"));

        if (unsupportedAgent > 0)
            out.add(new Alert("AGENT_UNSUPPORTED", unsupportedAgent,
                plural(unsupportedAgent, "computer is", "computers are")
                    + " running an agent older than this server supports.",
                "Central logins on those computers may stop working.  Upgrade them.",
                "SECURITY"));

        if (approachingAgent > 0)
            out.add(new Alert("AGENT_APPROACHING", approachingAgent,
                plural(approachingAgent, "computer is", "computers are")
                    + " running an agent approaching the end of support.",
                "Plan an upgrade before it becomes urgent.", "ATTENTION"));

        if (staleAgent > 0)
            out.add(new Alert("AGENT_STALE", staleAgent,
                plural(staleAgent, "computer has", "computers have")
                    + " not taken the published agent release.",
                "Check the rollout stage, or whether updates are set to notify rather than install.",
                "ATTENTION"));

        if (diskFull > 0)
            out.add(new Alert("DISK_FULL", diskFull,
                plural(diskFull, "computer is", "computers are") + " nearly out of disk space.",
                "", "ATTENTION"));

        if (missingPackage > 0)
            out.add(new Alert("PACKAGE_MISSING", missingPackage,
                plural(missingPackage, "computer is", "computers are")
                    + " missing software their policy requires.",
                "The agent retries hourly; a package that never arrives is usually a name "
                    + "that is not in any configured repository.", "ATTENTION"));

        //  Security matters that are not about computers.
        int adminsWithoutMfa = 0;
        for (Record u : db.fetchAll("select u.user_id from sd_user u"
                                  + " where u.is_admin = true and u.enabled = true")) {
            Record m = db.fetchOne("select 1 as present from mfa_credential"
                                 + " where user_id = ? and confirmed = true", u.getInt("user_id"));
            if (m == null)
                adminsWithoutMfa++;
        }
        if (adminsWithoutMfa > 0)
            out.add(new Alert("ADMIN_NO_MFA", adminsWithoutMfa,
                plural(adminsWithoutMfa, "administrator has", "administrators have")
                    + " not set up multi-factor authentication.",
                "An administrator account protected by a password alone is the shortest path "
                    + "into everything this server manages.", "SECURITY"));

        //  Applications that reach nobody are usually half-finished
        //  registrations, and they are worth saying because the administrator
        //  who created one believes it works.
        int emptyApps = 0;
        for (Record a : db.fetchAll("select application_id from application where enabled = true")) {
            Record any = db.fetchOne("select 1 as present from application_access where application_id = ?",
                                     a.getInt("application_id"));
            if (any == null)
                emptyApps++;
        }
        if (emptyApps > 0)
            out.add(new Alert("APP_NO_ACCESS", emptyApps,
                plural(emptyApps, "application has", "applications have") + " no one granted access.",
                "Nobody can sign in to them until a group or user is granted access.",
                "ATTENTION"));

        //  Expiring credentials, while there is still time to do something.
        int expiringCreds = 0;
        Date soon = new Date(System.currentTimeMillis() + 14L * 24 * 60 * 60 * 1000);
        for (Record c : db.fetchAll("select expires, revoked from api_credential where revoked is null")) {
            Date e = c.getDateOnly("expires");
            if (e != null && e.before(soon))
                expiringCreds++;
        }
        if (expiringCreds > 0)
            out.add(new Alert("CREDENTIAL_EXPIRING", expiringCreds,
                plural(expiringCreds, "API credential expires", "API credentials expire")
                    + " within a fortnight.",
                "Whatever uses them will stop working.  Issue replacements before then.",
                "ATTENTION"));

        out.sort((a, b) -> Integer.compare(b.count, a.count));
        return out;
    }

    /**
     * The dashboard summary of section 41.
     *
     * @param db the database connection
     * @return counts, keyed by name
     * @throws Exception on database error
     */
    public static Map<String, Integer> summary(Connection db) throws Exception {
        Map<String, Integer> m = new LinkedHashMap<>();

        m.put("usersActive", (int) db.fetchCount("select user_id from sd_user where enabled = true"));
        m.put("usersDisabled", (int) db.fetchCount("select user_id from sd_user where enabled = false"));

        int total = 0, healthy = 0, online = 0;
        for (Record c : db.fetchAll("select * from computer where enabled = true")) {
            total++;
            Compliance.Status st = Compliance.forComputer(db, c);
            if ("ONLINE".equals(st.reachability))
                online++;
            if ("COMPLIANT".equals(st.compliance))
                healthy++;
        }
        m.put("computersManaged", total);
        m.put("computersHealthy", healthy);
        m.put("computersNeedAttention", total - healthy);
        m.put("computersOnline", online);

        m.put("applications", (int) db.fetchCount("select application_id from application where enabled = true"));
        m.put("serviceAccounts", (int) db.fetchCount("select service_account_id from service_account where enabled = true"));
        return m;
    }

    private static String plural(int n, String one, String many) {
        return n + " " + (n == 1 ? one : many);
    }
}
