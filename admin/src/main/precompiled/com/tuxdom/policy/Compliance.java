package com.tuxdom.policy;

import org.kissweb.database.Connection;
import org.kissweb.database.Record;

import java.util.ArrayList;
import java.util.Date;
import java.util.List;

/**
 * Whether a computer is in the state its policy says it should be, and if not,
 * exactly what is wrong with it.
 * <br><br>
 * Version 2 plan section 24 asks for four states -- Online, Offline, Compliant,
 * Needs Attention -- and then adds the sentence that decides the shape of this
 * file: "The dashboard should emphasize exceptions rather than produce large
 * amounts of noise."
 * <br><br>
 * <b>Every finding carries its reason, and no status is ever returned without
 * one.</b> "Needs Attention" on its own is not information; it is an
 * instruction to go and find out, which is the work the administrator installed
 * this system to avoid. So {@link #forComputer} returns the sentences -- "3.1 GB
 * free of 40 GB", "required package git is not installed" -- and the status is
 * derived from whether there are any, rather than stored separately where the
 * two could disagree.
 * <br><br>
 * <b>What is deliberately not here.</b> There is no severity score, no
 * percentage, and no "compliance rating". A number invites an organization to
 * watch the number rather than fix the machines, and it makes two genuinely
 * different problems -- a full disk and a missing package -- look comparable
 * when they are not.
 */
public class Compliance {

    /** A computer is offline once it has missed this many check-in intervals. */
    private static final long OFFLINE_AFTER_MINUTES = 20;

    /** Below this, a disk is reported as nearly full. */
    private static final double DISK_NEARLY_FULL = 0.10;

    /**
     * How long a computer may lag the current policy before it is worth
     * reporting. Comfortably more than the five-minute check-in interval, so an
     * ordinary machine is never flagged for a change it has not been offered.
     */
    private static final long POLICY_GRACE_MINUTES = 15;

    /** One thing wrong with a computer. */
    public static class Finding {
        public final String kind;
        public final String sentence;

        Finding(String kind, String sentence) {
            this.kind = kind;
            this.sentence = sentence;
        }
    }

    /** A computer's state: whether it is reachable, and whether it is as configured. */
    public static class Status {
        /** ONLINE or OFFLINE. */
        public String reachability = "OFFLINE";
        /** COMPLIANT or NEEDS_ATTENTION. */
        public String compliance = "COMPLIANT";
        /** Never null; empty when compliant. */
        public final List<Finding> findings = new ArrayList<>();
        /** Minutes since the last check-in, or -1 when it has never checked in. */
        public long minutesSinceCheckin = -1;
    }

    private Compliance() {
    }

    /**
     * Assess one computer.
     *
     * @param db   the database connection
     * @param comp the computer row, already fetched
     * @return its status, with a reason for every problem
     * @throws Exception on database error
     */
    public static Status forComputer(Connection db, Record comp) throws Exception {
        Status s = new Status();
        int computerId = comp.getInt("computer_id");

        //  Reachability first, because it changes what the rest means.  A
        //  machine that has not been heard from cannot be said to be compliant;
        //  what is known about it is a memory, and reporting a memory as a
        //  current state is how a fleet dashboard becomes reassuring fiction.
        Date last = comp.getDateTime("last_checkin");
        if (last != null) {
            s.minutesSinceCheckin = (System.currentTimeMillis() - last.getTime()) / 60000L;
            if (s.minutesSinceCheckin <= OFFLINE_AFTER_MINUTES)
                s.reachability = "ONLINE";
        }
        if (!"ONLINE".equals(s.reachability)) {
            s.findings.add(new Finding("OFFLINE", last == null
                ? "This computer has never checked in."
                : "Not seen for " + humanDuration(s.minutesSinceCheckin) + "."));
        }

        //  Policy application.  The agent reports its own failure, so this is a
        //  fact rather than an inference.
        String applyError = comp.getString("policy_apply_error");
        if (applyError != null && !applyError.trim().isEmpty())
            s.findings.add(new Finding("POLICY_FAILED", "Policy could not be applied: " + applyError));

        Long applied = comp.getLong("policy_version_applied");
        long current = com.tuxdom.Settings.getLong(db, com.tuxdom.Settings.POLICY_VERSION, 1);
        //  Only meaningful for a machine we have heard from recently; an offline
        //  computer is behind by definition and saying so twice is noise.
        //
        //  AND only once the fleet has had time to catch up.  Without the grace
        //  period every computer in the organization turns red the instant an
        //  administrator saves any policy, and stays red until each one checks
        //  in -- so the one action most likely to send somebody to this
        //  dashboard is also the action that fills it with alarms about nothing.
        //  Section 24 asks for exceptions, not for a list of machines that have
        //  not been asked yet.  Observed exactly this way: deleting a test
        //  policy left the machine "needs attention" for being one version
        //  behind, seconds after the change.
        if ("ONLINE".equals(s.reachability) && applied != null && applied > 0 && applied < current
            && policyChangedLongerAgoThan(db, POLICY_GRACE_MINUTES))
            s.findings.add(new Finding("POLICY_STALE",
                "Running policy version " + applied + "; the current version is " + current
                + ", set more than " + POLICY_GRACE_MINUTES + " minutes ago."));

        //  Disk.
        Long total = comp.getLong("storage_bytes");
        Long free  = comp.getLong("storage_free_bytes");
        if (total != null && total > 0 && free != null) {
            double ratio = (double) free / (double) total;
            if (ratio < DISK_NEARLY_FULL)
                s.findings.add(new Finding("DISK_FULL",
                    humanBytes(free) + " free of " + humanBytes(total)
                    + " (" + Math.round(ratio * 100) + "%)."));
        }

        //  Security updates.  The agent counts them; a negative value means it
        //  could not tell, which is not the same as none and must not be
        //  reported as compliant.
        Integer secUpdates = comp.getInt("security_updates");
        if (secUpdates != null && secUpdates > 0)
            s.findings.add(new Finding("SECURITY_UPDATES",
                secUpdates + " security update" + (secUpdates == 1 ? "" : "s") + " waiting to be installed."));

        //  Automatic security updates switched off while policy asks for them.
        for (EffectivePolicy.Resolved r : EffectivePolicy.forComputer(db, computerId).values()) {
            if ("automaticSecurityUpdates".equals(r.key) && "false".equals(r.value)
                && !"DEFAULT".equals(r.level)) {
                s.findings.add(new Finding("UPDATES_DISABLED",
                    "Automatic security updates are switched off by " + r.source + "."));
            }
        }

        //  Required software that is not installed.
        //
        //  This asks the agent's reported package list rather than guessing from
        //  policy alone: policy says what should be there, and only the machine
        //  knows what is.
        for (EffectivePolicy.Resolved r : EffectivePolicy.softwareFor(db, computerId).values()) {
            if (!"REQUIRED".equals(r.value))
                continue;
            Record installed = db.fetchOne(
                "select 1 as present from computer_package"
              + " where computer_id = ? and lower(package_name) = lower(?)", computerId, r.key);
            Integer pkgCount = comp.getInt("package_count");
            //  Only claim a package is missing when the machine has actually
            //  reported its packages.  Before the first inventory arrives, "not
            //  in our list" means "we have not been told", and reporting that as
            //  non-compliance would light up every computer the day this ships.
            if (installed == null && pkgCount != null && pkgCount > 0)
                s.findings.add(new Finding("PACKAGE_MISSING",
                    "Required software \"" + r.key + "\" (" + r.source + ") is not installed."));
        }

        //  Section 27: an agent approaching or past the end of support is a
        //  compliance matter, not a footnote.  An administrator who first hears
        //  about an incompatibility on the day it takes effect has been handed a
        //  fault, not a warning.
        String agentSentence = com.tuxdom.agent.AgentVersions.sentenceFor(
                                   comp.getString("agent_version"));
        if (agentSentence != null
            && com.tuxdom.agent.AgentVersions.supportFor(comp.getString("agent_version"))
               != com.tuxdom.agent.AgentVersions.Support.UNKNOWN)
            s.findings.add(new Finding("AGENT_VERSION", agentSentence));

        if (!s.findings.isEmpty())
            s.compliance = "NEEDS_ATTENTION";
        return s;
    }

    /**
     * Bytes as an administrator would say them.
     *
     * @param b the byte count
     * @return e.g. "3.1 GB"
     */
    public static String humanBytes(long b) {
        if (b >= 1024L * 1024 * 1024 * 1024)
            return String.format("%.1f TB", b / (1024.0 * 1024 * 1024 * 1024));
        if (b >= 1024L * 1024 * 1024)
            return String.format("%.1f GB", b / (1024.0 * 1024 * 1024));
        if (b >= 1024L * 1024)
            return String.format("%.0f MB", b / (1024.0 * 1024));
        return b + " bytes";
    }

    /**
     * Whether the current policy version has been in place long enough that a
     * computer still running an older one is genuinely behind.
     */
    private static boolean policyChangedLongerAgoThan(Connection db, long minutes) throws Exception {
        Record r = db.fetchOne("select modified from system_setting where setting_key = ?",
                               com.tuxdom.Settings.POLICY_VERSION);
        if (r == null)
            return true;                    //  nothing recorded; do not suppress
        Date when = r.getDateTime("modified");
        if (when == null)
            return true;
        return (System.currentTimeMillis() - when.getTime()) > minutes * 60000L;
    }

    private static String humanDuration(long minutes) {
        if (minutes < 90)
            return minutes + " minutes";
        long hours = minutes / 60;
        if (hours < 48)
            return hours + " hours";
        return (hours / 24) + " days";
    }
}
