package com.tuxdom.agent;

import com.tuxdom.Settings;
import com.tuxdom.policy.SoftwareCatalog;
import org.kissweb.database.Connection;
import org.kissweb.database.Record;

/**
 * Whether a particular computer should be offered a particular agent release,
 * right now.
 * <br><br>
 * Version 2 plan section 25: the administrator chooses "install automatically"
 * or "notify me first", and may stage a rollout -- "First: Test Computers,
 * Then: All Computers".
 * <br><br>
 * <b>Nothing here decides to upgrade anything.</b> This answers a question; the
 * agent decides, and section 26 gives it a list of checks to make first. That
 * separation matters because the server cannot know whether the machine in
 * front of it is mid-login, low on disk, or already running something newer,
 * and a server that issues instructions rather than offers is a server that can
 * be wrong about a hundred machines at once.
 */
public class AgentRollout {

    /** Setting key: AUTOMATIC or NOTIFY. */
    public static final String UPDATE_MODE = "agent_update_mode";
    /** Setting key: how far the rollout has been advanced (0 = not started). */
    public static final String ROLLOUT_STAGE = "agent_rollout_stage";

    /** What the server has to say to one computer about upgrading. */
    public static class Offer {
        /** The release, or null when there is nothing to offer. */
        public Record release;
        /** AUTOMATIC or NOTIFY. */
        public String mode = "NOTIFY";
        /** Why there is no offer, for the console.  Null when there is one. */
        public String why;
    }

    private AgentRollout() {
    }

    /**
     * What to offer this computer.
     *
     * @param db         the database connection
     * @param computerId the computer
     * @return the offer; {@code release} is null when there is nothing to offer
     * @throws Exception on database error
     */
    public static Offer forComputer(Connection db, int computerId) throws Exception {
        Offer offer = new Offer();
        String mode = Settings.get(db, UPDATE_MODE);
        offer.mode = (mode == null || mode.trim().isEmpty()) ? "NOTIFY" : mode;

        Record comp = db.fetchOne("select * from computer where computer_id = ?", computerId);
        if (comp == null) {
            offer.why = "No such computer.";
            return offer;
        }

        String platform = SoftwareCatalog.familyOf(comp.getString("os_name"));
        Record rel = newestRelease(db, platform);
        if (rel == null) {
            offer.why = "No agent release has been published for " + platform + ".";
            return offer;
        }

        String have = comp.getString("agent_version");
        if (have != null && AgentVersions.compare(have, rel.getString("version")) >= 0) {
            offer.why = "Already running " + have + ".";
            return offer;
        }

        //  Section 26 step 3, checked here as well as on the machine.  A release
        //  that cannot be installed over what this computer is running must not
        //  be offered at all -- letting the agent discover that after
        //  downloading wastes the download and, worse, puts a machine one failed
        //  transaction away from an upgrade it was never eligible for.
        String minFrom = rel.getString("min_upgrade_from");
        if (minFrom != null && !minFrom.trim().isEmpty() && have != null
            && AgentVersions.compare(have, minFrom) < 0) {
            offer.why = "Agent " + have + " is too old to upgrade straight to "
                      + rel.getString("version") + "; " + minFrom + " is needed first.";
            return offer;
        }

        if (!inActiveStage(db, computerId)) {
            offer.why = "Not yet included in the rollout.";
            return offer;
        }

        offer.release = rel;
        return offer;
    }

    /**
     * The newest published release for a platform.
     *
     * @param db       the database connection
     * @param platform the distribution family
     * @return the release row, or null
     * @throws Exception on database error
     */
    public static Record newestRelease(Connection db, String platform) throws Exception {
        Record best = null;
        for (Record r : db.fetchAll("select * from agent_release where platform = ?", platform)) {
            if (best == null || AgentVersions.compare(r.getString("version"), best.getString("version")) > 0)
                best = r;
        }
        return best;
    }

    /**
     * Whether the computer falls inside a stage the rollout has reached.
     * <br><br>
     * With no stages defined at all, every computer is included: an
     * administrator who publishes a release and sets the mode to automatic has
     * said what they want, and requiring a stage table as well would be a
     * silent no-op that looks like a broken feature.
     */
    private static boolean inActiveStage(Connection db, int computerId) throws Exception {
        long active = Settings.getLong(db, ROLLOUT_STAGE, 0);

        Record any = db.fetchOne("select agent_rollout_stage_id from agent_rollout_stage");
        if (any == null)
            return true;

        //  A rollout that has not been advanced has not started.  This is the
        //  safe direction: staging exists to keep an upgrade away from most of
        //  the fleet until somebody has looked at the first group.
        if (active <= 0)
            return false;

        for (Record st : db.fetchAll("select target_type, target_id from agent_rollout_stage"
                                   + " where stage_order <= ? order by stage_order", active)) {
            String type = st.getString("target_type");
            Integer target = st.getInt("target_id");
            if ("ALL_COMPUTERS".equals(type))
                return true;
            if ("COMPUTER".equals(type) && target != null && target == computerId)
                return true;
            if ("COMPUTER_GROUP".equals(type) && target != null) {
                Record m = db.fetchOne("select 1 as present from computer_group_member"
                                     + " where computer_group_id = ? and computer_id = ?",
                                       target, computerId);
                if (m != null)
                    return true;
            }
        }
        return false;
    }
}
