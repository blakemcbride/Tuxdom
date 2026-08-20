package com.tuxdom.migrate;

import org.kissweb.database.Connection;

/**
 * Schema version 12 -- coordinated agent upgrades.
 * <br><br>
 * Version 2 plan sections 25 to 27.
 * <br><br>
 * <b>There is no table of package bytes here, and no second signing key.</b>
 * An agent release records a version, a filename, and a SHA-256. The hash is
 * what makes the download trustworthy, and it becomes trustworthy by travelling
 * inside the policy document the agent already verifies with the organization's
 * Ed25519 key. Adding a separate signature scheme for packages would mean a
 * second key to protect, rotate, and get wrong, to re-establish a guarantee the
 * existing one already provides.
 * <br><br>
 * <b>The rollout table is an ordering, not a schedule.</b> Section 25's example
 * is "First: Test Computers, Then: All Computers" -- stages, in sequence, with
 * a human deciding when to advance. Times are deliberately absent: an upgrade
 * that begins at 2am because a row said so is an upgrade nobody is watching,
 * and this is the one feature in the system that can take a fleet's logins
 * away.
 */
public class Migration012AgentUpdates implements Migration {

    @Override
    public int version() {
        return 12;
    }

    @Override
    public String description() {
        return "add agent releases, rollout stages, and update settings";
    }

    @Override
    public void apply(Connection db) throws Exception {

        db.execute("CREATE TABLE IF NOT EXISTS agent_release ("
                 + "  agent_release_id serial       NOT NULL PRIMARY KEY,"
                 + "  version          varchar(32)  NOT NULL,"
                 //  Which package this is: an rpm cannot be installed on Debian
                 //  and offering it to one would be an upgrade that fails on
                 //  half the fleet for a reason the agent could have known.
                 + "  platform         varchar(16)  NOT NULL,"
                 + "  filename         varchar(255) NOT NULL,"
                 + "  sha256           varchar(64)  NOT NULL,"
                 + "  size_bytes       bigint       NOT NULL DEFAULT 0,"
                 //  The oldest agent that may upgrade straight to this one.
                 //  Section 26 step 3 asks for a compatibility check before
                 //  installing, and the release is the only thing that knows
                 //  what it can be installed over.
                 + "  min_upgrade_from varchar(32),"
                 + "  released         timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,"
                 + "  notes            varchar(500),"
                 + "  CONSTRAINT agent_release_unique UNIQUE (version, platform))");

        //  Stages, in order.  Stage 1 is offered the release first; an
        //  administrator advances the rollout by raising the active stage.
        db.execute("CREATE TABLE IF NOT EXISTS agent_rollout_stage ("
                 + "  agent_rollout_stage_id serial      NOT NULL PRIMARY KEY,"
                 + "  stage_order            integer     NOT NULL,"
                 + "  target_type            varchar(16) NOT NULL,"
                 + "  target_id              integer,"
                 + "  CONSTRAINT agent_rollout_target_chk"
                 + "    CHECK (target_type IN ('ALL_COMPUTERS','COMPUTER_GROUP','COMPUTER')))");

        db.execute("CREATE INDEX IF NOT EXISTS agent_rollout_stage_order_idx"
                 + " ON agent_rollout_stage (stage_order)");

        //  What each computer has been through.  This is an audit trail rather
        //  than state: the agent's reported version is the truth about what is
        //  running, and a second place recording the same fact would eventually
        //  disagree with it.  What this adds is the history -- what was tried,
        //  what happened, and whether it had to be rolled back.
        db.execute("CREATE TABLE IF NOT EXISTS agent_upgrade_attempt ("
                 + "  agent_upgrade_attempt_id serial      NOT NULL PRIMARY KEY,"
                 + "  computer_id              integer     NOT NULL REFERENCES computer (computer_id) ON DELETE CASCADE,"
                 + "  from_version             varchar(32),"
                 + "  to_version               varchar(32),"
                 + "  started                  timestamp   NOT NULL DEFAULT CURRENT_TIMESTAMP,"
                 //  OFFERED, SUCCEEDED, FAILED, ROLLED_BACK
                 + "  outcome                  varchar(16) NOT NULL DEFAULT 'OFFERED',"
                 + "  detail                   varchar(500))");

        db.execute("CREATE INDEX IF NOT EXISTS agent_upgrade_attempt_computer_idx"
                 + " ON agent_upgrade_attempt (computer_id)");
    }
}
