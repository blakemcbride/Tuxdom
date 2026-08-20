package com.tuxdom.migrate;

import org.kissweb.database.Connection;

/**
 * Schema version 9 -- computer policies.
 * <br><br>
 * Version 2 plan sections 11 to 15. A policy is a named set of settings drawn
 * from a fixed catalogue, assigned to all computers, to computer groups, or to
 * individual computers, and resolved with the most specific assignment winning.
 * <br><br>
 * <b>What is deliberately absent.</b> There is no table of setting definitions.
 * Section 11 says policies "must not become a general-purpose configuration
 * language", so what a setting <i>is</i> lives in
 * {@link com.tuxdom.policy.SettingCatalog}, in code, and this schema only
 * records which of them a policy sets and to what. A catalogue an administrator
 * can extend from the console is a configuration language with extra steps.
 * <br><br>
 * <b>The assignment table mirrors access_rule_target on purpose.</b> Same three
 * shapes -- ALL_COMPUTERS, COMPUTER_GROUP, COMPUTER -- and the same
 * discriminator, because an administrator who has learned how access rules
 * apply to machines already knows how policies do. Two similar-but-different
 * targeting models in one product is a way to be wrong about which computers
 * something reaches.
 */
public class Migration009Policies implements Migration {

    @Override
    public int version() {
        return 9;
    }

    @Override
    public String description() {
        return "add computer policies, their settings and assignments";
    }

    @Override
    public void apply(Connection db) throws Exception {

        db.execute("CREATE TABLE IF NOT EXISTS policy ("
                 + "  policy_id   serial       NOT NULL PRIMARY KEY,"
                 + "  name        varchar(64)  NOT NULL UNIQUE,"
                 + "  description varchar(300),"
                 + "  enabled     boolean      NOT NULL DEFAULT true,"
                 + "  created     timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,"
                 + "  modified    timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP)");

        //  One row per setting a policy actually sets.  A policy that does not
        //  mention a setting says nothing about it, rather than saying "the
        //  default" -- which is what makes precedence resolvable at all.
        db.execute("CREATE TABLE IF NOT EXISTS policy_setting ("
                 + "  policy_id     integer      NOT NULL REFERENCES policy (policy_id) ON DELETE CASCADE,"
                 + "  setting_key   varchar(64)  NOT NULL,"
                 + "  setting_value varchar(200) NOT NULL,"
                 + "  PRIMARY KEY (policy_id, setting_key))");

        db.execute("CREATE TABLE IF NOT EXISTS policy_assignment ("
                 + "  policy_assignment_id serial      NOT NULL PRIMARY KEY,"
                 + "  policy_id            integer     NOT NULL REFERENCES policy (policy_id) ON DELETE CASCADE,"
                 + "  target_type          varchar(16) NOT NULL,"
                 + "  target_id            integer,"
                 + "  CONSTRAINT policy_assignment_target_chk"
                 + "    CHECK (target_type IN ('ALL_COMPUTERS','COMPUTER_GROUP','COMPUTER')))");

        db.execute("CREATE INDEX IF NOT EXISTS policy_assignment_policy_idx"
                 + " ON policy_assignment (policy_id)");
    }
}
