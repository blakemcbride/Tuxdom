package com.tuxdom.migrate;

import org.kissweb.database.Connection;
import org.kissweb.database.Record;

/**
 * Schema version 4 -- computer groups and access rules.
 * <br><br>
 * <b>The important decision here is default-deny, and what that means for an
 * existing installation.</b>
 * <br><br>
 * Once access rules exist, a user with no rule granting them login gets none.
 * That is the only defensible default for an access-control system: an
 * administrator who creates one rule expects it to be a grant, not an addition
 * to an implicit "everyone, everywhere".
 * <br><br>
 * But before this migration, every enabled user could log into every computer.
 * Switching to default-deny without care would lock every person out of every
 * managed machine the moment the server restarted -- a self-inflicted outage of
 * exactly the kind the product plan's safety rules exist to prevent.
 * <br><br>
 * So this migration seeds one rule: <i>everyone may log in to all computers</i>.
 * Behavior is unchanged across the upgrade, and the rule is an ordinary,
 * visible, deletable row on the Access screen rather than hidden special-casing
 * in the evaluator. An administrator tightening access deletes it and replaces
 * it with real rules, and can see exactly what they are removing.
 * <br><br>
 * A brand-new installation gets the same seed from {@code schema.sql}, so both
 * paths start in the same place.
 */
public class Migration004AccessRules implements Migration {

    @Override
    public int version() {
        return 4;
    }

    @Override
    public String description() {
        return "add computer groups and access rules, seeded to preserve existing access";
    }

    @Override
    public void apply(Connection db) throws Exception {

        db.execute("CREATE TABLE IF NOT EXISTS computer_group ("
                 + "  computer_group_id serial       NOT NULL PRIMARY KEY,"
                 + "  name              varchar(64)  NOT NULL UNIQUE,"
                 + "  description       varchar(200),"
                 + "  created           timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,"
                 + "  modified          timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP)");

        db.execute("CREATE TABLE IF NOT EXISTS computer_group_member ("
                 + "  computer_group_id integer NOT NULL REFERENCES computer_group (computer_group_id) ON DELETE CASCADE,"
                 + "  computer_id       integer NOT NULL REFERENCES computer (computer_id) ON DELETE CASCADE,"
                 + "  PRIMARY KEY (computer_group_id, computer_id))");

        db.execute("CREATE INDEX IF NOT EXISTS computer_group_member_computer_idx"
                 + " ON computer_group_member (computer_id)");

        //  permission is a closed vocabulary, not a generic ACL verb space.  The
        //  product plan warns specifically against generalizing this into a
        //  framework capable of describing every possible permission.
        db.execute("CREATE TABLE IF NOT EXISTS access_rule ("
                 + "  access_rule_id serial      NOT NULL PRIMARY KEY,"
                 + "  permission     varchar(16) NOT NULL,"
                 + "  enabled        boolean     NOT NULL DEFAULT true,"
                 + "  description    varchar(200),"
                 + "  created        timestamp   NOT NULL DEFAULT CURRENT_TIMESTAMP,"
                 + "  modified       timestamp   NOT NULL DEFAULT CURRENT_TIMESTAMP,"
                 + "  CONSTRAINT access_rule_permission_chk"
                 + "    CHECK (permission IN ('LOGIN','DENY','SUDO')))");

        //  Two junction tables with a discriminator rather than four tables --
        //  same expressiveness, and the evaluator reads as one query instead of
        //  a union of four.
        db.execute("CREATE TABLE IF NOT EXISTS access_rule_subject ("
                 + "  access_rule_id integer     NOT NULL REFERENCES access_rule (access_rule_id) ON DELETE CASCADE,"
                 + "  subject_type   varchar(16) NOT NULL,"
                 + "  subject_id     integer,"
                 + "  CONSTRAINT access_rule_subject_type_chk"
                 + "    CHECK (subject_type IN ('USER','GROUP','ALL_USERS')))");

        db.execute("CREATE TABLE IF NOT EXISTS access_rule_target ("
                 + "  access_rule_id integer     NOT NULL REFERENCES access_rule (access_rule_id) ON DELETE CASCADE,"
                 + "  target_type    varchar(16) NOT NULL,"
                 + "  target_id      integer,"
                 + "  CONSTRAINT access_rule_target_type_chk"
                 + "    CHECK (target_type IN ('COMPUTER','COMPUTER_GROUP','ALL_COMPUTERS')))");

        db.execute("CREATE INDEX IF NOT EXISTS access_rule_subject_rule_idx ON access_rule_subject (access_rule_id)");
        db.execute("CREATE INDEX IF NOT EXISTS access_rule_target_rule_idx  ON access_rule_target (access_rule_id)");

        //  The compatibility rule.  See the class comment: without this, an
        //  upgrade turns default-deny on and nobody can log in anywhere.
        if (db.fetchOne("select access_rule_id from access_rule") == null) {
            Record r = db.newRecord("access_rule");
            r.set("permission", "LOGIN");
            r.set("description", "Created automatically when access rules were introduced, "
                               + "to preserve the access this organization already had. "
                               + "Delete it once you have added the rules you want.");
            r.addRecord();

            Record saved = db.fetchOne("select access_rule_id from access_rule order by access_rule_id");
            Integer ruleId = saved.getInt("access_rule_id");

            Record s = db.newRecord("access_rule_subject");
            s.set("access_rule_id", ruleId);
            s.set("subject_type", "ALL_USERS");
            s.addRecord();

            Record t = db.newRecord("access_rule_target");
            t.set("access_rule_id", ruleId);
            t.set("target_type", "ALL_COMPUTERS");
            t.addRecord();
        }
    }
}
