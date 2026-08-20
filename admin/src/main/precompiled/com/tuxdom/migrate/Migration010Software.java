package com.tuxdom.migrate;

import org.kissweb.database.Connection;

/**
 * Schema version 10 -- software installation policy.
 * <br><br>
 * Version 2 plan sections 18 to 20: a policy may require software to be
 * installed, and (conservatively) prohibit software from being installed.
 * <br><br>
 * <b>Why this is not a policy_setting row.</b> Every other setting has one
 * value; software is a list, and two policies that both require software should
 * produce the union rather than one of them winning. Squeezing a list into the
 * single-value table -- comma-separated, or one key per package -- would make
 * "Developer Workstations requires git" and "All computers requires firefox"
 * resolve to whichever was more specific, silently dropping the other. That is
 * the wrong answer and it fails quietly, which is the worst combination.
 * <br><br>
 * <b>What is deliberately absent.</b> There is no version column, no repository
 * column, and no "run this after installing" column. Section 21 refuses
 * arbitrary shell commands outright, and the other two are the first steps
 * toward being a package-management system rather than a system that asks the
 * distribution's package manager for a package by name.
 */
public class Migration010Software implements Migration {

    @Override
    public int version() {
        return 10;
    }

    @Override
    public String description() {
        return "add required and prohibited software to policies";
    }

    @Override
    public void apply(Connection db) throws Exception {

        //  software_name is the LOGICAL name (or a raw package name); what it
        //  is called on a given distribution is resolved when a policy is built
        //  for a specific computer, not stored here.  Storing the resolved name
        //  would bake one distribution's vocabulary into a policy that may
        //  reach several.
        db.execute("CREATE TABLE IF NOT EXISTS policy_software ("
                 + "  policy_id     integer     NOT NULL REFERENCES policy (policy_id) ON DELETE CASCADE,"
                 + "  software_name varchar(64) NOT NULL,"
                 + "  disposition   varchar(12) NOT NULL,"
                 + "  PRIMARY KEY (policy_id, software_name),"
                 + "  CONSTRAINT policy_software_disposition_chk"
                 + "    CHECK (disposition IN ('REQUIRED','PROHIBITED')))");

        db.execute("CREATE INDEX IF NOT EXISTS policy_software_policy_idx"
                 + " ON policy_software (policy_id)");
    }
}
