package com.tuxdom.migrate;

import org.kissweb.database.Connection;

/**
 * Schema version 11 -- computer inventory.
 * <br><br>
 * Version 2 plan section 22 lists what to collect and adds the constraint that
 * matters more than the list: "Avoid hardware-management detail that does not
 * help normal administration." Every column here answers a question an
 * administrator actually asks -- can this machine run what we need, is it
 * nearly full, is it still being used, is its agent current. Nothing here
 * records a serial number, a firmware revision, or a PCI device tree, because
 * an inventory nobody reads is a maintenance cost with the appearance of
 * diligence.
 * <br><br>
 * <b>These are columns on computer, not rows in a history table.</b> Inventory
 * is the machine's current state, and it is overwritten on every check-in.
 * Keeping a row per check-in would grow without bound -- 288 rows per computer
 * per day at a five-minute interval -- to answer a question ("what did this
 * machine's disk look like last Tuesday") that the plan never asks. Trend
 * history is a real feature; it should be built deliberately, with a retention
 * policy, not arrived at by accident because inserting was easier than
 * updating.
 */
public class Migration011Inventory implements Migration {

    @Override
    public int version() {
        return 11;
    }

    @Override
    public String description() {
        return "add computer inventory and compliance facts";
    }

    @Override
    public void apply(Connection db) throws Exception {

        //  addColumn one at a time: a single ALTER with several ADDs is not
        //  portable, and a failure part way through one statement would leave
        //  the schema in a state the version number does not describe.
        String[] columns = {
            "architecture         varchar(32)",
            "cpu_model            varchar(128)",
            "cpu_count            integer",
            "memory_bytes         bigint",
            "storage_bytes        bigint",
            "storage_free_bytes   bigint",
            "primary_ip           varchar(64)",
            "last_boot            timestamp",
            "package_count        integer",
            "security_updates     integer",
            //  Why the last policy application failed, in the agent's words, or
            //  null when it succeeded.  Section 24 lists "policy application
            //  failed" as non-compliance, and a status without the reason sends
            //  an administrator to the machine to find out what this already
            //  knows.
            "policy_apply_error   varchar(300)",
            "inventory_updated    timestamp"
        };

        for (String c : columns) {
            String name = c.substring(0, c.indexOf(' '));
            if (!columnExists(db, "computer", name))
                db.execute("ALTER TABLE computer ADD COLUMN " + c);
        }

        //  Which of the packages POLICY names are actually installed.
        //
        //  Only policy-relevant packages, never the machine's whole package
        //  list.  A full inventory is thousands of rows per computer, rewritten
        //  on every check-in, to answer a question section 24 does not ask: it
        //  asks whether REQUIRED software is missing, and that needs only the
        //  packages a policy mentions.  Storing everything would multiply the
        //  database by four orders of magnitude for a report nobody requested.
        db.execute("CREATE TABLE IF NOT EXISTS computer_package ("
                 + "  computer_id  integer     NOT NULL REFERENCES computer (computer_id) ON DELETE CASCADE,"
                 + "  package_name varchar(64) NOT NULL,"
                 + "  PRIMARY KEY (computer_id, package_name))");
    }

    private static boolean columnExists(Connection db, String table, String column) throws Exception {
        return db.fetchOne("select column_name from information_schema.columns"
                         + " where table_name = ? and column_name = ?", table, column) != null;
    }
}
