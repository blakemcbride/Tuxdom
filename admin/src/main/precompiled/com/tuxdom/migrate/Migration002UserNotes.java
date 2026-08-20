package com.tuxdom.migrate;

import org.kissweb.database.Connection;

/**
 * Schema version 2 -- support for the Phase 1 administration console.
 * <br><br>
 * Adds a free-text note on a user, a modification timestamp on a group, and an
 * index for the audit search's most common filter.
 * <br><br>
 * The note exists because the question an administrator actually has about an
 * unfamiliar account is "why does this exist", and there was nowhere to record
 * the answer.  Without it that context lives in someone's memory or a
 * spreadsheet, which is where stale accounts come from.
 */
public class Migration002UserNotes implements Migration {

    @Override
    public int version() {
        return 2;
    }

    @Override
    public String description() {
        return "add sd_user.notes, sd_group.modified, and an audit actor index";
    }

    @Override
    public void apply(Connection db) throws Exception {
        //  IF NOT EXISTS throughout: a migration must be safe to re-run after a
        //  partial failure, and a database built from a newer schema.sql may
        //  already have these.
        db.execute("ALTER TABLE sd_user  ADD COLUMN IF NOT EXISTS notes varchar(500)");
        db.execute("ALTER TABLE sd_group ADD COLUMN IF NOT EXISTS modified timestamp");
        db.execute("UPDATE sd_group SET modified = created WHERE modified IS NULL");
        db.execute("CREATE INDEX IF NOT EXISTS audit_event_actor_idx ON audit_event (actor_type, actor_id)");
    }
}
