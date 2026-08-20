package com.tuxdom.migrate;

import org.kissweb.database.Connection;

/**
 * Schema version 3 -- let a computer actually be removed.
 * <br><br>
 * {@code enrollment_code.used_by_computer} referenced {@code computer} with no
 * ON DELETE action, so PostgreSQL refused to delete any computer that had ever
 * been enrolled with a code -- which is every computer there is.  The Remove
 * action on the Computers screen therefore failed with a foreign-key error for
 * every real machine.
 * <br><br>
 * SET NULL rather than CASCADE: the enrollment_code row is audit history in its
 * own right.  Losing the record that a code was issued and used, because the
 * machine it produced was later scrapped, would quietly erase evidence of how
 * that machine came to exist.
 */
public class Migration003RemovableComputers implements Migration {

    @Override
    public int version() {
        return 3;
    }

    @Override
    public String description() {
        return "allow computers to be removed (enrollment_code.used_by_computer ON DELETE SET NULL)";
    }

    @Override
    public void apply(Connection db) throws Exception {
        //  The constraint name is PostgreSQL's default for this column.  Dropping
        //  it IF EXISTS keeps the migration safe to re-run after a partial failure
        //  and on a database built from a newer schema.sql that already has it.
        db.execute("ALTER TABLE enrollment_code DROP CONSTRAINT IF EXISTS enrollment_code_used_by_computer_fkey");
        db.execute("ALTER TABLE enrollment_code"
                 + " ADD CONSTRAINT enrollment_code_used_by_computer_fkey"
                 + " FOREIGN KEY (used_by_computer) REFERENCES computer (computer_id) ON DELETE SET NULL");
    }
}
