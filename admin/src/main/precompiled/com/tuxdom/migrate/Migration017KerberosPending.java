package com.tuxdom.migrate;

import org.kissweb.database.Connection;

/**
 * Who is still waiting for a usable Kerberos password.
 * <br><br>
 * An organization that turns Kerberos on after it already has users cannot give
 * those users Kerberos credentials: their passwords are stored as one-way
 * hashes, which is correct and must stay true. Each gets a principal with a
 * random placeholder nobody holds, and it becomes usable the next time they set
 * their password.
 * <br><br>
 * That is a perfectly reasonable migration -- but only if somebody can see it.
 * Without this column the state is invisible, and an administrator discovers it
 * one confused person at a time, months apart, with nothing connecting the
 * reports.
 */
public class Migration017KerberosPending implements Migration {

    @Override
    public int version() {
        return 17;
    }

    @Override
    public String description() {
        return "track which users still need a Kerberos password";
    }

    @Override
    public void apply(Connection db) throws Exception {
        db.execute("ALTER TABLE sd_user ADD COLUMN IF NOT EXISTS kerberos_pending boolean NOT NULL DEFAULT false");
    }
}
