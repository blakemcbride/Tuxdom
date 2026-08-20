package com.tuxdom.migrate;

import org.kissweb.database.Connection;

/**
 * How far each computer's clock is from this server's.
 * <br><br>
 * Kerberos refuses anything more than five minutes out and reports it as an
 * authentication failure -- so a drifting clock presents as "your credentials
 * are wrong", and an administrator debugs passwords for an afternoon.
 * <br><br>
 * Nothing new is collected to get this. Every signed agent request already
 * carries the agent's own timestamp, because the signature covers it to stop
 * replays; comparing it to the server's clock is free.
 */
public class Migration019ClockOffset implements Migration {

    @Override
    public int version() {
        return 19;
    }

    @Override
    public String description() {
        return "record each computer's clock offset from the server";
    }

    @Override
    public void apply(Connection db) throws Exception {
        db.execute("ALTER TABLE computer ADD COLUMN IF NOT EXISTS clock_offset_seconds integer");
    }
}
