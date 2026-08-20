package com.tuxdom.migrate;

import org.kissweb.database.Connection;

/**
 * Schema version 7 -- web sessions a person can see and revoke.
 * <br><br>
 * Version 2 plan section 37: users should be able to see their active sessions
 * and revoke them, and an administrator should be able to invalidate all of a
 * user's sessions when disabling an account or responding to a compromise.
 * <br><br>
 * <b>Why a table rather than reading the framework's cache.</b> Kiss keeps
 * sessions in memory and offers no way to enumerate the ones belonging to a
 * given person, which is exactly what this screen is. Recording them here also
 * survives the question "what was signed in when this happened", which the
 * in-memory cache cannot answer after a restart.
 * <br><br>
 * The row is not the session -- the framework's cache is still the thing that
 * authenticates. This is a register of them, and a revocation list. A session
 * whose row says revoked is refused on its next request, whatever the cache
 * thinks, because refusing is the safe direction.
 * <br><br>
 * There is no password or token here. {@code session_uuid} is the identifier
 * the browser already holds; storing it does not create a new secret, and a
 * stolen row lets somebody revoke a session, not use one.
 */
public class Migration007Sessions implements Migration {

    @Override
    public int version() {
        return 7;
    }

    @Override
    public String description() {
        return "add a register of web sessions, so they can be seen and revoked";
    }

    @Override
    public void apply(Connection db) throws Exception {

        db.execute("CREATE TABLE IF NOT EXISTS user_session ("
                 + "  user_session_id serial       NOT NULL PRIMARY KEY,"
                 + "  session_uuid    varchar(64)  NOT NULL UNIQUE,"
                 + "  user_id         integer      NOT NULL REFERENCES sd_user (user_id) ON DELETE CASCADE,"
                 + "  started         timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,"
                 + "  last_seen       timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,"
                 + "  source_ip       varchar(64),"
                 //  Whatever the browser said it is.  Shown to help a person
                 //  recognise their own sessions, and trusted for nothing else.
                 + "  user_agent      varchar(300),"
                 + "  revoked_at      timestamp,"
                 + "  revoked_by      varchar(64))");

        db.execute("CREATE INDEX IF NOT EXISTS user_session_user_idx ON user_session (user_id)");
    }
}
