package com.tuxdom.auth;

import org.kissweb.database.Connection;
import org.kissweb.database.Record;

import java.util.Date;

/**
 * The register of web sessions, and the revocation list.
 * <br><br>
 * Version 2 plan section 37. Kiss's own cache is still what authenticates a
 * request; this records which sessions exist so a person can see them, and
 * refuses the ones that have been revoked.
 * <br><br>
 * <b>Revocation is immediate, not eventual.</b> The obvious implementation
 * leans on Kiss re-validating each session every couple of minutes, which would
 * leave a revoked session working for up to that long -- and the reason someone
 * presses "revoke" is usually that they believe somebody else is using it. So
 * {@link #assertUsable} is called on every request through the connection
 * preparer, before any service method runs.
 */
public class Sessions {

    private Sessions() {
    }

    /**
     * Record a session that has just been created.
     *
     * @param db        the database connection
     * @param uuid      the session identifier the browser will hold
     * @param userId    whose session it is
     * @param ip        where it was created from
     * @param userAgent what the browser called itself, or null
     * @throws Exception on database error
     */
    public static void record(Connection db, String uuid, int userId, String ip, String userAgent)
            throws Exception {
        if (uuid == null || uuid.isEmpty())
            return;
        if (db.fetchOne("select user_session_id from user_session where session_uuid = ?", uuid) != null)
            return;
        Record r = db.newRecord("user_session");
        r.set("session_uuid", uuid);
        r.set("user_id", userId);
        r.set("source_ip", ip);
        r.set("user_agent", userAgent == null ? null : trim(userAgent, 300));
        r.addRecord();
    }

    /**
     * Refuse a revoked session, and note that a live one was used.
     * <br><br>
     * Throwing is the point: this runs from the connection preparer, and a hook
     * that returned false would need every caller to check it. An exception
     * aborts the request before any service method runs, which is the only
     * behaviour that makes revocation mean anything.
     *
     * @param db   the database connection
     * @param uuid the session identifier
     * @throws Exception when the session has been revoked, or on database error
     */
    public static void assertUsable(Connection db, String uuid) throws Exception {
        if (uuid == null || uuid.isEmpty())
            return;
        Record r = db.fetchOne("select * from user_session where session_uuid = ?", uuid);
        if (r == null)
            return;                     // predates this register; not our business
        if (r.getDateTime("revoked_at") != null)
            throw new Exception("This session was signed out.  Please sign in again.");
        r.set("last_seen", new Date());
        r.update();
    }

    /**
     * Revoke one session.
     *
     * @param db    the database connection
     * @param uuid  which session
     * @param actor who revoked it, for the record
     * @throws Exception on database error
     */
    public static void revoke(Connection db, String uuid, String actor) throws Exception {
        Record r = db.fetchOne("select * from user_session where session_uuid = ? and revoked_at is null", uuid);
        if (r == null)
            return;
        r.set("revoked_at", new Date());
        r.set("revoked_by", actor);
        r.update();
    }

    /**
     * Revoke every live session belonging to a user.
     * <br><br>
     * Section 37: an administrator should be able to do this "when disabling or
     * responding to compromise". Disabling an account already stops new
     * sign-ins; this is what stops the ones already open.
     *
     * @param db     the database connection
     * @param userId whose sessions
     * @param actor  who revoked them
     * @return how many were revoked
     * @throws Exception on database error
     */
    public static int revokeAllFor(Connection db, int userId, String actor) throws Exception {
        int n = 0;
        for (Record r : db.fetchAll("select * from user_session where user_id = ? and revoked_at is null", userId)) {
            r.set("revoked_at", new Date());
            r.set("revoked_by", actor);
            r.update();
            n++;
        }
        return n;
    }

    private static String trim(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max);
    }
}
