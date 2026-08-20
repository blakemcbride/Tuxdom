package com.tuxdom.auth;

import org.kissweb.database.Connection;
import org.kissweb.database.Record;
import org.kissweb.restServer.RequestConnectionPreparer;
import org.kissweb.restServer.UserData;

/**
 * Refuses revoked sessions and disabled accounts, on every request.
 * <br><br>
 * Registered with {@code MainServlet.setRequestConnectionPreparer} from
 * {@code KissInit}. The framework calls this after authentication and before
 * the service method, and aborts the request if it throws -- which is exactly
 * the shape "this session is no longer allowed" needs.
 * <br><br>
 * <b>Why here and not in each service.</b> A check that every service has to
 * remember is a check that a new service will forget, and the forgetting looks
 * like ordinary code. One place, on the path every authenticated request
 * already takes, cannot be forgotten.
 * <br><br>
 * <b>Why not lean on the framework's re-validation.</b> Kiss re-checks each
 * session every couple of minutes, so revocation could have been left to that.
 * But somebody presses "sign out that session" because they think another
 * person is using it, and "it will stop working within two minutes" is not what
 * that button appears to promise.
 */
public class SessionGuard implements RequestConnectionPreparer {

    @Override
    public void prepare(Connection db, UserData userData) throws Exception {
        if (userData == null)
            return;                     // an unauthenticated call; nothing to check
        Sessions.assertUsable(db, userData.getUuid());
        assertAccountStillGood(db, userData);
    }

    /**
     * The session is fine; is the person still allowed to be here?
     * <br><br>
     * <b>This was missing, and it was the more serious half.</b> Revoking a
     * session worked, but disabling an account did nothing to the sessions it
     * already had -- and neither did deleting it. Measured, not assumed: an
     * administrator account was disabled and then deleted, and its existing
     * console session went on working perfectly against every service.
     * <br><br>
     * That is exactly the situation the button exists for. Somebody leaves, an
     * administrator disables their account, and everyone believes the matter is
     * closed; in fact the departing administrator keeps full control of every
     * computer in the organization until the server happens to restart.
     * <br><br>
     * The session lives in the framework's in-memory cache, so nothing in the
     * database can invalidate it by itself. The check therefore has to happen
     * on the request path -- here, in the one place every authenticated request
     * already passes through, for the same reason the class comment gives for
     * the revocation check being here rather than in each service.
     */
    private static void assertAccountStillGood(Connection db, UserData userData) throws Exception {
        Object id = userData.getUserId();
        if (id == null)
            return;                     // no account behind this session to check

        Record u = db.fetchOne("select enabled from sd_user where user_id = ?", id);
        if (u == null)
            throw new Exception("That account no longer exists.  Please sign in again.");
        if (!Boolean.TRUE.equals(u.getBoolean("enabled")))
            throw new Exception("That account has been disabled.  Please sign in again.");
    }

    @Override
    public void release(Connection db) {
        //  Nothing per-connection is set, so nothing to unset.  Declared
        //  explicitly rather than left to a default so it is obvious that the
        //  omission is deliberate.
    }
}
