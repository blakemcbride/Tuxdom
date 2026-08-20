import org.kissweb.database.Connection
import com.tuxdom.auth.ServiceAccess
import com.tuxdom.auth.SessionGuard
import org.kissweb.restServer.MainServlet
import com.tuxdom.Bootstrap
import com.tuxdom.Config
import com.tuxdom.migrate.SchemaMigrator
import com.tuxdom.policy.PolicyBuilder
import org.apache.logging.log4j.LogManager
import org.apache.logging.log4j.Logger

class KissInit {

    private static final Logger logger = LogManager.getLogger(KissInit.class)

    /**
     * Configure the system.
     */
    static void init() {

        //  Where the configuration lives depends on how this server was
        //  installed, and the difference matters.
        //
        //  A packaged server keeps its configuration outside the WAR.  That
        //  file is nothing but secrets -- the database password and the path to
        //  the policy signing key -- so putting it inside the deployed
        //  application would mean an upgrade that replaces the WAR silently
        //  replaces the credentials with the template's, and a backup would
        //  have to reach inside a webapp directory to find it.
        //
        //  A development tree has no /etc file and falls back to the in-tree
        //  copy, so nothing about running from ./bld changes.
        String config = System.getenv("TUXDOM_CONFIG")
        if (config == null || config.isEmpty())
            config = "/etc/tuxdom/server.ini"
        if (new File(config).isFile())
            MainServlet.readIniFile config, "main"
        else
            MainServlet.readIniFile "application.ini", "main"

        //  The second half of a sign-in.  The caller has proved a password and
        //  holds a short-lived challenge, but has no session yet -- so this one
        //  method has to run without authentication.  It is the only one.
        //  Refuse revoked sessions on every request rather than waiting for the
        //  framework's periodic re-validation.  Somebody presses "sign out that
        //  session" because they think another person is using it, and "within
        //  two minutes" is not what that button appears to promise.
        MainServlet.setRequestConnectionPreparer(new SessionGuard())

        //  Default-deny for anybody who is not an administrator.  Registered
        //  here rather than checked in each service for the reason ServiceAccess
        //  gives at length: the version that depends on remembering fails
        //  silently, and an employee reaching an administrative method looks
        //  exactly like an employee not reaching it.
        MainServlet.setRequestAuthorizer(new ServiceAccess())

        MainServlet.allowWithoutAuthentication("services/Mfa", "beginLogin")
        MainServlet.allowWithoutAuthentication("services/Mfa", "completeLogin")
        //  Signing in with a passkey is a way to sign in, so it cannot require
        //  being signed in.  Both halves are needed: the challenge, and the
        //  answer to it.
        MainServlet.allowWithoutAuthentication("services/Passkeys", "beginLogin")
        MainServlet.allowWithoutAuthentication("services/Passkeys", "finishLogin")

        //  The machine-facing API (/api/v1/*) is a separate self-registering
        //  servlet with its own Ed25519 request authentication -- it does not
        //  pass through the Kiss session layer at all, so nothing needs to be
        //  allow-listed here for agents to reach it.
        //  See com.tuxdom.api.AgentServlet.
    }

    /**
     * Code to run once the database is open but before the app is running.
     */
    static void init2(Connection db) {
        //  Upgrade the schema before anything reads it.  A server that started
        //  against an older schema than its code expects would fail later, at
        //  whichever request first touched a missing column -- which here could
        //  be an authentication request from a managed computer.
        SchemaMigrator.migrate(db)

        //  A server whose policy-building code has changed must make every
        //  computer refetch, or the fleet keeps serving policy built by the
        //  previous release.  See PolicyFreshness.
        com.tuxdom.policy.PolicyFreshness.ensureFleetRefetches(db)

        Bootstrap.run(db,
                      Config.get("OrganizationName", "My Organization"),
                      Config.get("FirstAdministrator", "admin"))
        db.commit()

        //  Create the policy signing key now rather than on first use.
        //
        //  It is generated lazily otherwise, which means a server that has been
        //  installed but has not yet enrolled a computer has no key -- so a
        //  backup taken during that window silently omits the one secret whose
        //  loss forces every computer to re-enroll, and "status" reports the key
        //  as missing on a server where nothing is actually wrong.  Both are
        //  confusing in the same direction: they make a healthy new server look
        //  broken and a broken backup look complete.
        //
        //  Generating it here also means any permissions problem with the state
        //  directory surfaces at startup, where the journal explains it, rather
        //  than during someone's first enrollment.
        try {
            PolicyBuilder.publicKeyBase64()
        } catch (Exception e) {
            logger.error("could not create the policy signing key: " + e.getMessage(), e)
        }
    }
}
