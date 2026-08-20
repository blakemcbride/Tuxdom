package com.tuxdom;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.kissweb.RandomUtil;
import org.kissweb.database.Connection;
import org.kissweb.database.Record;
import org.kissweb.restServer.MainServlet;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermission;
import java.util.HashSet;
import java.util.Set;

/**
 * First-run setup.
 * <br><br>
 * Stands in for the {@code tuxdom init} command described in the product
 * plan section 3.1 until packaging exists.  It runs on every start and does
 * nothing at all unless the database has no organization yet, so it is safe to
 * leave enabled.
 * <br><br>
 * The generated administrator password is random and is printed to the log
 * exactly once, at creation.  The product must ship with no default password
 * (product plan section 3.5), so there is deliberately no fixed fallback
 * credential and no way to recover this one later -- if it is missed, the
 * account has to be reset rather than looked up.
 */
public class Bootstrap {

    private static final Logger logger = LogManager.getLogger(Bootstrap.class);

    private Bootstrap() {
    }

    /**
     * Create the organization and first administrator if the database is empty.
     *
     * @param db the database connection
     * @param organizationName the organization name to use on a fresh database
     * @param adminUsername the first administrator's login name
     * @throws Exception on database error
     */
    public static void run(Connection db, String organizationName, String adminUsername) throws Exception {
        if (db.fetchOne("select organization_id from organization") != null)
            return;

        Directory.ensureOrganization(db, organizationName);

        //  20 alphanumeric characters is about 103 bits -- far beyond guessing,
        //  and still something a person can read off a terminal and type once.
        String password = RandomUtil.randomAlphaNumeric(20);
        Directory.createUser(db, adminUsername, "Administrator", null, password, true, "system");

        //  And give them the role, or a fresh installation has an administrator
        //  who can reach the console and do nothing once inside -- including
        //  grant themselves the role that would fix it.  schema.sql cannot do
        //  this: it runs before this account exists.
        Record newAdmin = db.fetchOne("select user_id from sd_user where username = ?", adminUsername);
        Record sysRole = db.fetchOne("select admin_role_id from admin_role where code = 'SYSTEM_ADMINISTRATOR'");
        if (newAdmin != null && sysRole != null
            && db.fetchOne("select user_id from admin_role_assignment where user_id = ?",
                           newAdmin.getInt("user_id")) == null) {
            Record a = db.newRecord("admin_role_assignment");
            a.set("user_id", newAdmin.getInt("user_id"));
            a.set("admin_role_id", sysRole.getInt("admin_role_id"));
            a.addRecord();
        }
        db.commit();

        //  The password is written to a file, not merely logged.  The log level
        //  is configurable and defaults to error, so a logger.warn here would be
        //  silently discarded -- and this is the only copy of the credential that
        //  will ever exist.  A one-time secret must not be delivered through a
        //  channel someone can turn off by editing a config file.
        Path file = writePasswordFile(adminUsername, password);

        //  Logged at error level because that is the one level enabled by
        //  default.  The secret itself is not logged -- only where to find it.
        logger.error("");
        logger.error("=======================================================================");
        logger.error("  tuxdom: first-run setup complete");
        logger.error("");
        logger.error("  Organization:   " + organizationName);
        logger.error("  Administrator:  " + adminUsername);
        if (file != null) {
            logger.error("  Password:       written to " + file);
            logger.error("");
            logger.error("  Read that file, sign in, change the password, then delete it.");
        } else {
            //  The file could not be written, so fall back to the log after all --
            //  a visible secret beats an unusable installation.
            logger.error("  Password:       " + password);
            logger.error("");
            logger.error("  Could not write the password file; the password is shown above.");
            logger.error("  Sign in and change it now.");
        }
        logger.error("  This password is not recoverable.");
        logger.error("=======================================================================");
        logger.error("");
    }

    /**
     * Where this server keeps state that must outlive a redeployment.
     *
     * <p>Derived from the policy signing key, because that file already has to
     * live somewhere durable and every deployment shape has therefore already
     * answered this question. On a packaged server the key is an absolute path
     * under {@code /var/lib}, and its directory is the right home for anything
     * else the server generates; in a development tree the key is relative and
     * this resolves to the backend directory, exactly as before.
     *
     * <p>The alternative -- the deployed application's own directory -- is
     * inside the exploded WAR, where an upgrade would silently delete whatever
     * was written there.
     *
     * @return an existing directory, never null
     */
    private static String stateDirectory() {
        String key = Config.get(Config.POLICY_SIGNING_KEY);
        if (key != null && !key.isBlank()) {
            Path p = Paths.get(key);
            if (p.isAbsolute() && p.getParent() != null)
                return p.getParent().toString();
        }
        String appPath = MainServlet.getApplicationPath();
        return (appPath == null || appPath.isBlank()) ? "." : appPath;
    }

    /**
     * Write the generated password where an administrator can read it, owner-only.
     *
     * @return the path written, or null when it could not be written
     */
    private static Path writePasswordFile(String adminUsername, String password) {
        try {
            Path path = Paths.get(stateDirectory(), "first-admin-password.txt");

            String body = "tuxdom first administrator\n\n"
                        + "Username: " + adminUsername + "\n"
                        + "Password: " + password + "\n\n"
                        + "Sign in, change this password, then delete this file.\n";
            Files.write(path, body.getBytes(StandardCharsets.UTF_8));

            Set<PosixFilePermission> perms = new HashSet<>();
            perms.add(PosixFilePermission.OWNER_READ);
            perms.add(PosixFilePermission.OWNER_WRITE);
            try {
                Files.setPosixFilePermissions(path, perms);
            } catch (UnsupportedOperationException e) {
                //  Non-POSIX filesystem; nothing to tighten.
            }
            return path;
        } catch (Exception e) {
            return null;
        }
    }
}
