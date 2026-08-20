package com.tuxdom.policy;

import com.tuxdom.Settings;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.kissweb.database.Connection;

import java.io.File;
import java.net.URL;

/**
 * Makes every agent refetch its policy after the server is upgraded.
 * <br><br>
 * <b>The bug this exists to close.</b> An agent decides whether to refetch by
 * comparing the {@code policyVersion} it holds against the one the server
 * reports at check-in. That number is bumped whenever an administrator changes
 * something -- a user, a group, an access rule, a setting.
 * <br><br>
 * It is <i>not</i> bumped when the meaning of the policy document changes
 * because the server's own code changed. Version 2 added settings, software
 * lists, SSH keys and an agent-update offer to that document; a fleet upgraded
 * to a server that emits all of them would have gone on serving policy built by
 * the previous release, indefinitely, because the version number was identical
 * and nothing had reason to move it. Every agent would have looked healthy and
 * been wrong.
 * <br><br>
 * <b>Why this is automatic rather than a constant somebody bumps.</b> The
 * obvious fix is a {@code POLICY_FORMAT} constant raised whenever the document
 * changes. That is the same class of bug wearing a different hat: it works
 * until the release where somebody forgets, and the failure is silent again.
 * Deriving the identity from the built code means nobody has to remember --
 * a server whose policy-building code is not the one that ran last time bumps
 * the version once, on the way up, and every agent refetches exactly once.
 * <br><br>
 * The cost is one fleet-wide refetch per deployment, which is a few kilobytes
 * per computer and the thing that should happen anyway.
 */
public class PolicyFreshness {

    private static final Logger logger = LogManager.getLogger(PolicyFreshness.class);

    /** Setting recording which build last produced policy documents here. */
    public static final String BUILD_IDENTITY = "policy_build_identity";

    /**
     * Raised by hand only when the document changes in a way the automatic
     * identity would miss -- a different database returning different content
     * from the same code, say. It costs nothing to leave alone.
     */
    private static final int POLICY_FORMAT = 2;

    private PolicyFreshness() {
    }

    /**
     * Bump the policy version if this server's code differs from the one that
     * last ran against this database.
     *
     * @param db the database connection
     * @throws Exception on database error
     */
    public static void ensureFleetRefetches(Connection db) throws Exception {
        String now  = identity();
        String last = Settings.get(db, BUILD_IDENTITY);

        if (last != null && last.equals(now))
            return;

        Settings.put(db, BUILD_IDENTITY, now);

        if (last == null) {
            //  First run against this database, or an upgrade from a release
            //  that did not record an identity.  Bump anyway: an agent holding
            //  policy built by an unknown earlier server is exactly the case
            //  this exists for.
            long v = Settings.bumpPolicyVersion(db);
            logger.error("no previous policy build recorded; policy version raised to {} so every"
                      + " computer refetches once", v);
            return;
        }

        long v = Settings.bumpPolicyVersion(db);
        logger.error("this server builds policy differently from the one that ran here before"
                  + " ({} -> {}); policy version raised to {} so every computer refetches once",
                    last, now, v);
    }

    /**
     * What identifies the code that builds policy documents.
     * <br><br>
     * The format number, plus when the class that does the building was last
     * built. The timestamp is what makes this automatic: any deployment that
     * replaces the code changes it, and a restart that does not replace
     * anything leaves it alone -- so restarting a server does not churn the
     * fleet.
     */
    private static String identity() {
        long built = 0;
        try {
            URL loc = PolicyBuilder.class.getProtectionDomain().getCodeSource().getLocation();
            if (loc != null) {
                File f = new File(loc.toURI());
                if (f.isDirectory()) {
                    //  An exploded deployment: the jar timestamp would be the
                    //  directory's, which barely moves.  Use the class file.
                    File cls = new File(f, PolicyBuilder.class.getName().replace('.', '/') + ".class");
                    if (cls.isFile())
                        built = cls.lastModified();
                } else if (f.isFile()) {
                    built = f.lastModified();
                }
            }
        } catch (Exception e) {
            //  Unavailable in some containers.  Falling back to the format
            //  number alone means upgrades stop being detected automatically,
            //  so it is said out loud rather than passed over.
            logger.warn("cannot determine when the policy code was built ({});"
                      + " a server upgrade will not force a refetch on its own", e.getMessage());
        }
        return POLICY_FORMAT + ":" + built;
    }
}
