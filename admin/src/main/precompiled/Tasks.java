import org.kissweb.KissTasks;

import java.io.File;

import static org.kissweb.BuildUtils.*;

/**
 * The build tasks of this application.  The usual ones are inherited from KissTasks.
 * <br><br>
 * To add a task, add a public method with no parameters.  A task named abcDef is run with "bld abc-def".
 * To change a task, override it.
 */
public class Tasks extends KissTasks {

    /**
     * The base of this application's development port block.  Give each Kiss
     * application a unique base and they can all run in development mode at
     * the same time without port clashes.
     */
    private static final int portBase = 8700;

    /**
     * Main entry point for the build system.
     *
     * @param args the arguments to the program
     * @throws Exception if the build system fails
     */
    public static void main(String[] args) throws Exception {
        new Tasks().run(args, portBase);
    }

    /**
     * The database drivers this application needs.  Remove those it does not.
     */
    @Override
    protected void databaseDrivers(ForeignDependencies dep) {
        postgresql(dep);
        sqlite(dep);
        sqlServer(dep);
        oracle(dep);
    }

    /**
     * The libraries this application needs in addition to those of Kiss.
     */
    @Override
    protected void applicationDependencies(ForeignDependencies dep) {
        //  Bouncy Castle supplies Argon2id (Argon2BytesGenerator) for password hashing.
        //  It is the ONLY thing this application needs from Bouncy Castle -- Ed25519
        //  signing and verification use the JDK's own native provider (Java 15+).
        final String bouncyCastleVer = "1.82";
        dep.add(LIBS, "https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/" + bouncyCastleVer + "/bcprov-jdk18on-" + bouncyCastleVer + ".jar");
    }

    /**
     * Files that must never leave this machine inside a WAR.
     * <br><br>
     * <code>src/main/backend</code> is both the sources and, in development, the running
     * server's state directory -- so it accumulates this developer's database password,
     * their generated first-administrator password, and the private half of their policy
     * signing key. <code>copyTree</code> puts all of it in the staging directory and
     * <code>createJar</code> puts it in the package.
     * <br><br>
     * None of it is read by an installed server: <code>KissInit</code> takes its
     * configuration from <code>/etc/tuxdom/server.ini</code> and falls back to
     * <code>application.ini</code> only when that file is absent, which is development.
     * The packaged copies were therefore never used -- only distributed.
     */
    private final static String[] NEVER_IN_A_WAR = {
        "WEB-INF/backend/application.ini",
        "WEB-INF/backend/policy-signing.key",
        "WEB-INF/backend/first-admin-password.txt",
        "WEB-INF/backend/last-backup.json",
        "WEB-INF/backend/DB.sqlite",
        "WEB-INF/backend/oauth.db",
        "WEB-INF/backend/oauth.ini",
    };

    /**
     * True while the WAR is being made.
     */
    private boolean packaging = false;

    /**
     * Build the system and create the deployable WAR file, without the secrets.
     */
    @Override
    public void war() {
        packaging = true;
        try {
            super.war();
        } finally {
            packaging = false;
        }
        assertNoSecrets(BUILDDIR + "/" + warName());
    }

    /**
     * Remove the secrets from the staging directory when it is to become a WAR.  Development
     * wants them there; the next build restores them from source.
     */
    @Override
    protected void afterStage(String dir) {
        if (packaging)
            for (String secret : NEVER_IN_A_WAR)
                rm(dir + "/" + secret);
    }

    /**
     * Refuse to produce a WAR carrying a secret.
     * <br><br>
     * The removal above is easy to defeat by accident -- a new state file beside the
     * sources, a reordered build step -- and the result is a package that looks normal
     * and contains this developer's signing key. So the finished artifact is opened and
     * checked, rather than the build trusting that it did the right thing a moment ago.
     * This is the same reasoning as the client Makefile's link-check.
     *
     * @param war the war file to inspect
     */
    private static void assertNoSecrets(String war) {
        java.util.List<String> found = new java.util.ArrayList<>();
        try (java.util.zip.ZipFile zf = new java.util.zip.ZipFile(war)) {
            for (String secret : NEVER_IN_A_WAR)
                if (zf.getEntry(secret) != null)
                    found.add(secret);
        } catch (java.io.IOException e) {
            throw new RuntimeException("cannot verify " + war + ": " + e.getMessage(), e);
        }
        if (!found.isEmpty()) {
            println("");
            println("*** REFUSING TO SHIP " + war);
            println("*** It contains files that hold this machine's secrets:");
            for (String f : found)
                println("***   " + f);
            println("*** See NEVER_IN_A_WAR in Tasks.java.");
            println("");
            //  Delete the artifact and halt.  Throwing alone was not enough: the build
            //  still exited 0, so a packaging script with "set -e" carried straight on
            //  and shipped the very WAR this check had just condemned.  With the file
            //  gone, every downstream step fails even if an exit code is swallowed.
            new File(war).delete();
            System.exit(1);
        }
    }
}
