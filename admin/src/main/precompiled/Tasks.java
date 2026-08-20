/*
 * Author: Blake McBride
 * Date: 2/16/20
 *
 * I've found that I sometimes spend more time messing with build programs (such 
 * as Maven, Gradle, and others) than the underlying application I am trying to 
 * build.  They all do the normal things very, very easily.  But when you try to
 * go off their beaten path it gets real difficult real fast.  Being sick and
 * tired of this, and having easily built a shell script to build what I want, I
 * needed a more portable solution.  The files in this directory are that solution.
 *
 * It should be noted, however, that unlike a shell script, this build system 
 * does not execute commands that are already done.  In other words, only the 
 * minimum steps necessary to rebuild a system are actually executed.  So, this 
 * build system runs as fast as the others.
 *
 * The build system is made up of three classes as follows:
 *
 *     BuildUtils     -  the generic build utilities (usable outside Kiss)
 *     KissBuildUtils -  build procedures common to all Kiss-framework applications
 *     Tasks          -  the application-specific build procedures (or tasks)
 *
 *    Non-private instance methods with no parameters are considered tasks.
 */

import org.kissweb.BuildUtils;

import java.io.File;

import static org.kissweb.BuildUtils.*;
import static org.kissweb.KissBuildUtils.*;

/**
 * This class contains the tasks that are executed by the build system.
 * <br><br>
 * The build system finds the names of the tasks through reflection.
 * It also does camelCase conversion.  So a task named abcDef may be evoked
 * as abc-def.
 * <br><br>
 * Each task must be declared as a public static method with no parameters.
 */
public class Tasks {

    /**
     * The base of this application's development port block.  Give each Kiss
     * application a unique base and they can all run in development mode at
     * the same time without port clashes.  The four ports are consecutive:
     * front end = portBase, back end = portBase+1, Tomcat shutdown =
     * portBase+2, JDWP debug = portBase+3.  The -dp/-bp/-sp/-fp command-line
     * options still override individual ports.
     */
    private static int portBase = 8000;

    // Things that change semi-often
    final static String groovyVer = "4.0.28";
    final static String postgresqlVer = "42.7.12";
    final static String tomcatVer = "11.0.12";

    //  Bouncy Castle supplies Argon2id (Argon2BytesGenerator) for password hashing.
    //  It is the ONLY thing this application needs from Bouncy Castle -- Ed25519
    //  signing and verification use the JDK's own native provider (Java 15+).
    final static String bouncyCastleVer = "1.82";

    //  Jars shipped with this application rather than downloaded.  The versions are
    //  named here because pom.xml describes them to the IDE by path.
    final static String abclVer = "1.0";
    final static String commonsCompressVer = "1.27.1";
    final static String commonsIoVer = "2.16.1";
    final static String commonsLang3Ver = "3.18.0";
    final static String mysqlConnectorVer = "9.2.0";
    final static String jqueryVer = "3.6.3";

    //  Bounds of the machine-written region of pom.xml.  See the pom task.
    final static String POM_FILE = "pom.xml";
    final static String POM_BEGIN = "<!-- BEGIN GENERATED DEPENDENCIES -->";
    final static String POM_END = "<!-- END GENERATED DEPENDENCIES -->";
    final static String LIBS = "libs";  // compile time location
    final static ForeignDependencies foreignLibs = buildForeignDependencies();
    final static LocalDependencies localLibs = buildLocalDependencies();
    final static String BUILDDIR = "work";
    final static String explodedDir = BUILDDIR + "/" + "exploded";
    final static String postgresqlJar = "postgresql-" + postgresqlVer + ".jar";
    final static String groovyJar = "groovy-" + groovyVer + ".jar";

    /**
     * Main entry point for the build system.  It tells the build system what arguments were passed in
     * and what class contains all the tasks.
     * <br><br>
     * Port-override options (<code>-dp/-bp/-sp/-fp</code>; see
     * <code>KissBuildUtils.consumePortOptions</code>) are consumed here
     * before normal task dispatch.
     *
     * @param args the arguments to the program
     * @throws Exception if exception is thrown
     * @throws InstantiationException if the class cannot be instantiated
     */
    public static void main(String[] args) throws Exception {
        setPortBase(portBase);
        args = consumePortOptions(args);
        BuildUtils.build(args, Tasks.class, LIBS);
    }

    /**
     * Display a list of valid tasks.  It is called by the build system
     * when the user selects the 'list-tasks' task.
     * <br><br>
     * The build system expects this method to be named listTasks.
     *
     * @see BuildUtils#build
     */
    public static void listTasks() {
        println("");
        println("develop                  build and run the entire system in the foreground");
        println("start-backend            build and run backend in the background");
        println("start-frontend           build and run frontend in the background");
        println("stop-backend             stop the background backend");
        println("stop-frontend            stop the background frontend");
        println("build                    build the entire system but don't run it");
        println("war                      create deployable war file");

        println("");
        println("clean                    remove all compiled files");
        println("realclean                + remove downloaded jar files and tomcat");
        println("ideclean                 + IDE files");
        println("");

        println("jar                      build Kiss.jar");
        println("javadoc                  build javadoc files");
        println("kisscmd                  build a command-line executable jar file");
        println("KissGP                   + include Groovy, and the PostgreSQL driver");
        println("");

        println("libs                     download foreign jar files");
        println("setup-tomcat             set up tomcat");
        println("unit-tests               build the system for unit testing (KissUnitTest.jar)");
        println("");
        println("Options (any position):");
        printPortOptions();
        println("");
    }

    /**
     * Display the options consumed before task dispatch (the port overrides).
     * It is called by the build system as part of the 'help' output.
     * <br><br>
     * The build system expects this method to be named listOptions.
     *
     * @see BuildUtils#build
     */
    public static void listOptions() {
        printPortOptions();
    }

    /**
     * Build the whole system
     * <br><br>
     * 1. download needed jar files<br>
     * 2. build the system into a deployable war file<br>
     * 3. set up a local tomcat server<br>
     * 4. deploy the war file to the local tomcat<br>
     * 5. build JavaDocs
     */
    public static void build() {
        war();
        setupTomcat();
        deployWar();
        javadoc();
    }

    /**
     * This creates a command-line executable jar file that runs the org.kissweb.Main class.
     * You can put your custom code in the org.kissweb.Main class and build the runnable jar.
     * For a possible better solution, see the KissGP target.
     */
    public static void kisscmd() {
        final String targetPath = BUILDDIR + "/cmdline";
        final String manifest = targetPath + "/META-INF/MANIFEST.MF";
        final String jarFile = BUILDDIR + "/kisscmd.jar";
        libs();

        unJarAllLibs(targetPath, localLibs, foreignLibs);
        buildJava("src/main/core", targetPath, localLibs, foreignLibs, null);
        rmTree(targetPath + "/META-INF");
        createManifest(manifest, "org.kissweb.Main");
        createJar(targetPath, jarFile);
    }

    /**
     * Download needed foreign libraries
     */
    public static void libs() {
        downloadAll(foreignLibs);
        pom();
    }

    /**
     * Rewrite the dependency list in pom.xml from the dependencies this build actually
     * uses, so the two cannot drift apart.
     * <br><br>
     * Maven does not build Kiss; pom.xml exists to describe the project to an IDE and to
     * repository scanners.  Nothing exercises it, so when it was maintained by hand it
     * quietly fell behind, and entries that no build had used for some time were still
     * reported against the project as though they were real.  Everything between the
     * markers is therefore machine-written from {@link #foreignLibs} and the locally
     * supplied jars named above; the rest of the file, including the whole build element,
     * is left alone.
     * <br><br>
     * This runs as part of libs, so an ordinary build keeps pom.xml current.  The file is
     * rewritten only when its content actually changes.
     */
    public static void pom() {
        if (!exists(POM_FILE))
            return;
        final String libPath = "${project.basedir}/" + LIBS;
        new MavenDependencies()
                .testScope("junit-jupiter", "junit-jupiter-api", "junit-jupiter-engine",
                           "junit-jupiter-params", "junit-platform-console",
                           "junit-platform-console-standalone", "apiguardian-api")
                .add(foreignLibs)
                //  Shipped with the front end rather than downloaded, but described here so
                //  its version is visible to repository scanners along with everything else.
                .add("org.webjars.bower", "jquery", jqueryVer)
                .addSystem("org.abcl", "abcl", abclVer, libPath + "/abcl.jar")
                .addSystem("org.apache.commons", "commons-compress", commonsCompressVer,
                           libPath + "/commons-compress-" + commonsCompressVer + ".jar")
                .addSystem("commons-io", "commons-io", commonsIoVer,
                           libPath + "/commons-io-" + commonsIoVer + ".jar")
                .addSystem("org.apache.commons", "commons-lang3", commonsLang3Ver,
                           libPath + "/commons-lang3-" + commonsLang3Ver + ".jar")
                //  Oracle removes MySQL drivers from public downloads, so this one is not
                //  downloaded by the build and must be supplied by hand.
                .addSystem("mysql", "mysql-connector-java", mysqlConnectorVer,
                           libPath + "/mysql-connector-java-" + mysqlConnectorVer + ".jar")
                .writeInto(POM_FILE, POM_BEGIN, POM_END);
    }

    /**
     * Create Kiss.jar.  This is a JAR file that can be used in other apps as a
     * utility library.
     */
    private static void jar(boolean unitTest) {
        libs();
        buildJava("src/main/core", explodedDir + "/WEB-INF/classes", localLibs, foreignLibs, null);
        if (unitTest) {
            // Tests may reference precompiled classes — build those first so they
            // are on the classpath (and in the jar) when src/test/core compiles.
            buildJava("src/main/precompiled", explodedDir + "/WEB-INF/classes", localLibs, foreignLibs, explodedDir + "/WEB-INF/classes");
            buildJava("src/test/core", explodedDir + "/WEB-INF/classes", localLibs, foreignLibs, explodedDir + "/WEB-INF/classes");
        }
        rm(explodedDir + "/WEB-INF/lib/jakarta.servlet-api-4.0.1.jar");
        createJar(explodedDir + "/WEB-INF/classes", BUILDDIR + "/Kiss.jar");
        //println("Kiss.jar has been created in the " + BUILDDIR + " directory");
    }

    /**
     * Build Kiss.jar<br><br>
     * This is a JAR file that can be used in other apps as a utility library.
     */
    public static void jar() {
        jar(false);
    }

    /**
     * Create an executable JAR that includes Kiss, Groovy, and the PostgreSQL driver.
     * It runs an arbitrary groovy file in the context of Kiss and PostgreSQL.
     * <br><br>
     * All that is needed is KissGP.jar
     * <br><br>
     * Usage:  java -jar KissGP.jar [groovy-file] [args]...
     * <br><br>
     * Other databases can be used also.  See the manual.
     */
    public static void KissGP() {
        final String name = "KissGP";
        final String workDir = BUILDDIR + "/" + name;
        final String jarName = workDir + ".jar";
        jar(false);
        rmTree(workDir);
        rm(jarName);
        unJar(workDir, BUILDDIR + "/Kiss.jar");
        unJar(workDir, "libs/" + postgresqlJar);
        rm(workDir + "/META-INF/MANIFEST.MF");
        unJar(workDir, "libs/" + groovyJar);
        createJar(workDir, jarName);
        rmTree(workDir);
    }

    /**
     * Build the system for unit testing. (KissUnitTest.jar)
     */
    public static void unitTests() {
        final String name = "KissUnitTest";
        final String workDir = BUILDDIR + "/" + name;
        final String jarName = workDir + ".jar";
        jar(true);
        rmTree(workDir);
        rm(jarName);
        unJar(workDir, BUILDDIR + "/Kiss.jar");
        unJar(workDir, "libs/" + postgresqlJar);

        // Kiss core (src/main/core) has depended on Log4j 2.x for logging (Cron, PDF, MCPServerBase,
        // RestServerBase, Crypto, ...) since well before unit tests existed for any of those classes.
        // Bundle it here so a test that touches any such class can actually initialize it - without
        // this, running KissUnitTest.jar throws NoClassDefFoundError on org.apache.logging.log4j.LogManager
        // the first time a test loads a core class with a static Logger field.
        unJar(workDir, "libs/log4j-api-2.25.4.jar");
        unJar(workDir, "libs/log4j-core-2.25.4.jar");

        // Several oauth/* classes under test implement/reference jakarta.servlet types (they are
        // normally run inside Tomcat, which provides this API) - bundle it here too so those classes
        // can be loaded standalone, outside a servlet container.
        unJar(workDir, "libs/jakarta.servlet-api-6.1.0.jar");

        // jUnit stuff
        unJar(workDir, "libs/junit-jupiter-engine-5.11.0.jar");
        unJar(workDir, "libs/junit-jupiter-api-5.11.0.jar");
        unJar(workDir, "libs/junit-jupiter-params-5.11.0.jar");
        unJar(workDir, "libs/junit-platform-console-1.11.0.jar");
        unJar(workDir, "libs/junit-platform-console-standalone-1.11.0.jar");

        unJar(workDir, "libs/" + groovyJar);
        rm(workDir + "/META-INF/MANIFEST.MF");
        writeToFile(workDir + "/META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nMain-Class: org.junit.platform.console.ConsoleLauncher\nClass-Path: KissUnitTest.jar\n");
        createJar(workDir, jarName);
        rmTree(workDir);
    }

    /*  ----------------------------------------------------------------------
     *  Keeping a deployment tree in step with its sources
     *
     *  copyTree is additive and mtime-incremental: it copies what is newer and
     *  never removes anything.  That is right for a copy and wrong for a
     *  deployment, because a file deleted from the sources is never deleted
     *  from work/exploded, and from there it is copied into
     *  tomcat/webapps/ROOT and jarred into the WAR.  A console screen deleted
     *  from src/main/frontend therefore goes on being served -- in development
     *  until someone runs "bld clean", and in production for the life of the
     *  release, because the WAR is built from the same stale staging directory.
     *
     *  The obvious fix -- empty the destination and copy again -- is dangerous
     *  here, which is why this was left alone for so long.  A deployed
     *  WEB-INF/backend accumulates files the running server creates and the
     *  sources have never contained: the OAuth authorization server's database,
     *  the first administrator's generated password, the last-backup record,
     *  and the policy signing key.  Deleting that key invalidates every
     *  enrolled computer at once and is recoverable only from backup --
     *  docs/failure-matrix.md treats it as the most serious state the server
     *  has.  A build must not be able to cause it.
     *
     *  So the destination is pruned rather than emptied: a file is removed only
     *  when the source tree that owns it no longer has it, and never when it
     *  matches RUNTIME_STATE.  Every removal is printed, because a build that
     *  deletes files silently is one bad regex away from being unexplainable.
     *  ---------------------------------------------------------------------- */

    /**
     * Paths a deployment tree may hold that no source tree produces, matched against a
     * path relative to the root being pruned.
     * <br><br>
     * These are created by the running server. They are not build output, nothing will
     * put them back, and one of them -- the policy signing key -- cannot be regenerated
     * without forcing every enrolled computer to re-enroll.
     * <br><br>
     * <b>Anything the server writes beside its own code belongs in this list.</b> The
     * cost of a missing entry is silent data loss on the next build; the cost of an
     * unnecessary entry is a stale file, which the next "bld clean" removes.
     */
    private static final String RUNTIME_STATE =
        "(.*/)?(oauth\\.db(-(journal|wal|shm))?|oauth\\.ini|policy-signing\\.key"
        + "|DB\\.sqlite|first-admin-password\\.txt|last-backup\\.json)";

    /**  Subtrees of explodedDir that the frontend copy does not own. */
    private static final String NOT_FRONTEND = "(WEB-INF|META-INF)(/.*)?";

    /**
     * Remove compiled classes whose source is gone.
     * <br><br>
     * Compiled output is not one file per source -- inner, anonymous and local classes
     * each get their own <code>Outer$Something.class</code> -- so "no .java of this exact
     * name" does not mean stale. Every one of those maps back to the top-level name before
     * the first <code>$</code>, which is what this matches on.
     * <br><br>
     * The remaining hazard is a file that declares a second top-level type beside the one
     * it is named for: <code>Foo.java</code> containing <code>class Helper</code> produces
     * <code>Helper.class</code> with no <code>Helper.java</code> to find. Deleting that
     * would break the build. So before removing anything this also looks for a declaration
     * of the name in any source in the same package, and keeps the class if it finds one.
     * When in doubt it keeps, because the cost of keeping a stale class is a stale class
     * and the cost of deleting a live one is a build that no longer works.
     * <br><br>
     * This matters more than it sounds. Kiss discovers servlets by annotation scanning, so
     * a deleted <code>@WebServlet</code> class that is still on the classpath still
     * registers its endpoint -- the same shape of problem as the deleted services that
     * were shipping in the WAR (see the header above).
     *
     * @param sourceRoots where the .java files live
     * @param classesDir  the compiler's output directory
     */
    private static void pruneStaleClasses(String[] sourceRoots, String classesDir) {
        File out = new File(classesDir);
        if (!out.isDirectory())
            return;

        //  package -> the top-level names its sources could have produced
        java.util.Map<String, java.util.Set<String>> declared = new java.util.HashMap<>();
        for (String root : sourceRoots)
            collectDeclared(new File(root), new File(root), declared);

        java.util.List<File> stale = new java.util.ArrayList<>();
        int[] total = new int[1];
        collectStale(out, out, declared, stale, total);

        //  A brake.  Every deletion here is decided from the source roots passed in, so a
        //  wrong or incomplete root list would condemn most of the output at once.  That
        //  is not a plausible amount of genuine staleness, and a build that quietly
        //  deletes its own classes is far worse than one that leaves a few behind.
        if (total[0] > 0 && stale.size() > total[0] / 2) {
            println("  NOT pruning " + classesDir + ": " + stale.size() + " of " + total[0]
                    + " class files look stale, which means the source roots are wrong,");
            println("  not that the output is.  Check the roots passed to pruneStaleClasses.");
            return;
        }

        for (File f : stale) {
            String rel = out.toURI().relativize(f.toURI()).getPath();
            if (f.delete())
                println("    removed stale class " + rel);
            else
                println("    WARNING: could not remove " + rel);
        }
        if (!stale.isEmpty()) {
            //  A package whose classes have all gone leaves its directory behind, and
            //  createJar records directory entries -- so the WAR would still carry a
            //  com/zzprobe/ for a package that no longer exists anywhere.
            removeEmptyDirs(out, out);
            println("  pruned " + stale.size() + " class file(s) from " + classesDir
                    + " whose source is gone");
        }
    }

    /** Remove directories left empty underneath root, deepest first.  root itself stays. */
    private static void removeEmptyDirs(File root, File dir) {
        File[] kids = dir.listFiles();
        if (kids == null)
            return;
        for (File kid : kids)
            if (kid.isDirectory())
                removeEmptyDirs(root, kid);
        if (!dir.equals(root)) {
            String[] rest = dir.list();
            if (rest != null && rest.length == 0)
                dir.delete();
        }
    }

    private static void collectDeclared(File root, File dir,
                                        java.util.Map<String, java.util.Set<String>> declared) {
        File[] kids = dir.listFiles();
        if (kids == null)
            return;
        for (File kid : kids) {
            if (kid.isDirectory()) {
                collectDeclared(root, kid, declared);
                continue;
            }
            if (!kid.getName().endsWith(".java"))
                continue;
            String pkg = root.toURI().relativize(kid.getParentFile().toURI()).getPath()
                             .replace('/', '.');
            if (pkg.endsWith("."))
                pkg = pkg.substring(0, pkg.length() - 1);
            java.util.Set<String> names =
                declared.computeIfAbsent(pkg, k -> new java.util.HashSet<>());
            String base = kid.getName().substring(0, kid.getName().length() - 5);
            names.add(base);
            //  Anything this file declares by name, at any nesting depth.  Generous on
            //  purpose: a match here only ever means "keep".
            try {
                String text = new String(java.nio.file.Files.readAllBytes(kid.toPath()),
                                         java.nio.charset.StandardCharsets.UTF_8);
                java.util.regex.Matcher m = java.util.regex.Pattern
                    .compile("\\b(?:class|interface|enum|record|@interface)\\s+(\\w+)")
                    .matcher(text);
                while (m.find())
                    names.add(m.group(1));
            } catch (java.io.IOException e) {
                //  Unreadable source means we cannot rule anything out, so rule nothing
                //  out: mark the package as untouchable.
                names.add("*");
            }
        }
    }

    private static void collectStale(File root, File dir,
                                     java.util.Map<String, java.util.Set<String>> declared,
                                     java.util.List<File> stale, int[] total) {
        File[] kids = dir.listFiles();
        if (kids == null)
            return;
        for (File kid : kids) {
            if (kid.isDirectory()) {
                collectStale(root, kid, declared, stale, total);
                continue;
            }
            if (!kid.getName().endsWith(".class"))
                continue;
            total[0]++;
            String pkg = root.toURI().relativize(kid.getParentFile().toURI()).getPath()
                             .replace('/', '.');
            if (pkg.endsWith("."))
                pkg = pkg.substring(0, pkg.length() - 1);
            java.util.Set<String> names = declared.get(pkg);
            if (names != null && names.contains("*"))
                continue;                       // a source we could not read: keep
            if (names == null) {
                //  No source anywhere in the roots declares this package, so nothing
                //  could have produced these.  Deleting a whole package's sources is the
                //  ordinary way a screen or a feature goes away, and leaving its classes
                //  behind is exactly the case this exists for.
                stale.add(kid);
                continue;
            }
            String cls = kid.getName().substring(0, kid.getName().length() - 6);
            int dollar = cls.indexOf('$');
            String top = dollar < 0 ? cls : cls.substring(0, dollar);
            if (!names.contains(top) && !names.contains(cls))
                stale.add(kid);
        }
    }

    /**
     * Remove files under dest that source no longer has.
     *
     * @param source       the tree that owns this part of dest
     * @param dest         the tree to prune
     * @param protectRegex paths never removed, relative to dest, '/' separated; may be null
     * @return how many files were removed
     */
    private static int pruneTree(String source, String dest, String protectRegex) {
        File root = new File(dest);
        if (!root.isDirectory())
            return 0;
        int[] removed = new int[1];
        prune(new File(source), root, "", protectRegex, removed);
        if (removed[0] > 0)
            println("  pruned " + removed[0] + " file(s) from " + dest + " no longer in " + source);
        return removed[0];
    }

    private static void prune(File sourceRoot, File dir, String rel, String protect, int[] removed) {
        File[] kids = dir.listFiles();
        if (kids == null)
            return;
        for (File kid : kids) {
            String childRel = rel.isEmpty() ? kid.getName() : rel + "/" + kid.getName();
            if (protect != null && childRel.matches(protect))
                continue;
            File counterpart = new File(sourceRoot, childRel);
            if (kid.isDirectory()) {
                prune(sourceRoot, kid, childRel, protect, removed);
                //  Only a directory the source has also dropped, and that pruning has
                //  emptied, goes away.  A directory holding a protected file stays.
                String[] rest = kid.list();
                if (!counterpart.isDirectory() && rest != null && rest.length == 0) {
                    if (kid.delete())
                        println("    removed empty directory " + childRel);
                }
            } else if (!counterpart.exists()) {
                if (kid.delete()) {
                    println("    removed " + childRel);
                    removed[0]++;
                } else
                    println("    WARNING: could not remove " + childRel);
            }
        }
    }

    /**
     * Build the system into explodedDir
     */
    public static void buildSystem() {
        libs();
        copyTree("src/main/frontend", explodedDir);
        //  The frontend owns everything in explodedDir except the two directories the
        //  steps below build, so it is the only copy that can say a screen is gone.
        pruneTree("src/main/frontend", explodedDir, NOT_FRONTEND);
        writeToFile(explodedDir + "/META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n");
        // Exclude oauth.db (and SQLite's transactional sidecar files) ---
        // these are the runtime persistence files for the OAuth
        // authorization server.  They only exist in the deployed
        // location; clobbering them from source would lose all registered
        // clients, refresh tokens, and signing keys.  The legacy oauth.ini
        // is excluded for the same reason (any leftover file from a
        // pre-SQLite deployment).
        copyTreeRegex("src/main/backend", explodedDir + "/WEB-INF/backend", null,
                "oauth\\.(db|ini)(-(journal|wal|shm))?");
        //  A deleted service must stop being deployed; the server's own state must not
        //  be touched.  In development the two live in the same directory.
        pruneTree("src/main/backend", explodedDir + "/WEB-INF/backend", RUNTIME_STATE);
        copyTree(LIBS, explodedDir + "/WEB-INF/lib");
        //  A dependency dropped from Tasks.java leaves its jar here otherwise, and which
        //  of two versions on a classpath wins is arbitrary -- the failure then appears
        //  a long way from its cause.
        pruneTree(LIBS, explodedDir + "/WEB-INF/lib", null);
        buildJava("src/main/core", explodedDir + "/WEB-INF/classes", localLibs, foreignLibs, null);
        // Precompiled must be built before the tests: unit tests may reference
        // precompiled classes, so those classes must already be on the classpath
        // when src/test/core is compiled.
        buildJava("src/main/precompiled", explodedDir + "/WEB-INF/classes", localLibs, foreignLibs, explodedDir + "/WEB-INF/classes");
        buildJava("src/test/core", explodedDir + "/WEB-INF/test-classes", localLibs, foreignLibs, explodedDir + "/WEB-INF/classes");
        //  A deleted .java leaves its .class behind, and an annotation-scanned servlet
        //  among them would still register its endpoint from inside the WAR.  See
        //  pruneStaleClasses for why this is matched on the top-level name and why it
        //  keeps anything it cannot rule out.
        pruneStaleClasses(new String[] { "src/main/core", "src/main/precompiled" },
                          explodedDir + "/WEB-INF/classes");
        pruneStaleClasses(new String[] { "src/test/core" },
                          explodedDir + "/WEB-INF/test-classes");
        rm(explodedDir + "/WEB-INF/lib/jakarta.servlet-api-4.0.1.jar");
        copyRegex("src/main/core/org/kissweb/lisp", explodedDir + "/WEB-INF/classes/org/kissweb/lisp", ".*\\.lisp", null, false);
        copy("src/main/core/log4j2.xml", explodedDir + "/WEB-INF/classes");
        copyForce("src/main/core/WEB-INF/web-unsafe.xml", explodedDir + "/WEB-INF/web.xml");
    }

    /**
     * Build the system and create the deployable WAR file.
     */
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

    public static void war() {
        buildSystem();
        stampVersion(explodedDir);
        copyForce("src/main/core/WEB-INF/web-secure.xml", explodedDir + "/WEB-INF/web.xml");
        //  Removed from the staging directory rather than filtered during the copy,
        //  because development wants them there and only the package must not have them.
        //  The next buildSystem() restores them from source.
        for (String secret : NEVER_IN_A_WAR)
            rm(explodedDir + "/" + secret);
        createJar(explodedDir, BUILDDIR + "/Kiss.war");
        assertNoSecrets(BUILDDIR + "/Kiss.war");
        copyForce("src/main/core/WEB-INF/web-unsafe.xml", explodedDir + "/WEB-INF/web.xml");
        // Un-stamp the staged frontend files.  stampVersion() rewrote these in place
        // (production cache-busting); the WAR has already captured the stamped copies.
        // copyTree() in a later buildSystem() is mtime-incremental and would NOT overwrite
        // the newer stamped files with the older source, so without this restore a
        // subsequent 'develop' would silently run with production busting (stale ?ver,
        // double index.html load).  copyForce overwrites regardless of mtime.  Mirrors
        // the web.xml secure->jar->unsafe swap above.
        copyForce("src/main/frontend/index.html",   explodedDir + "/index.html");
        copyForce("src/main/frontend/SystemInfo.js", explodedDir + "/SystemInfo.js");
        //println("Kiss.war has been created in the " + BUILDDIR + " directory");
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

    private static void deployWar() {
        copy(BUILDDIR + "/Kiss.war", "tomcat/webapps/ROOT.war");
    }

    /**
     * Remove a previously deployed production WAR from the local tomcat.
     * <br><br>
     * 'build' deploys the production WAR (web-secure.xml, stamped cache-busting) as
     * tomcat/webapps/ROOT.war.  If it is left there, tomcat re-explodes it over the ROOT
     * directory at startup, replacing the development tree copied there by
     * develop/start-backend — most visibly web.xml, whose production CORS allow-list
     * rejects the cross-origin development front-end.  Development runs from the exploded
     * tree, so the dev-run tasks remove the WAR before starting tomcat.
     */
    private static void removeDeployedWar() {
        rm("tomcat/webapps/ROOT.war");
    }

    /**
     * Unpack and install tomcat
     */
    public static void setupTomcat() {
        installTomcat(tomcatVer);
    }

    /**
     * Build and run both the front-end and back-end synchronously
     * <br><br>
     * 1. download needed jar files<br>
     * 2. build the system into a deployable war file<br>
     * 3. set up a local tomcat server<br>
     * 4. deploy the war file to the local tomcat<br>
     * 5. run the local tomcat backend<br>
     * 6. run the local tomcat frontend<br>
     */
    public static void develop() {
        Process proc;
        buildSystem();
        setupTomcat();
        removeDeployedWar();
        copyTree(BUILDDIR + "/exploded", "tomcat/webapps/ROOT");
        //  ROOT is meant to be exactly the staging directory plus whatever the running
        //  server has written into it.  Without this a file deleted from the sources
        //  survives here even once the staging directory is clean, because this copy is
        //  additive too.
        pruneTree(BUILDDIR + "/exploded", "tomcat/webapps/ROOT", RUNTIME_STATE);
        stampSameOriginBackend("tomcat/webapps/ROOT");
        if (isWindows)
            runWait(true, "tomcat\\bin\\debug.cmd");
        else
            runWait(true, "tomcat/bin/debug");
        proc = runBackground("java -jar SimpleWebServer.jar -d src/main/frontend -p " + frontendPort);
        println("***** SERVER IS RUNNING *****");
        println("Server log can be viewed at " + cwd() + "/tomcat/logs/catalina.out or via the view-log command");
        println("You can browse to http://localhost:" + frontendPort + "   (do not use port " + backendPort + ")");
        println("The app can also be debugged at port " + debugPort);
        println("hit any key to stop tomcat");
        readChar();
        shutdownTomcat();
        killProcess(proc);
    }

    /**
     * Build and run the back-end asynchronously
     * <br><br>
     * 1. download needed jar files<br>
     * 2. build the system into a deployable war file<br>
     * 3. set up a local tomcat server<br>
     * 4. deploy the war file to the local tomcat<br>
     * 5. run the local tomcat backend<br>
     */
    public static void startBackend() {
        buildSystem();
        setupTomcat();
        removeDeployedWar();
        copyTree(BUILDDIR + "/exploded", "tomcat/webapps/ROOT");
        //  ROOT is meant to be exactly the staging directory plus whatever the running
        //  server has written into it.  Without this a file deleted from the sources
        //  survives here even once the staging directory is clean, because this copy is
        //  additive too.
        pruneTree(BUILDDIR + "/exploded", "tomcat/webapps/ROOT", RUNTIME_STATE);
        stampSameOriginBackend("tomcat/webapps/ROOT");
        if (isWindows)
            runWait(true, "tomcat\\bin\\debug.cmd");
        else
            runWait(true, "tomcat/bin/debug");
        println("***** SERVER IS RUNNING *****");
        println("Server log can be viewed at " + cwd() + "/tomcat/logs/catalina.out or via the view-log command");
        println("The app can also be debugged at port " + debugPort);
        println("To stop the backend, type 'bld stop-backend'");
    }

    /**
     * Stop the backend development server
     */
    public static void stopBackend() {
        shutdownTomcat();
    }

    /**
     * Start the frontend development server.
     */
    public static void startFrontend() {
        runBackground("java -jar SimpleWebServer.jar -d src/main/frontend -p " + frontendPort);
        println("To stop the frontend, type 'bld stop-frontend'");
    }

    /**
     * Stop the front-end development server.
     */
    public static void stopFrontend() {
        stopFrontendServer();
    }

    /**
     * build the javdoc files
     */
    public static void javadoc() {
        libs();
        buildJavadoc("src/main/core", LIBS, BUILDDIR + "/javadoc", "JavaDocOverview.html");
    }

    /**
     * Remove:<br>
     * -- all files that were built<br><br>
     * Do not remove:<br>
     * -- the downloaded jar files, tomcat<br>
     * -- the IDE files
     */
    public static void clean() {
        rmTree(BUILDDIR);
        rmTree("build.work");  // used in the past
        rm("manual/Kiss.log");
        rm("manual/Kiss.aux");
        rm("manual/Kiss.toc");
    }

    /**
     * Remove:<br>
     * -- all files that were built<br>
     * -- the downloaded jar files, tomcat<br><br>
     * Do not remove:<br>
     * -- the IDE files
     */
    public static void realclean() {
        clean();
        rmRegex("src/main/frontend/lib", "jquery.*");
        delete(foreignLibs);
        rmTree("tomcat");
        rmRegex(".", "apache-tomcat-.*");
        rm("manual/Kiss.pdf");

        // remove old stuff
        rm("libs/json.jar");
        rmRegex(LIBS, "dynamic-loader-.*\\.jar");
        rmRegex(LIBS, "groovy-.*\\.jar");
        rmRegex(LIBS, "postgresql-.*\\.jar");
        rmRegex(LIBS, "sqlite-jdbc-.*\\.jar");

        /* libraries that don't have their version number in the file name
           must be removed from cache.
           Now we must include them with Kiss because they are no longer available through a CDN.
         */
        //removeFromCache("ag-grid-community.noStyle.min.js");
        //removeFromCache("ag-grid.min.css");
        //removeFromCache("ag-theme-balham.min.css");
    }

    /**
     * Remove:<br>
     * -- all files that were built<br>
     * -- the downloaded jar files, tomcat<br>
     * -- the IDE files
     */
    public static void ideclean() {
        realclean();

        rmTree(".project");
        rmTree(".settings");
        rmTree(".vscode");

        // IntelliJ
        rmTree(".idea");
        rmTree("out");
        rmRegex(".", ".*\\.iml");
        rmRegex("src", ".*\\.iml");

        // NetBeans
        rmTree("dist");
        rmTree("nbproject");
        rmTree("build");
        rm("nbbuild.xml");
    }

    /**
     * Specify the jars used by the system but not included in the distribution.
     * These are the jars that are to be downloaded by the build system.
     *
     * @return
     */
    private static ForeignDependencies buildForeignDependencies() {
        final ForeignDependencies dep = new ForeignDependencies();
        dep.add(LIBS, "https://repo1.maven.org/maven2/com/mchange/c3p0/0.14.1/c3p0-0.14.1.jar");
        dep.add(LIBS, "https://repo1.maven.org/maven2/org/apache/groovy/groovy/" + groovyVer + "/" + groovyJar);
        dep.add(LIBS, "https://repo1.maven.org/maven2/jakarta/servlet/jakarta.servlet-api/6.1.0/jakarta.servlet-api-6.1.0.jar");
        dep.add(LIBS, "https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/2.25.4/log4j-core-2.25.4.jar");
        dep.add(LIBS, "https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-api/2.25.4/log4j-api-2.25.4.jar");
        dep.add(LIBS, "https://repo1.maven.org/maven2/com/mchange/mchange-commons-java/0.6.1/mchange-commons-java-0.6.1.jar");
        dep.add(LIBS, "https://repo1.maven.org/maven2/com/microsoft/sqlserver/mssql-jdbc/12.4.2.jre8/mssql-jdbc-12.4.2.jre8.jar");
        // Oracle has removed these files from their public repository
        //dep.add(LIBS, "https://repo1.maven.org/maven2/mysql/mysql-connector-java/9.2.0/mysql-connector-java-9.2.0.jar");
        dep.add(LIBS, "https://repo1.maven.org/maven2/com/oracle/ojdbc/ojdbc10/19.3.0.0/ojdbc10-19.3.0.0.jar");
        dep.add(LIBS, "https://repo1.maven.org/maven2/org/postgresql/postgresql/" + postgresqlVer + "/" + postgresqlJar);
        dep.add(LIBS, "https://repo1.maven.org/maven2/org/slf4j/slf4j-api/1.7.30/slf4j-api-1.7.30.jar");
        dep.add(LIBS, "https://repo1.maven.org/maven2/org/slf4j/slf4j-simple/1.7.30/slf4j-simple-1.7.30.jar");
        dep.add(LIBS, "https://repo1.maven.org/maven2/org/xerial/sqlite-jdbc/3.53.1.0/sqlite-jdbc-3.53.1.0.jar");
        dep.add(LIBS, "https://repo1.maven.org/maven2/org/apache/pdfbox/pdfbox/3.0.5/pdfbox-3.0.5.jar");
        dep.add(LIBS, "https://repo1.maven.org/maven2/org/apache/pdfbox/fontbox/3.0.5/fontbox-3.0.5.jar");
        dep.add(LIBS, "https://repo1.maven.org/maven2/org/apache/pdfbox/pdfbox-io/3.0.5/pdfbox-io-3.0.5.jar");
        dep.add(LIBS, "https://repo1.maven.org/maven2/com/drewnoakes/metadata-extractor/2.19.0/metadata-extractor-2.19.0.jar");
        dep.add(LIBS, "https://repo1.maven.org/maven2/com/adobe/xmp/xmpcore/6.1.11/xmpcore-6.1.11.jar");

        //  tuxdom: Argon2id password hashing.  See bouncyCastleVer above.
        dep.add(LIBS, "https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/" + bouncyCastleVer + "/bcprov-jdk18on-" + bouncyCastleVer + ".jar");
        // ag-grid appears to no longer be available through a CDN.  Therefore, I am simply including it with the Kiss distribution
        //dep.add("src/main/frontend/lib", "https://cdnjs.cloudflare.com/ajax/libs/ag-grid/25.1.0/ag-grid-community.noStyle.min.js");
        //dep.add("src/main/frontend/lib", "https://cdnjs.cloudflare.com/ajax/libs/ag-grid/25.1.0/styles/ag-grid.min.css");
        //dep.add("src/main/frontend/lib", "https://cdnjs.cloudflare.com/ajax/libs/ag-grid/25.1.0/styles/ag-theme-balham.min.css");

        // jUnit
        dep.add(LIBS, "https://repo1.maven.org/maven2/org/junit/jupiter/junit-jupiter/5.11.0/junit-jupiter-5.11.0.jar");
        dep.add(LIBS, "https://repo1.maven.org/maven2/org/junit/jupiter/junit-jupiter-params/5.11.0/junit-jupiter-params-5.11.0.jar");
        dep.add(LIBS, "https://repo1.maven.org/maven2/org/junit/jupiter/junit-jupiter-api/5.11.0/junit-jupiter-api-5.11.0.jar");
        dep.add(LIBS, "https://repo1.maven.org/maven2/org/junit/jupiter/junit-jupiter-engine/5.11.0/junit-jupiter-engine-5.11.0.jar");
        dep.add(LIBS, "https://repo1.maven.org/maven2/org/apiguardian/apiguardian-api/1.1.2/apiguardian-api-1.1.2.jar");
        dep.add(LIBS, "https://repo1.maven.org/maven2/org/junit/platform/junit-platform-console/1.11.0/junit-platform-console-1.11.0.jar");
        dep.add(LIBS, "https://repo1.maven.org/maven2/org/junit/platform/junit-platform-console-standalone/1.11.0/junit-platform-console-standalone-1.11.0.jar");
        return dep;
    }

    /**
     * This specifies the jar files used by the system that are included in the distribution.
     * (All are open-source but exist in other projects.)
     *
     * @return
     */
    private static LocalDependencies buildLocalDependencies() {
        final LocalDependencies dep = new LocalDependencies();
        dep.add(LIBS, "abcl.jar");
        return dep;
    }

}
