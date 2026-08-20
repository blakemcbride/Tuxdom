package com.tuxdom.migrate;

import com.tuxdom.Settings;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.kissweb.database.Connection;
import org.kissweb.database.Record;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Brings an existing database up to the schema the running code expects.
 * <br><br>
 * Runs at startup, before the application serves anything. A server that
 * started against a schema older than its code would fail later, at whichever
 * request first touched the missing column -- which on this product could mean
 * an authentication request from a managed computer. Failing at startup makes
 * the problem the administrator's to see rather than an employee's.
 * <br><br>
 * <b>What is applied is recorded per migration, not as a high-water mark.</b>
 * <br><br>
 * This used to keep one number, {@code schema_version}, and run every migration
 * numbered above it. That is correct exactly as long as migration numbers are
 * only ever added in increasing order and never reused -- and the day somebody
 * reuses one, the second migration is skipped in silence, forever. Nothing
 * fails, nothing is logged, and the database is quietly missing a change that
 * every later release assumes is there. It is the worst shape a bug can have:
 * no symptom at the moment of the mistake, and an unbounded delay before the
 * consequence.
 * <br><br>
 * That is not hypothetical. It was observed on a real server during
 * development, when a migration was renumbered and its replacement never ran.
 * <br><br>
 * So {@code schema_migration} records every version actually applied, and the
 * question asked of each migration is "has this one run?" rather than "is its
 * number bigger than the largest we have seen?". {@code schema_version} is
 * still maintained, because the console and diagnostics display it, but nothing
 * decides anything from it.
 */
public class SchemaMigrator {

    private static final Logger logger = LogManager.getLogger(SchemaMigrator.class);

    private SchemaMigrator() {
    }

    /**
     * The schema version the running code requires.
     *
     * @return the highest registered migration version, or 1 when there are none
     */
    public static int targetVersion() {
        int max = 1;
        for (Migration m : MigrationRegistry.all()) {
            if (m.version() > max)
                max = m.version();
        }
        return max;
    }

    /**
     * Apply every migration that has not run, in order.
     *
     * @param db the database connection
     * @throws Exception when a migration fails, when two migrations share a
     *                   number, or when the database is newer than this code
     */
    public static void migrate(Connection db) throws Exception {
        assertNoDuplicateVersions();

        ensureLedger(db);

        int recorded = (int) Settings.getLong(db, Settings.SCHEMA_VERSION, 0);
        int target   = targetVersion();

        if (recorded == 0) {
            //  No version recorded at all.  Either schema.sql predates the
            //  version row or someone built the database by hand; assume the
            //  base schema and record it rather than replaying migrations
            //  against tables that may already have the changes.
            logger.warn("no schema_version recorded; assuming version 1");
            Settings.put(db, Settings.SCHEMA_VERSION, "1");
            recorded = 1;
        }

        if (recorded > target) {
            throw new Exception("This database is at schema version " + recorded
                + " but this server understands only version " + target
                + ".  It was written by a newer release; upgrade the server rather than downgrading it.");
        }

        backfillFromHighWaterMark(db, recorded);

        adoptMissingDescriptions(db);

        Map<Integer, String> applied = appliedVersions(db);

        List<Migration> pending = new ArrayList<>();
        for (Migration m : MigrationRegistry.all()) {
            if (!applied.containsKey(m.version())) {
                pending.add(m);
                continue;
            }
            //  Already applied -- but is it the SAME migration?  A number whose
            //  recorded description does not match the one in this build is the
            //  fingerprint of a reused number, which is precisely the mistake
            //  the ledger exists to catch.  Reported rather than thrown: the
            //  database is not necessarily wrong, and refusing to start a server
            //  because of a renamed description would be its own outage.
            String was = applied.get(m.version());
            if (was != null && !was.equals(m.description())) {
                logger.error("schema migration {} was applied as \"{}\" but this build calls it"
                           + " \"{}\".  If that number was reused for a different change, the new"
                           + " one has NOT run and this database is missing it.",
                             m.version(), was, m.description());
            }
        }
        pending.sort(Comparator.comparingInt(Migration::version));

        if (pending.isEmpty())
            return;

        logger.error("tuxdom: applying {} schema migration(s)", pending.size());

        for (Migration m : pending) {
            logger.error("  applying {}: {}", m.version(), m.description());
            m.apply(db);
            recordApplied(db, m);
            //  schema_version stays a high-water mark for display, and is only
            //  ever raised -- a migration numbered below it must not drag it
            //  backwards and make a newer database look older.
            int high = (int) Settings.getLong(db, Settings.SCHEMA_VERSION, 0);
            if (m.version() > high)
                Settings.put(db, Settings.SCHEMA_VERSION, Integer.toString(m.version()));
            //  Commit after each step so a failure half way through leaves the
            //  database at a known point rather than an ambiguous one.
            db.commit();
        }

        logger.error("tuxdom: database is now at schema version {}", targetVersion());
    }

    /**
     * Refuse to run when two migrations claim the same number.
     * <br><br>
     * This is the root cause the ledger protects against, and it is a
     * programming error that can be caught before it ever touches a database.
     * Throwing here means a developer sees it on their own machine, at startup,
     * instead of an administrator discovering months later that one of them
     * never ran.
     */
    private static void assertNoDuplicateVersions() throws Exception {
        Set<Integer> seen = new HashSet<>();
        for (Migration m : MigrationRegistry.all()) {
            if (!seen.add(m.version()))
                throw new Exception("Two schema migrations are both numbered " + m.version()
                    + " (the second is \"" + m.description() + "\").  Migration numbers must be"
                    + " unique: with two of them, only one can ever run and the other is skipped"
                    + " in silence.");
        }
    }

    /** Create the ledger if it is not there.  Not itself a numbered migration. */
    private static void ensureLedger(Connection db) throws Exception {
        //  Bootstrapped directly rather than as migration N, because the thing
        //  that decides whether migration N has run is this table.
        db.execute("CREATE TABLE IF NOT EXISTS schema_migration ("
                 + "  version     integer      NOT NULL PRIMARY KEY,"
                 + "  description varchar(300),"
                 + "  applied     timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP)");
        db.commit();
    }

    /**
     * Record the versions an existing database must already have.
     * <br><br>
     * A database upgraded from a release that kept only the high-water mark has
     * no ledger. Everything at or below that mark is assumed applied, which is
     * the only safe reading: replaying those migrations against tables that
     * already have the changes would be worse than trusting the number that was
     * true when it was written.
     * <br><br>
     * The descriptions are left null, so the mismatch check above cannot raise
     * a false alarm about migrations nobody recorded a description for.
     */
    private static void backfillFromHighWaterMark(Connection db, int highWater) throws Exception {
        Record any = db.fetchOne("select version from schema_migration");
        if (any != null)
            return;

        int n = 0;
        for (Migration m : MigrationRegistry.all()) {
            if (m.version() > highWater)
                continue;
            Record r = db.newRecord("schema_migration");
            r.set("version", m.version());
            r.set("description", null);
            r.addRecord();
            n++;
        }
        db.commit();
        if (n > 0)
            logger.warn("recorded {} migration(s) as already applied, inferred from schema_version {}"
                      + " -- this database predates the per-migration ledger", n, highWater);
    }

    /**
     * Fill in the descriptions of migrations recorded without one.
     * <br><br>
     * Rows backfilled from the old high-water mark say only that <i>some</i>
     * migration with that number ran. That is enough to avoid replaying it, but
     * not enough to notice later if the number is reused -- and "cannot notice"
     * is the state this whole ledger exists to leave behind.
     * <br><br>
     * So the first run adopts the description the current build gives each of
     * those numbers, turning an unknown into a recorded baseline. From then on a
     * number that comes back attached to a different migration is visible, and
     * is reported.
     * <br><br>
     * Adoption assumes the code that is running now is the code that applied
     * them, which for an in-place upgrade is true. It is the only assumption
     * available, and it fails safe: the worst case is that a description is
     * recorded slightly wrong, which costs a spurious warning rather than a
     * missing migration.
     */
    private static void adoptMissingDescriptions(Connection db) throws Exception {
        int adopted = 0;
        for (Migration m : MigrationRegistry.all()) {
            Record r = db.fetchOne("select version, description from schema_migration"
                                 + " where version = ?", m.version());
            if (r == null || r.getString("description") != null)
                continue;
            db.execute("update schema_migration set description = ? where version = ?",
                       m.description(), m.version());
            adopted++;
        }
        if (adopted > 0) {
            db.commit();
            logger.warn("recorded what {} previously-applied migration(s) were, so that a number"
                      + " reused later is noticed rather than silently skipped", adopted);
        }
    }

    private static Map<Integer, String> appliedVersions(Connection db) throws Exception {
        Map<Integer, String> out = new HashMap<>();
        for (Record r : db.fetchAll("select version, description from schema_migration"))
            out.put(r.getInt("version"), r.getString("description"));
        return out;
    }

    private static void recordApplied(Connection db, Migration m) throws Exception {
        Record r = db.newRecord("schema_migration");
        r.set("version", m.version());
        r.set("description", m.description());
        r.addRecord();
    }
}
