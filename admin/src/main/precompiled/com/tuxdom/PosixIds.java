package com.tuxdom;

import org.kissweb.database.Connection;

/**
 * Allocates POSIX uid and gid values for central users and groups.
 * <br><br>
 * Allocation is strictly monotonic and ids are never reused.  Reuse would let a
 * deleted user's numeric identity be inherited by a new person, who would then
 * silently own every file the old user left behind on every managed computer.
 * The cost of never reusing is that the counter only moves forward, which at
 * ten million ids per range is not a practical limit.
 * <br><br>
 * See IMPLEMENTATION-PLAN.md section 3.1 for why the default base sits at
 * 1879048192.
 */
public class PosixIds {

    private PosixIds() {
    }

    /**
     * Allocate the next unused POSIX uid.
     *
     * @param db the database connection
     * @return the allocated uid
     * @throws Exception if the configured range is exhausted or would run past
     *                   systemd's foreign-uid region
     */
    public static long nextUid(Connection db) throws Exception {
        return next(db, Settings.POSIX_UID_NEXT, Settings.POSIX_UID_BASE, Settings.POSIX_UID_RANGE, "uid");
    }

    /**
     * Allocate the next unused POSIX gid.
     *
     * @param db the database connection
     * @return the allocated gid
     * @throws Exception if the configured range is exhausted or would run past
     *                   systemd's foreign-uid region
     */
    public static long nextGid(Connection db) throws Exception {
        return next(db, Settings.POSIX_GID_NEXT, Settings.POSIX_GID_BASE, Settings.POSIX_GID_RANGE, "gid");
    }

    private static long next(Connection db, String nextKey, String baseKey, String rangeKey, String what) throws Exception {
        long base  = Settings.getLong(db, baseKey, 0);
        long range = Settings.getLong(db, rangeKey, 0);
        long id    = Settings.getLong(db, nextKey, 0);

        if (base == 0 || range == 0)
            throw new Exception("The POSIX " + what + " range is not configured.  Run \"tuxdom init\".");
        if (id < base)
            id = base;
        if (id >= base + range)
            throw new Exception("The POSIX " + what + " range is exhausted (" + base + " through " + (base + range - 1) + ").");
        if (id > Settings.POSIX_ID_CEILING)
            throw new Exception("The POSIX " + what + " range has reached " + Settings.POSIX_ID_CEILING
                                + ", the top of the region systemd leaves unallocated.  Allocation stopped.");

        Settings.put(db, nextKey, Long.toString(id + 1));
        return id;
    }
}
