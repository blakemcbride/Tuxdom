package com.tuxdom.migrate;

import org.kissweb.database.Connection;

/**
 * One forward schema change.
 * <br><br>
 * {@code schema.sql} builds a fresh database; migrations bring an existing one
 * up to the same shape.  Both must be kept in step -- a change made only in
 * {@code schema.sql} works on a new installation and breaks every upgrade,
 * which is the failure that shows up at a customer site rather than in
 * development.
 * <br><br>
 * There is deliberately no {@code down()}.  An automated rollback of a schema
 * change on a live identity database is more dangerous than restoring the
 * backup the upgrade took first (product plan section 21), and offering one
 * invites its use.
 */
public interface Migration {

    /**
     * The schema version this migration produces.  Versions are applied in
     * ascending order and must be contiguous.
     *
     * @return the resulting version number
     */
    int version();

    /**
     * A short description, recorded in the log and the audit trail.
     *
     * @return what this migration does
     */
    String description();

    /**
     * Apply the change.
     * <br><br>
     * Runs inside the caller's transaction: throwing aborts the whole upgrade
     * and leaves the database at its previous version rather than part-way
     * through.
     *
     * @param db the database connection
     * @throws Exception to abort the upgrade
     */
    void apply(Connection db) throws Exception;
}
