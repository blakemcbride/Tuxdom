package com.tuxdom.migrate;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Every schema migration, in one list.
 * <br><br>
 * A migration that is written but not registered here silently never runs, so
 * this file is the single place to look when asking "what shape is the database
 * supposed to be in".
 * <br><br>
 * When adding one: create {@code MigrationNNN}, add it here, and make the same
 * change in {@code schema.sql} so a fresh installation and an upgraded one end
 * up identical.
 */
public class MigrationRegistry {

    private static final List<Migration> MIGRATIONS = Collections.unmodifiableList(Arrays.asList(
        new Migration002UserNotes(),
        new Migration003RemovableComputers(),
        new Migration004AccessRules(),
        new Migration005Mfa(),
        new Migration006AdminRoles(),
        new Migration007Sessions(),
        new Migration008SshKeys(),
        new Migration009Policies(),
        new Migration010Software(),
        new Migration011Inventory(),
        new Migration012AgentUpdates(),
        new Migration013ServiceAccounts(),
        new Migration014Applications(),
        new Migration015MfaScope(),
        new Migration016Passkeys(),
        new Migration017KerberosPending(),
        new Migration018FileShares(),
        new Migration019ClockOffset()
    ));

    private MigrationRegistry() {
    }

    /**
     * All registered migrations.
     *
     * @return the list, in registration order
     */
    public static List<Migration> all() {
        return MIGRATIONS;
    }
}
