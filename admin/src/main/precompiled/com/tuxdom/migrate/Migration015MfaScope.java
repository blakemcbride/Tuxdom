package com.tuxdom.migrate;

import org.kissweb.database.Connection;

/**
 * Who a second factor is required of, beyond "everyone" or "administrators".
 * <br><br>
 * Version 2 plan section 4 asks the administrator for four choices:
 * <pre>
 *     Require MFA for:
 *         [ ] Everyone
 *         [x] Administrators
 *         [ ] Remote application login
 *         [ ] Selected groups
 * </pre>
 * Only the first two were built. This adds the other two.
 * <br><br>
 * <b>Selected groups</b> gets a table rather than a comma-separated setting
 * value, because the thing being named is a row in another table: a list of ids
 * in a string cannot have a foreign key, so a deleted group leaves a number
 * behind that still reads as a requirement and can never be matched. That is the
 * same shape as the orphaned access rules found during the acceptance run.
 * <br><br>
 * <b>Remote application login</b> is a plain setting, because it names no other
 * row -- it is a property of the sign-in route, not of any group or person.
 */
public class Migration015MfaScope implements Migration {

    @Override
    public int version() {
        return 15;
    }

    @Override
    public String description() {
        return "MFA required for selected groups and for remote application login";
    }

    @Override
    public void apply(Connection db) throws Exception {
        //  ON DELETE CASCADE: deleting a group removes its requirement with it.
        //  The alternative -- a row pointing at a group that no longer exists --
        //  is a policy nobody can read and nothing can satisfy.
        db.execute("CREATE TABLE IF NOT EXISTS mfa_required_group ("
                 + "  group_id integer NOT NULL PRIMARY KEY"
                 + "    REFERENCES sd_group(group_id) ON DELETE CASCADE,"
                 + "  added    timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP)");

        //  Default false, and stated rather than left absent: an absent setting
        //  and a setting that is off read the same to the code but not to a
        //  person looking at the table for what the policy is.
        db.execute("INSERT INTO system_setting (setting_key, setting_value)"
                 + " SELECT 'mfa_require_sso', 'false'"
                 + " WHERE NOT EXISTS (SELECT 1 FROM system_setting WHERE setting_key = 'mfa_require_sso')");
    }
}
