package com.tuxdom.migrate;

import org.kissweb.database.Connection;

/**
 * Passkeys, and the authentication policy that can prefer or require them.
 * <br><br>
 * Version 2 plan section 5. The user-facing concept is "sign in with a
 * passkey"; everything WebAuthn calls a credential, an assertion or an
 * attestation stays out of sight, including in these column names where it
 * reasonably can.
 * <br><br>
 * <b>What is stored.</b> A passkey's public half, the credential id the browser
 * gives back, and a signature counter. Nothing here is secret -- the private key
 * never leaves the authenticator, which is the entire point of the mechanism and
 * the reason a stolen database cannot be used to sign in as anybody.
 * <br><br>
 * <b>The counter is not decoration.</b> Authenticators that implement it
 * increment it on every assertion; a counter that goes backwards means two
 * things are answering for one credential, which is what a cloned authenticator
 * looks like. Storing it is what makes that detectable later.
 */
public class Migration016Passkeys implements Migration {

    @Override
    public int version() {
        return 16;
    }

    @Override
    public String description() {
        return "passkeys, and per-group authentication policy";
    }

    @Override
    public void apply(Connection db) throws Exception {
        db.execute("CREATE TABLE IF NOT EXISTS passkey ("
                 + "  passkey_id     serial       PRIMARY KEY,"
                 + "  user_id        integer      NOT NULL"
                 + "    REFERENCES sd_user(user_id) ON DELETE CASCADE,"
                 //  The credential id, base64url as the browser reports it.
                 //  Unique across the server: two accounts must never claim the
                 //  same credential, or an assertion could not say whose it is.
                 + "  credential_id  varchar(512) NOT NULL UNIQUE,"
                 //  The COSE public key, base64.  Kept in its original encoding
                 //  rather than re-encoded, so what is verified is exactly what
                 //  the authenticator produced.
                 + "  public_key     text         NOT NULL,"
                 + "  label          varchar(64),"
                 + "  sign_count     bigint       NOT NULL DEFAULT 0,"
                 + "  created        timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,"
                 + "  last_used      timestamp)");

        db.execute("CREATE INDEX IF NOT EXISTS passkey_user_idx ON passkey(user_id)");

        //  Section 5.1's authentication policy, per group, with the server-wide
        //  default living in system_setting alongside the MFA choices.
        //
        //  A table again rather than a list in a setting, for the reason
        //  Migration015 gives: a group id in a string cannot have a foreign key,
        //  so a deleted group leaves policy nobody can read.
        db.execute("CREATE TABLE IF NOT EXISTS group_auth_policy ("
                 + "  group_id integer     NOT NULL PRIMARY KEY"
                 + "    REFERENCES sd_group(group_id) ON DELETE CASCADE,"
                 //  PASSWORD | PASSWORD_MFA | PASSKEY_PREFERRED | PASSKEY_REQUIRED
                 + "  policy   varchar(24) NOT NULL,"
                 + "  changed  timestamp   NOT NULL DEFAULT CURRENT_TIMESTAMP)");

        db.execute("INSERT INTO system_setting (setting_key, setting_value)"
                 + " SELECT 'authentication_policy', 'PASSWORD'"
                 + " WHERE NOT EXISTS (SELECT 1 FROM system_setting"
                 + "                    WHERE setting_key = 'authentication_policy')");
    }
}
