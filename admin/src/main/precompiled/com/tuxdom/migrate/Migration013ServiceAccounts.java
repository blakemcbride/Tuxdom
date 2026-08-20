package com.tuxdom.migrate;

import org.kissweb.database.Connection;

/**
 * Schema version 13 -- service accounts and scoped API credentials.
 * <br><br>
 * Version 2 plan sections 31 and 32.
 * <br><br>
 * <b>Service accounts are NOT rows in the user table, and that is the whole
 * design.</b> Section 31 requires that they "cannot perform interactive desktop
 * login by default". A boolean on the user table would express that as a rule
 * every code path has to remember: the policy builder, the access-rule
 * evaluator, NSS, PAM, the home-directory creator. Forget it in one of them and
 * a service account becomes a login on every computer in the organization.
 * <br><br>
 * Kept in their own table, service accounts are not part of the POSIX user
 * population at all. They have no uid, no home, no shell, and nothing puts them
 * in a policy document, so there is no code path to forget. The guarantee comes
 * from their absence rather than from a flag.
 * <br><br>
 * <b>The secret is stored as a SHA-256 and never as itself.</b> Section 32 asks
 * that "the stored form should not permit recovery of the original secret".
 * These tokens are 256 bits of {@code SecureRandom}, so unlike a password there
 * is nothing for a slow KDF to protect -- brute force is not on the table, and
 * a fast digest is the right tool. What matters is that the column can be read
 * by an attacker and still yield nothing usable.
 */
public class Migration013ServiceAccounts implements Migration {

    @Override
    public int version() {
        return 13;
    }

    @Override
    public String description() {
        return "add service accounts and scoped API credentials";
    }

    @Override
    public void apply(Connection db) throws Exception {

        db.execute("CREATE TABLE IF NOT EXISTS service_account ("
                 + "  service_account_id serial       NOT NULL PRIMARY KEY,"
                 + "  name               varchar(64)  NOT NULL UNIQUE,"
                 //  Section 31: "have explicit purpose".  NOT NULL, because a
                 //  service account whose reason for existing was never written
                 //  down is one nobody can safely delete two years later.
                 + "  purpose            varchar(300) NOT NULL,"
                 + "  enabled            boolean      NOT NULL DEFAULT true,"
                 + "  expires            date,"
                 + "  created            timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,"
                 + "  created_by         varchar(64))");

        db.execute("CREATE TABLE IF NOT EXISTS api_credential ("
                 + "  api_credential_id  serial       NOT NULL PRIMARY KEY,"
                 + "  service_account_id integer      NOT NULL REFERENCES service_account (service_account_id) ON DELETE CASCADE,"
                 + "  name               varchar(64)  NOT NULL,"
                 //  The SHA-256 of the token, hex.  Indexed, because every API
                 //  request looks a credential up by it.
                 + "  token_hash         varchar(64)  NOT NULL UNIQUE,"
                 //  The first characters of the token, so an administrator can
                 //  tell two credentials apart in a list without the server
                 //  keeping anything that would let it reconstruct either.
                 + "  token_prefix       varchar(16)  NOT NULL,"
                 + "  scopes             varchar(500) NOT NULL,"
                 + "  expires            date,"
                 + "  created            timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,"
                 + "  created_by         varchar(64),"
                 + "  last_used          timestamp,"
                 + "  revoked            timestamp)");

        db.execute("CREATE INDEX IF NOT EXISTS api_credential_hash_idx"
                 + " ON api_credential (token_hash)");
        db.execute("CREATE INDEX IF NOT EXISTS api_credential_account_idx"
                 + " ON api_credential (service_account_id)");
    }
}
