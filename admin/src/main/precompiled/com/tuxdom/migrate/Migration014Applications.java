package com.tuxdom.migrate;

import org.kissweb.database.Connection;

/**
 * Schema version 14 -- applications and OpenID Connect single sign-on.
 * <br><br>
 * Version 2 plan sections 6, 7, and 7.1.
 * <br><br>
 * <b>There is no new permission model here.</b> Section 7.1 is explicit --
 * "application authorization should use the same groups already used for
 * computer access… avoid creating a second unrelated permission model" -- so
 * {@code application_access} has the same shape as the access rules that decide
 * who may log in to a computer: a target type and a target id, pointing at the
 * groups an administrator already maintains. An organization that has
 * already decided who is in Accounting has already decided who may use the
 * accounting system.
 * <br><br>
 * <b>The client secret is stored as a hash.</b> Same reasoning as an API
 * credential: it is shown once at registration and never again, because a
 * system that can show you a secret again is a system where the secret can be
 * read by whoever reaches the database.
 * <br><br>
 * <b>Authorization codes are rows, and they are deleted when used.</b> A code
 * is single-use by definition; enforcing that with a delete rather than a flag
 * means a replayed code finds nothing rather than finding a row whose flag some
 * future query forgot to check.
 */
public class Migration014Applications implements Migration {

    @Override
    public int version() {
        return 14;
    }

    @Override
    public String description() {
        return "add applications, application access, and OIDC signing keys";
    }

    @Override
    public void apply(Connection db) throws Exception {

        db.execute("CREATE TABLE IF NOT EXISTS application ("
                 + "  application_id   serial       NOT NULL PRIMARY KEY,"
                 + "  name             varchar(100) NOT NULL UNIQUE,"
                 + "  description      varchar(300),"
                 //  Where a user lands when they launch it from the console.
                 + "  login_url        varchar(500),"
                 + "  client_id        varchar(64)  NOT NULL UNIQUE,"
                 + "  client_secret_hash varchar(64) NOT NULL,"
                 //  Newline-separated exact URIs.  Never patterns: a redirect
                 //  pattern is how an authorization code ends up at an attacker's
                 //  host, and every OAuth deployment that has allowed wildcards
                 //  has regretted it.
                 + "  redirect_uris    varchar(2000) NOT NULL,"
                 + "  enabled          boolean      NOT NULL DEFAULT true,"
                 + "  created          timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,"
                 + "  created_by       varchar(64))");

        db.execute("CREATE TABLE IF NOT EXISTS application_access ("
                 + "  application_access_id serial      NOT NULL PRIMARY KEY,"
                 + "  application_id        integer     NOT NULL REFERENCES application (application_id) ON DELETE CASCADE,"
                 + "  target_type           varchar(16) NOT NULL,"
                 + "  target_id             integer,"
                 + "  CONSTRAINT application_access_target_chk"
                 + "    CHECK (target_type IN ('ALL_USERS','GROUP','USER')))");

        db.execute("CREATE INDEX IF NOT EXISTS application_access_app_idx"
                 + " ON application_access (application_id)");

        //  Short-lived authorization codes.  PKCE challenge stored with the
        //  code so the token request must prove it started the flow.
        db.execute("CREATE TABLE IF NOT EXISTS oidc_code ("
                 + "  code             varchar(64)  NOT NULL PRIMARY KEY,"
                 + "  application_id   integer      NOT NULL REFERENCES application (application_id) ON DELETE CASCADE,"
                 + "  user_id          integer      NOT NULL,"
                 + "  redirect_uri     varchar(500) NOT NULL,"
                 + "  code_challenge   varchar(128) NOT NULL,"
                 + "  scope            varchar(200) NOT NULL,"
                 + "  nonce            varchar(128),"
                 + "  expires          timestamp    NOT NULL)");

        //  The RSA key that signs id_tokens.  One row; kept in the database
        //  rather than a file so that a second server sharing the database
        //  publishes the same JWKS and validates the other's tokens.
        db.execute("CREATE TABLE IF NOT EXISTS oidc_key ("
                 + "  oidc_key_id  serial        NOT NULL PRIMARY KEY,"
                 + "  kid          varchar(64)   NOT NULL UNIQUE,"
                 + "  private_pkcs8 text         NOT NULL,"
                 + "  public_x509   text         NOT NULL,"
                 + "  created      timestamp     NOT NULL DEFAULT CURRENT_TIMESTAMP)");
    }
}
