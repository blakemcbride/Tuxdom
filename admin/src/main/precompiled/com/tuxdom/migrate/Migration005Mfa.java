package com.tuxdom.migrate;

import org.kissweb.database.Connection;

/**
 * Schema version 5 -- multi-factor authentication.
 * <br><br>
 * Version 2 plan section 4: TOTP authenticator applications and recovery codes,
 * with enrollment done by the user and reset available to an administrator.
 * <br><br>
 * <b>Two decisions are baked into this shape, and both are about lockout.</b>
 * <br><br>
 * First, {@code confirmed} exists. A credential is written when enrollment
 * begins, so the secret is stable while the user photographs a QR code, but it
 * does not count as a second factor until the user has proved a code from it
 * works. Without that column an interrupted enrollment -- a closed tab, a
 * mistyped code, an authenticator that was never actually saved -- would leave
 * an account requiring a factor nobody possesses. That is a self-inflicted
 * lockout of exactly the kind the product's safety rules exist to prevent, and
 * it would arrive silently, at the next login.
 * <br><br>
 * Second, the secret is stored so the server can compute codes, which means it
 * is stored reversibly -- unavoidable for TOTP, and the reason section 4.1 says
 * an administrator may reset a credential but never read one back. Nothing in
 * the console or the API returns this column after enrollment completes.
 * Recovery codes, by contrast, are one-way hashed exactly like passwords,
 * because verifying them needs no more than that.
 */
public class Migration005Mfa implements Migration {

    @Override
    public int version() {
        return 5;
    }

    @Override
    public String description() {
        return "add multi-factor authentication credentials and recovery codes";
    }

    @Override
    public void apply(Connection db) throws Exception {

        //  One row per user.  Supporting several authenticators at once is a
        //  help-desk problem rather than a security gain, and section 4.2 warns
        //  specifically against a complicated recovery process.
        db.execute("CREATE TABLE IF NOT EXISTS mfa_credential ("
                 + "  mfa_credential_id serial      NOT NULL PRIMARY KEY,"
                 + "  user_id           integer     NOT NULL UNIQUE REFERENCES sd_user (user_id) ON DELETE CASCADE,"
                 + "  kind              varchar(16) NOT NULL DEFAULT 'TOTP',"
                 + "  secret            varchar(64) NOT NULL,"
                 + "  confirmed         boolean     NOT NULL DEFAULT false,"
                 //  The last time step accepted for this credential.  A TOTP code
                 //  stays valid for its whole window, so without this the same
                 //  six digits could be replayed by anyone who saw them -- over a
                 //  shoulder, in a log, in a screen share.
                 + "  last_step         bigint,"
                 + "  created           timestamp   NOT NULL DEFAULT CURRENT_TIMESTAMP,"
                 + "  confirmed_at      timestamp,"
                 + "  last_used         timestamp,"
                 + "  CONSTRAINT mfa_credential_kind_chk CHECK (kind IN ('TOTP')))");

        //  Hashed, never retrievable, single use.  used_at is kept rather than
        //  the row deleted so "how many are left" and "when was one used" are
        //  both answerable, and so a used code can never be reissued.
        db.execute("CREATE TABLE IF NOT EXISTS recovery_code ("
                 + "  recovery_code_id serial       NOT NULL PRIMARY KEY,"
                 + "  user_id          integer      NOT NULL REFERENCES sd_user (user_id) ON DELETE CASCADE,"
                 + "  code_hash        varchar(255) NOT NULL,"
                 + "  created          timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,"
                 + "  used_at          timestamp)");

        db.execute("CREATE INDEX IF NOT EXISTS recovery_code_user_idx ON recovery_code (user_id)");
    }
}
