package com.tuxdom.migrate;

import org.kissweb.database.Connection;

/**
 * Schema version 8 -- central SSH public keys, and an SSH permission.
 * <br><br>
 * Version 2 plan section 9. A person registers public keys centrally, existing
 * access rules decide which computers they may reach, and the agent hands the
 * right keys to <code>sshd</code> -- so nobody copies
 * <code>authorized_keys</code> between machines.
 * <br><br>
 * <b>Only public keys are stored, and the column says so.</b> A private key
 * must never reach this server; the service refuses anything that looks like
 * one, because the ordinary way that mistake happens is somebody pasting the
 * wrong file.
 * <br><br>
 * <b>SSH is its own permission, not a consequence of LOGIN.</b> Section 10
 * expands the vocabulary from Login/Sudo to include SSH login, and warns
 * against a generic ACL engine -- so this adds exactly one member to a closed
 * enum. Keeping it separate is what lets section 9.2's requirement work: an
 * administrator can disable all SSH access for a person without touching their
 * ordinary desktop login. Folding SSH into LOGIN would make those two the same
 * decision, and there would be no way back.
 * <br><br>
 * Existing installations are unaffected. No SSH rule exists until somebody
 * creates one, so this grants nothing on upgrade -- which is the right default
 * for a permission that opens a network path to a server.
 */
public class Migration008SshKeys implements Migration {

    @Override
    public int version() {
        return 8;
    }

    @Override
    public String description() {
        return "add central SSH public keys and the SSH access permission";
    }

    @Override
    public void apply(Connection db) throws Exception {

        db.execute("CREATE TABLE IF NOT EXISTS ssh_public_key ("
                 + "  ssh_public_key_id serial       NOT NULL PRIMARY KEY,"
                 + "  user_id           integer      NOT NULL REFERENCES sd_user (user_id) ON DELETE CASCADE,"
                 //  What the person calls it: "Laptop", "YubiKey".  Section 9's
                 //  example is a list of names, because that is how somebody
                 //  decides which key to remove.
                 + "  label             varchar(64)  NOT NULL,"
                 + "  key_type          varchar(32)  NOT NULL,"
                 + "  public_key        text         NOT NULL,"
                 //  SHA256 of the key, the fingerprint ssh-keygen prints, so a
                 //  person can match what they see here against their own machine.
                 + "  fingerprint       varchar(80)  NOT NULL,"
                 + "  created           timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,"
                 + "  last_used         timestamp,"
                 + "  UNIQUE (user_id, fingerprint))");

        db.execute("CREATE INDEX IF NOT EXISTS ssh_public_key_user_idx ON ssh_public_key (user_id)");

        //  One more member of a closed vocabulary.  The check constraint is
        //  rewritten rather than dropped, so the set stays enumerable by
        //  reading the schema.
        db.execute("ALTER TABLE access_rule DROP CONSTRAINT IF EXISTS access_rule_permission_chk");
        db.execute("ALTER TABLE access_rule ADD CONSTRAINT access_rule_permission_chk"
                 + " CHECK (permission IN ('LOGIN','DENY','SUDO','SSH'))");

        //  Section 9.2: disable all SSH for a person without touching their
        //  desktop login.  A per-user switch rather than deleting their keys,
        //  because deleting keys means they have to be re-registered afterwards
        //  and nobody remembers which ones there were.
        db.execute("ALTER TABLE sd_user ADD COLUMN IF NOT EXISTS ssh_enabled boolean NOT NULL DEFAULT true");
    }
}
