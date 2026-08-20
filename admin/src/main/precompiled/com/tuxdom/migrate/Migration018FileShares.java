package com.tuxdom.migrate;

import org.kissweb.database.Connection;

/**
 * Shared directories: who offers one, and who may read or write it.
 * <br><br>
 * Two layers, because they answer different questions. The export decides which
 * <i>machines</i> may reach a directory; the permissions decide what each
 * <i>person</i> may do once there. Conflating them is the mistake this design
 * exists to avoid -- a network file protocol cannot express "mary may write and
 * jo may not", and POSIX ACLs cannot express "only these computers".
 * <br><br>
 * With {@code sec=krb5p} the ACLs finally apply to an authenticated identity
 * rather than a uid the client asserted, which is what made Kerberos worth
 * building first.
 */
public class Migration018FileShares implements Migration {

    @Override
    public int version() {
        return 18;
    }

    @Override
    public String description() {
        return "shared directories, their permissions, and where they are mounted";
    }

    @Override
    public void apply(Connection db) throws Exception {
        db.execute("CREATE TABLE IF NOT EXISTS file_share ("
                 + "  file_share_id serial       PRIMARY KEY,"
                 + "  computer_id   integer      NOT NULL REFERENCES computer(computer_id) ON DELETE CASCADE,"
                 //  What it is called on the network, which is deliberately not
                 //  the path: one directory may appear anywhere on any machine.
                 + "  name          varchar(64)  NOT NULL,"
                 + "  local_path    varchar(512) NOT NULL,"
                 + "  enabled       boolean      NOT NULL DEFAULT true,"
                 //  'KRB5P' now.  'SYS' is not offered: it would mean the ACLs
                 //  below are enforced against a uid the client chose.
                 + "  security      varchar(16)  NOT NULL DEFAULT 'KRB5P',"
                 + "  comment       varchar(255),"
                 + "  created       timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,"
                 + "  UNIQUE (computer_id, name))");

        db.execute("CREATE TABLE IF NOT EXISTS file_share_permission ("
                 + "  file_share_permission_id serial      PRIMARY KEY,"
                 + "  file_share_id integer     NOT NULL REFERENCES file_share(file_share_id) ON DELETE CASCADE,"
                 //  'USER' | 'GROUP' | 'EVERYONE'
                 + "  subject_type  varchar(16) NOT NULL,"
                 + "  subject_id    integer,"
                 //  'NONE' | 'READ' | 'WRITE'.  NONE is explicit and wins over
                 //  everything, so "everyone may read, except this contractor"
                 //  can be said without depending on ordering.
                 + "  access        varchar(8)  NOT NULL)");

        db.execute("CREATE TABLE IF NOT EXISTS file_share_mount ("
                 + "  file_share_mount_id serial       PRIMARY KEY,"
                 + "  file_share_id integer      NOT NULL REFERENCES file_share(file_share_id) ON DELETE CASCADE,"
                 + "  computer_id   integer      NOT NULL REFERENCES computer(computer_id) ON DELETE CASCADE,"
                 + "  mount_point   varchar(512) NOT NULL,"
                 + "  read_only     boolean      NOT NULL DEFAULT false,"
                 + "  enabled       boolean      NOT NULL DEFAULT true,"
                 + "  created       timestamp    NOT NULL DEFAULT CURRENT_TIMESTAMP,"
                 + "  UNIQUE (computer_id, mount_point))");

        db.execute("CREATE INDEX IF NOT EXISTS file_share_computer_idx ON file_share(computer_id)");
        db.execute("CREATE INDEX IF NOT EXISTS file_share_mount_computer_idx ON file_share_mount(computer_id)");
    }
}
