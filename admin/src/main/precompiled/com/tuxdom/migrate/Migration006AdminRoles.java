package com.tuxdom.migrate;

import org.kissweb.database.Connection;
import org.kissweb.database.Record;

/**
 * Schema version 6 -- predefined administrator roles.
 * <br><br>
 * Version 2 plan section 30. Four roles, fixed: System Administrator, User
 * Administrator, Computer Administrator, Auditor. The section ends "do not
 * create a general permission editor in Version 2 -- predefined roles are
 * easier to understand and safer", so the roles are rows and what each one may
 * do is code, not data. Nobody can compose a role that nobody understands.
 * <br><br>
 * <b>The compatibility rule matters more than the schema.</b> Before this,
 * {@code sd_user.is_admin} was the whole model: one boolean, full control.
 * Introducing roles without care would leave every existing administrator
 * holding a boolean that no longer means anything, and the first person to sign
 * in would find they could do nothing -- including grant themselves the role
 * that would fix it. So every existing administrator becomes a System
 * Administrator here, and behaviour across the upgrade is unchanged. It is the
 * same reasoning as {@code Migration004AccessRules} seeding one permissive rule
 * rather than switching default-deny on silently.
 * <br><br>
 * {@code is_admin} stays, and stays meaningful: it is "may reach the console at
 * all". The role says what they may do once inside.
 */
public class Migration006AdminRoles implements Migration {

    @Override
    public int version() {
        return 6;
    }

    @Override
    public String description() {
        return "add predefined administrator roles, seeded to preserve existing rights";
    }

    @Override
    public void apply(Connection db) throws Exception {

        //  code is the identity used in Java; name is what an administrator
        //  reads.  Renaming a role must never change what it can do.
        db.execute("CREATE TABLE IF NOT EXISTS admin_role ("
                 + "  admin_role_id serial      NOT NULL PRIMARY KEY,"
                 + "  code          varchar(32) NOT NULL UNIQUE,"
                 + "  name          varchar(64) NOT NULL,"
                 + "  description   varchar(300),"
                 + "  CONSTRAINT admin_role_code_chk CHECK (code IN"
                 + "    ('SYSTEM_ADMINISTRATOR','USER_ADMINISTRATOR','COMPUTER_ADMINISTRATOR','AUDITOR')))");

        db.execute("CREATE TABLE IF NOT EXISTS admin_role_assignment ("
                 + "  user_id       integer NOT NULL REFERENCES sd_user (user_id) ON DELETE CASCADE,"
                 + "  admin_role_id integer NOT NULL REFERENCES admin_role (admin_role_id) ON DELETE CASCADE,"
                 + "  PRIMARY KEY (user_id, admin_role_id))");

        seed(db, "SYSTEM_ADMINISTRATOR", "System Administrator",
             "Full control, including server settings and other administrators.");
        seed(db, "USER_ADMINISTRATOR", "User Administrator",
             "Create and disable people, manage groups, reset authentication.  "
           + "Cannot change server settings or other administrators.");
        seed(db, "COMPUTER_ADMINISTRATOR", "Computer Administrator",
             "Enroll computers, manage computer groups and access rules, see machine status.");
        seed(db, "AUDITOR", "Auditor",
             "Read-only: people, computers, access rules and the audit log.");

        //  The compatibility rule.  See the class comment: without this an
        //  upgrade strips every administrator of the rights they had, and there
        //  is nobody left who can put them back.
        Record sys = db.fetchOne("select admin_role_id from admin_role where code = 'SYSTEM_ADMINISTRATOR'");
        Integer sysId = sys.getInt("admin_role_id");
        for (Record u : db.fetchAll("select user_id from sd_user where is_admin = true")) {
            Integer uid = u.getInt("user_id");
            if (db.fetchOne("select user_id from admin_role_assignment where user_id = ?", uid) != null)
                continue;
            Record a = db.newRecord("admin_role_assignment");
            a.set("user_id", uid);
            a.set("admin_role_id", sysId);
            a.addRecord();
        }
    }

    private void seed(Connection db, String code, String name, String description) throws Exception {
        if (db.fetchOne("select admin_role_id from admin_role where code = ?", code) != null)
            return;
        Record r = db.newRecord("admin_role");
        r.set("code", code);
        r.set("name", name);
        r.set("description", description);
        r.addRecord();
    }
}
