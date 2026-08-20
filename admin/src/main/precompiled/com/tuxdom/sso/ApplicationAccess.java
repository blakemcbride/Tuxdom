package com.tuxdom.sso;

import org.kissweb.database.Connection;
import org.kissweb.database.Record;

import java.util.ArrayList;
import java.util.List;

/**
 * Who may use which application.
 * <br><br>
 * Version 2 plan section 7.1, which is mostly an instruction about what NOT to
 * build: "Application authorization should use the same groups already used for
 * computer access… Avoid creating a second unrelated permission model."
 * <br><br>
 * So this reads the same {@code user_group} membership table that decides who may
 * log in to a computer. An organization that has already decided who is in
 * Accounting has already decided who may use the accounting system, and the
 * alternative -- a parallel model -- means every joiner and leaver has to be
 * remembered twice, which in practice means the second one is remembered less
 * often and drifts into being wrong.
 * <br><br>
 * <b>Access is checked at the authorization endpoint, before a code is
 * issued.</b> Not at the token endpoint and not in the application: by the time
 * a code exists, a browser has been redirected and the user believes they are
 * logged in. Refusing early means the user is told plainly that they do not
 * have access to this application, rather than landing in an application that
 * half-works.
 */
public class ApplicationAccess {

    private ApplicationAccess() {
    }

    /**
     * Whether one user may use one application.
     *
     * @param db            the database connection
     * @param applicationId the application
     * @param userId        the user
     * @return true when access is granted
     * @throws Exception on database error
     */
    public static boolean allowed(Connection db, int applicationId, int userId) throws Exception {
        Record app = db.fetchOne("select enabled from application where application_id = ?", applicationId);
        if (app == null || !app.getBoolean("enabled"))
            return false;

        //  An application with no access rules at all reaches nobody.
        //
        //  The opposite default -- no rules means everyone -- would mean an
        //  administrator who registers an application and is called away has
        //  published it to the whole organization.  Deny-by-default costs one
        //  extra click on the day an application is created and nothing
        //  afterwards.
        for (Record r : db.fetchAll("select target_type, target_id from application_access"
                                  + " where application_id = ?", applicationId)) {
            String type = r.getString("target_type");
            Integer target = r.getInt("target_id");

            if ("ALL_USERS".equals(type))
                return true;
            if ("USER".equals(type) && target != null && target == userId)
                return true;
            if ("GROUP".equals(type) && target != null) {
                //  A disabled group grants nothing, the same rule access rules
                //  apply to computers.  Disabling a group is how an
                //  administrator suspends everything it confers without
                //  unpicking every rule that mentions it, and an application
                //  that ignored that would quietly keep letting people in.
                Record m = db.fetchOne("select ug.user_id from user_group ug"
                                     + " join sd_group g on g.group_id = ug.group_id"
                                     + " where ug.group_id = ? and ug.user_id = ? and g.enabled = true",
                                       target, userId);
                if (m != null)
                    return true;
            }
        }
        return false;
    }

    /**
     * Every application this user may use, for the launcher.
     *
     * @param db     the database connection
     * @param userId the user
     * @return the applications, by name
     * @throws Exception on database error
     */
    public static List<Record> forUser(Connection db, int userId) throws Exception {
        List<Record> out = new ArrayList<>();
        for (Record a : db.fetchAll("select * from application where enabled = true order by name")) {
            if (allowed(db, a.getInt("application_id"), userId))
                out.add(a);
        }
        return out;
    }

    /**
     * The group names an application's users belong to, for the token's claims.
     * <br><br>
     * Plan phase 3 lists "group/claim mapping". This sends the user's group
     * names, which is what an application actually wants: it can then say
     * "editors may publish" using the same group an administrator manages here,
     * rather than maintaining its own copy of the organization chart.
     *
     * @param db     the database connection
     * @param userId the user
     * @return the group names
     * @throws Exception on database error
     */
    public static List<String> groupNames(Connection db, int userId) throws Exception {
        List<String> out = new ArrayList<>();
        for (Record g : db.fetchAll("select g.name from sd_group g"
                                  + " join user_group ug on ug.group_id = g.group_id"
                                  + " where ug.user_id = ? and g.enabled = true"
                                  + " order by g.name", userId))
            out.add(g.getString("name"));
        return out;
    }
}
