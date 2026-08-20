package com.tuxdom.auth;

import org.kissweb.database.Connection;
import org.kissweb.database.Record;
import org.kissweb.restServer.RequestAuthorizer;
import org.kissweb.restServer.UserData;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * Which service methods an ordinary employee may call.
 * <br><br>
 * <b>The problem this solves.</b> Until now, signing in to the console required
 * an administrator account. That was not a policy decision -- it was load
 * bearing. Fifty of the hundred-odd service methods carry no role check at all,
 * because "you have a session, therefore you are an administrator" was true, so
 * a check would have been redundant. Every one of those methods reads something
 * an employee must not see: the whole user directory, every group, every
 * computer, every access rule, the audit log.
 * <br><br>
 * That made the self-service portal unreachable by the people it was built for.
 * Version 2 plan section 9.2 has employees registering their own SSH keys
 * precisely so an administrator is not in the loop, and section 8 gives them
 * their own password and second factor to manage. None of it could be reached
 * without the one thing it was designed to avoid needing.
 * <br><br>
 * <b>Why an allow-list, and why here.</b> The obvious repair -- drop the
 * administrator requirement and add a role check to the fifty methods missing
 * one -- gets the default exactly backwards. A method that a future author
 * forgets to guard is silently reachable by every employee in the organization,
 * and nothing about the omission looks wrong: no error, no warning, no failing
 * test, just an ordinary-looking method. The mistake and its consequence are
 * separated by however long it takes somebody to notice.
 * <br><br>
 * So the default is refusal. An authenticated non-administrator may call the
 * methods named below and nothing else. A new administrative service is
 * protected the moment it exists, without anybody remembering anything; a new
 * self-service method has to be added here deliberately, which is a line in a
 * diff that a reviewer can see and ask about.
 * <br><br>
 * <b>What this is not.</b> It is not a replacement for the role checks inside
 * administrative services. Those decide which <i>kind</i> of administrator may
 * do what, which this deliberately knows nothing about. This decides only
 * whether somebody who is not an administrator at all may be here, and it runs
 * first.
 */
public class ServiceAccess implements RequestAuthorizer {

    /**
     * Methods any signed-in employee may call, as {@code class/method}.
     * <br><br>
     * Every entry is something that acts on the caller's own account and cannot
     * name anybody else's. That is the test for adding one: if the method takes
     * a user id, or answers a question about the organization rather than about
     * the caller, it does not belong here however harmless it looks.
     */
    private static final Set<String> SELF_SERVICE = new HashSet<>(Arrays.asList(
            //  Signing in, and the second factor that goes with it.  These are
            //  reachable before there is a session at all.
            "services/Mfa.beginLogin",
            "services/Mfa.completeLogin",

            //  Managing one's own second factor.  Mfa.statusForUser and
            //  Mfa.disable are deliberately absent: they name another person.
            "services/Mfa.status",
            "services/Mfa.begin",
            "services/Mfa.confirm",
            "services/Mfa.regenerateRecoveryCodes",
            "services/Mfa.myAuthPolicy",

            //  The portal itself: who am I, my password, my sessions, my
            //  sign-in history.
            "services/Profile.me",
            "services/Profile.changePassword",
            "services/Profile.loginHistory",
            "services/Profile.sessions",
            "services/Profile.revokeSession",

            //  Section 9.2: registering an SSH key is self-service.  "mine" and
            //  "remove" act on the caller's own keys and check that themselves;
            //  "forUser", "revoke" and "setEnabled" are administrator methods
            //  and are not listed.
            "services/SshKeys.mine",
            "services/SshKeys.add",
            "services/SshKeys.remove",

            //  Passkeys, section 5.  Registering one is self-service for the
            //  same reason an SSH key is: it is a public key, and needing an
            //  administrator is what keeps people on passwords.  "forUser" and
            //  "revoke" name somebody else and are absent.
            "services/Passkeys.beginRegister",
            "services/Passkeys.finishRegister",
            "services/Passkeys.mine",
            "services/Passkeys.remove",
            "services/Passkeys.beginLogin",
            "services/Passkeys.finishLogin",

            //  The list of applications this person may open.  It answers only
            //  for the caller and is what makes single sign-on discoverable
            //  rather than something you need a link for.
            //  Where the shared directories they may use actually are.  Answers
            //  only for the caller.
            "services/FileShares.mine",

            "services/Applications.launcher"
    ));

    @Override
    public void authorize(Connection db, UserData userData, String className, String method) throws Exception {
        //  No session: either a method allowed without authentication, which
        //  decides for itself as it always has, or a request the framework has
        //  already refused.  Nothing to add.
        if (userData == null || db == null)
            return;

        Object id = userData.getUserId();
        if (id == null)
            return;

        //  Administrators are unaffected.  Which administrative powers they
        //  actually hold is a separate question, asked by AdminRoles inside the
        //  services themselves.
        Record u = db.fetchOne("select is_admin from sd_user where user_id = ?", id);
        if (u != null && Boolean.TRUE.equals(u.getBoolean("is_admin")))
            return;

        if (SELF_SERVICE.contains(className + "." + method))
            return;

        //  Deliberately plain, and deliberately not a list of what they could
        //  do instead.  An employee who lands here has usually followed a link
        //  or a bookmark meant for somebody else; an attacker learns nothing
        //  from it that they did not already know.
        throw new Exception("That is not something your account can do.");
    }

    /**
     * Is this method one an ordinary employee may call?
     * <br><br>
     * Exposed for the test suite, which asserts the list's shape rather than
     * only its effects -- so that a method added here without being thought
     * about is visible as a change to a list somebody has to read.
     *
     * @param classAndMethod for example {@code "services/Profile.me"}
     * @return true when any signed-in employee may call it
     */
    public static boolean isSelfService(String classAndMethod) {
        return SELF_SERVICE.contains(classAndMethod);
    }
}
