/*
 * tuxdom -- PAM module.
 *
 * Runs as root inside sshd, login, gdm, sudo, and su.  It contains no crypto,
 * no network code, and no caching: it collects the username and password,
 * forwards them to the agent over the root-only socket, and returns the
 * verdict.  Everything that could be got subtly wrong lives in the agent, where
 * it is in one process that can be reviewed and tested, rather than in a
 * library loaded into every authenticating program on the machine.
 *
 * pam_unix runs before this module in every stack, so local accounts -- and in
 * particular the emergency administrator -- never depend on this code to log
 * in.  See IMPLEMENTATION-PLAN.md sections 8 and 9.
 */

#include "../common/tux_proto.h"

#include <security/pam_modules.h>
#include <security/pam_ext.h>
#include <string.h>
#include <syslog.h>

#define UNUSED(x) (void)(x)

/*
 * Ask the agent a question that needs only a username.
 */
static int ask_about_user(pam_handle_t *pamh, uint16_t opcode, const char *user)
{
    unsigned char req[TUX_MAX_NAME + 1];
    unsigned char reply[256];
    tux_wbuf w;
    size_t reply_len = 0;

    tux_wbuf_init(&w, req, sizeof(req));
    tux_put_str(&w, user);
    if (w.overflow)
        return TUX_ST_ERROR;

    return tux_call(TUX_PAM_SOCKET, opcode, req, w.len, reply, sizeof(reply), &reply_len);
}

/*
 * Authenticate.
 *
 * PAM_AUTHINFO_UNAVAIL is returned -- never PAM_SUCCESS -- when the agent
 * cannot be reached.  Failing closed here is what makes a dead agent produce a
 * refused central login rather than an unauthenticated one.
 */
int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    const char *user = NULL;
    const char *password = NULL;
    unsigned char req[TUX_MAX_NAME + TUX_MAX_PASSWORD + 2];
    unsigned char reply[256];
    tux_wbuf w;
    size_t reply_len = 0;
    int rc, st;

    UNUSED(flags); UNUSED(argc); UNUSED(argv);

    rc = pam_get_user(pamh, &user, NULL);
    if (rc != PAM_SUCCESS || user == NULL || *user == '\0')
        return PAM_USER_UNKNOWN;
    if (strlen(user) >= TUX_MAX_NAME)
        return PAM_USER_UNKNOWN;

    /* use_first_pass: the password pam_unix already collected.  Prompting again
     * here would ask a central user for their password twice on every login. */
    rc = pam_get_authtok(pamh, PAM_AUTHTOK, &password, NULL);
    if (rc != PAM_SUCCESS || password == NULL)
        return PAM_AUTHINFO_UNAVAIL;
    if (strlen(password) >= TUX_MAX_PASSWORD)
        return PAM_AUTH_ERR;

    tux_wbuf_init(&w, req, sizeof(req));
    tux_put_str(&w, user);
    tux_put_str(&w, password);
    if (w.overflow)
        return PAM_AUTH_ERR;

    st = tux_call(TUX_PAM_SOCKET, TUX_OP_AUTHENTICATE, req, w.len, reply, sizeof(reply), &reply_len);

    /* Wipe the copy of the password this module made.  The PAM-owned copy is
     * the framework's to manage; this one is ours. */
    memset(req, 0, sizeof(req));

    switch (st) {
    case TUX_ST_OK:
        return PAM_SUCCESS;
    case TUX_ST_DENIED:
        return PAM_AUTH_ERR;
    case TUX_ST_NOTFOUND:
        return PAM_USER_UNKNOWN;
    default:
        pam_syslog(pamh, LOG_WARNING,
                   "cannot reach the tuxdom agent; central logins are unavailable "
                   "on this computer until it is running (systemctl status tuxdom-agent)");
        return PAM_AUTHINFO_UNAVAIL;
    }
}

/*
 * Account management -- this is where login authorization is enforced.
 *
 * Authentication proves who someone is; this decides whether that person may
 * log into this particular computer.  Keeping them separate is what lets an
 * administrator allow Accounting onto Accounting machines and deny them on
 * Developer machines without touching anyone's password.
 */
int pam_sm_acct_mgmt(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    const char *user = NULL;
    int rc, st;

    UNUSED(flags); UNUSED(argc); UNUSED(argv);

    rc = pam_get_user(pamh, &user, NULL);
    if (rc != PAM_SUCCESS || user == NULL || *user == '\0')
        return PAM_USER_UNKNOWN;

    st = ask_about_user(pamh, TUX_OP_ACCOUNT, user);
    switch (st) {
    case TUX_ST_OK:
        return PAM_SUCCESS;
    case TUX_ST_DENIED:
        pam_syslog(pamh, LOG_NOTICE, "user %s is not permitted to log into this computer", user);
        return PAM_PERM_DENIED;
    case TUX_ST_NOTFOUND:
        /* Not one of ours.  user_unknown is mapped to ignore in the stack, so
         * a local account passes straight through to pam_unix's verdict. */
        return PAM_USER_UNKNOWN;
    default:
        return PAM_AUTHINFO_UNAVAIL;
    }
}

/*
 * Session open -- asks the agent to create the home directory.
 *
 * The agent does the work rather than this module.  Creating a directory as
 * root, with the right ownership, mode, skeleton contents, and SELinux label,
 * is exactly the kind of privileged filesystem operation that should exist once
 * in an auditable place instead of inside a library loaded by every login
 * program.
 */
int pam_sm_open_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    const char *user = NULL;
    int rc, st;

    UNUSED(flags); UNUSED(argc); UNUSED(argv);

    rc = pam_get_user(pamh, &user, NULL);
    if (rc != PAM_SUCCESS || user == NULL || *user == '\0')
        return PAM_SUCCESS;   /* nothing to do; not our business to fail the session */

    st = ask_about_user(pamh, TUX_OP_OPEN_SESSION, user);
    if (st == TUX_ST_ERROR) {
        pam_syslog(pamh, LOG_ERR,
                   "could not prepare the home directory for %s; the user can log in "
                   "but may have no writable home directory", user);
    }
    /* A session module that fails here would deny a login to someone who has
     * already authenticated and is authorized.  A missing home directory is a
     * problem; a refused login is a worse one. */
    return PAM_SUCCESS;
}

int pam_sm_close_session(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    UNUSED(pamh); UNUSED(flags); UNUSED(argc); UNUSED(argv);
    return PAM_SUCCESS;
}

int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    UNUSED(pamh); UNUSED(flags); UNUSED(argc); UNUSED(argv);
    return PAM_SUCCESS;
}

/*
 * Password change is a Version 2 concern.  Returning PAM_AUTHTOK_ERR rather
 * than PAM_SUCCESS matters: claiming success would let passwd(1) report that a
 * central user's password was changed when nothing happened.
 */
int pam_sm_chauthtok(pam_handle_t *pamh, int flags, int argc, const char **argv)
{
    UNUSED(flags); UNUSED(argc); UNUSED(argv);
    pam_syslog(pamh, LOG_NOTICE,
               "central passwords are changed in the administration console, not with passwd");
    return PAM_AUTHTOK_ERR;
}
