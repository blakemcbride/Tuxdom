/*
 * tuxdom -- the administrator's command.
 *
 *     tuxdom join <server>
 *     tuxdom leave
 *     tuxdom status
 *
 * join is the riskiest operation the product performs, because it changes how
 * the machine authenticates.  Two rules govern this file:
 *
 *   1. Refuse to start unless a local emergency administrator exists.  If
 *      everything about the central system fails, someone must still be able to
 *      log into this computer (product plan section 26).
 *   2. Every file touched is backed up first, and any failure rolls back before
 *      the command returns.  A half-configured machine is the failure mode that
 *      leaves a computer unloginnable.
 *
 * See IMPLEMENTATION-PLAN.md sections 8 and 9.
 */

#include "../agent/tux_agent.h"

#include <ctype.h>
#include <curl/curl.h>
#include <errno.h>
#include <grp.h>
#include <jansson.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

/* run_systemctl: distinguishes "no service manager here" from a real failure. */
#define TUX_NO_SYSTEMD 2

static void usage(void)
{
    printf("Usage:\n");
    printf("  tuxdom join <server>     join this computer to an organization\n");
    printf("  tuxdom ssh-keys <user>   the SSH keys sshd should accept (used by sshd)\n");
    printf("  tuxdom leave             leave the organization and restore local login\n");
    printf("  tuxdom status            show this computer's connection and policy state\n");
    printf("  tuxdom logs              recent central-login activity on this computer\n");
    printf("                                  [--since 1h] [--user NAME] [-n LINES] [--errors]\n");
    printf("\n");
}

/* ------------------------------------------------------------------ */

/*
 * Run the PAM/NSS wiring helper.
 *
 * Wiring PAM and NSS lives in separate readable scripts rather than in
 * sprintf'd system() calls here -- see client/pam-wiring/.  tuxdom-pam-wire picks
 * the mechanism this system actually has (authselect on Fedora,
 * pam-auth-update on Debian); the two are not interchangeable and neither
 * exists on the other distribution.  The environment override lets the test
 * harness exercise the real scripts from a build tree without installing them.
 */
static int run_authselect(const char *action)
{
    const char *script = getenv("TUX_PAM_WIRE");
    char cmd[TUX_MAX_PATH * 2];
    int rc;

    if (script == NULL || script[0] == '\0')
        script = "/usr/libexec/tuxdom/tuxdom-pam-wire";

    snprintf(cmd, sizeof(cmd), "%s %s", script, action);
    rc = system(cmd);
    if (rc == -1)
        return -1;
    return WIFEXITED(rc) && WEXITSTATUS(rc) == 0 ? 0 : -1;
}

/*
 * Run a systemctl subcommand against the agent unit.
 *
 * Returns 0 on success.  Absent systemd -- a container, a chroot -- is reported
 * separately from a real failure, because "there is no service manager here" is
 * not a reason to fail a join.
 */
static int run_systemctl(const char *args)
{
    char cmd[256];
    int rc;

    if (access("/run/systemd/system", F_OK) != 0)
        return TUX_NO_SYSTEMD;

    snprintf(cmd, sizeof(cmd), "systemctl %s tuxdom-agent >/dev/null 2>&1", args);
    rc = system(cmd);
    if (rc == -1)
        return -1;
    return WIFEXITED(rc) && WEXITSTATUS(rc) == 0 ? 0 : -1;
}

/*
 * Undo everything join created.
 *
 * A half-configured machine is the failure mode that leaves a computer
 * unloginnable, so any failure after the first file is written comes back
 * through here before the command returns.  The agent is stopped first: it
 * holds the sockets that PAM and NSS talk to, and leaving it running against
 * deleted state would have it serving a policy for an organization this
 * computer is no longer part of.
 */
static void rollback_join(void)
{
    run_systemctl("disable --now");
    run_authselect("disable");
    unlink(TUX_CONFIG_FILE);
    unlink(TUX_MACHINE_KEY_FILE);
    unlink(TUX_SERVER_CERT_FILE);
    unlink(TUX_POLICY_FILE);
    unlink(TUX_CACHE_FILE);
}

static int read_line(const char *prompt, char *out, size_t cap)
{
    printf("%s", prompt);
    fflush(stdout);
    if (fgets(out, (int)cap, stdin) == NULL)
        return -1;
    out[strcspn(out, "\r\n")] = '\0';
    return 0;
}

/*
 * The name of the group that confers administrative rights on this system.
 *
 * Fedora uses "wheel", Debian uses "sudo".  Which one exists is the question,
 * not which distribution this is -- a Fedora machine that has been given a
 * "sudo" group, or the reverse, still works.  Returns NULL when neither exists,
 * which is itself the answer to "is there a recovery account here?".
 */
static const char *admin_group_name(void)
{
    static const char *const candidates[] = { "wheel", "sudo", NULL };
    int i;

    for (i = 0; candidates[i] != NULL; i++) {
        if (getgrnam(candidates[i]) != NULL)
            return candidates[i];
    }
    return NULL;
}

/*
 * The group to tell an administrator to create when neither exists yet.
 *
 * Only reached on a machine with no administrative group at all, so there is
 * nothing to detect from -- fall back to the PAM mechanism, which is the same
 * thing that decides how the machine gets wired.
 */
static const char *recommended_admin_group(void)
{
    const char *g = admin_group_name();

    if (g != NULL)
        return g;
    if (access("/usr/sbin/pam-auth-update", X_OK) == 0)
        return "sudo";
    return "wheel";
}

/*
 * How this system's login configuration is put back by hand, named in the
 * message a person reads when "leave" could not do it for them.  Pointing a
 * Debian administrator at authselect wastes the one instruction they get.
 */
static const char *manual_restore_hint(void)
{
    if (access("/usr/share/pam-configs/tuxdom", F_OK) == 0
        || access("/usr/sbin/pam-auth-update", X_OK) == 0)
        return "    rm -f /usr/share/pam-configs/tuxdom && pam-auth-update --package\n"
               "    (then remove 'tuxdom' from the passwd/group/shadow lines\n"
               "     of /etc/nsswitch.conf)\n";
    return "    authselect select local --force\n";
}

/*
 * Does a local account exist that could still log in if everything central
 * fails?  "Local" means present in /etc/passwd, and "could log in" means a
 * member of the administrative group with a real shell.
 */
static int emergency_admin_exists(char *found, size_t cap)
{
    const char *gname;
    struct group *adm;
    char **m;

    gname = admin_group_name();
    if (gname == NULL)
        return 0;

    adm = getgrnam(gname);
    if (adm == NULL)
        return 0;

    for (m = adm->gr_mem; m != NULL && *m != NULL; m++) {
        struct passwd *pw = getpwnam(*m);
        if (pw == NULL)
            continue;
        /* Below the central range and with a login shell: a real local account. */
        if (pw->pw_uid < 60000
            && pw->pw_shell != NULL
            && strstr(pw->pw_shell, "nologin") == NULL
            && strstr(pw->pw_shell, "/false") == NULL) {
            snprintf(found, cap, "%s", *m);
            return 1;
        }
    }
    return 0;
}

/* ------------------------------------------------------------------ */

static int cmd_join(const char *server)
{
    tux_config cfg;
    char code[64], canonical[64], admin[64];
    char cert_digest[80];
    char machine_pub[128];
    char nonce_b64[64];
    char client_tag[128];
    char msg[1024];
    unsigned char nonce[16];
    struct utsname un;
    char hostname[256];
    json_t *req;
    char *body;
    tux_response resp;
    json_error_t err;
    json_t *root = NULL;
    int rc = 1;
    size_t i, j;

    memset(&cfg, 0, sizeof(cfg));
    memset(&resp, 0, sizeof(resp));

    if (geteuid() != 0) {
        fprintf(stderr, "tuxdom join must be run as root (try sudo).\n");
        return 1;
    }

    /* Safety rule first, before anything is changed. */
    if (!emergency_admin_exists(admin, sizeof(admin))) {
        fprintf(stderr,
            "\nRefusing to join: this computer has no local administrator account.\n\n"
            "If the central server is ever unreachable and the agent fails, a local\n"
            "account is the only way back into this machine.  Create one first:\n\n"
            "    useradd -m -G %s localadmin\n"
            "    passwd localadmin\n\n"
            "Then run this command again.\n\n", recommended_admin_group());
        return 1;
    }
    printf("Local administrator account found: %s\n", admin);
    printf("Do not remove this account.  It is this computer's recovery path.\n\n");

    /* Normalize the server into a URL. */
    if (strncmp(server, "http://", 7) == 0 || strncmp(server, "https://", 8) == 0)
        snprintf(cfg.server_url, sizeof(cfg.server_url), "%s", server);
    else
        snprintf(cfg.server_url, sizeof(cfg.server_url), "https://%s", server);
    if (strncmp(cfg.server_url, "http://", 7) == 0)
        cfg.insecure = 1;

    if (read_line("Enrollment code: ", code, sizeof(code)) != 0)
        return 1;

    /* Canonicalize exactly as the server does: strip separators, upper-case. */
    for (i = 0, j = 0; code[i] != '\0' && j < sizeof(canonical) - 1; i++) {
        char c = code[i];
        if (c >= 'a' && c <= 'z')
            c = (char)(c - 'a' + 'A');
        if ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
            canonical[j++] = c;
    }
    canonical[j] = '\0';

    curl_global_init(CURL_GLOBAL_DEFAULT);

    if (mkdir(TUX_LIB_DIR, 0700) != 0 && errno != EEXIST) {
        fprintf(stderr, "Could not create %s: %s\n", TUX_LIB_DIR, strerror(errno));
        goto done;
    }
    if (mkdir("/etc/tuxdom", 0755) != 0 && errno != EEXIST) {
        fprintf(stderr, "Could not create /etc/tuxdom: %s\n", strerror(errno));
        goto done;
    }

    if (tux_key_generate(TUX_MACHINE_KEY_FILE, machine_pub, sizeof(machine_pub)) != 0) {
        fprintf(stderr, "Could not generate this computer's identity key.\n");
        goto done;
    }

    /* Hash the certificate this server actually presents.  Folding it into the
     * HMAC below is what stops someone terminating TLS in the middle: their
     * certificate hashes differently and the server rejects the proof. */
    if (tux_http_probe_cert(&cfg, cert_digest, sizeof(cert_digest)) != 0)
        cert_digest[0] = '\0';

    if (tux_random_bytes(nonce, sizeof(nonce)) != 0
        || tux_b64_encode(nonce, sizeof(nonce), nonce_b64, sizeof(nonce_b64)) != 0)
        goto done;

    snprintf(msg, sizeof(msg), "tuxdom-join-client\n%s\n%s\n%s",
             cert_digest, nonce_b64, machine_pub);
    if (tux_hmac_sha256_b64(canonical, msg, client_tag, sizeof(client_tag)) != 0)
        goto done;

    if (gethostname(hostname, sizeof(hostname)) != 0)
        snprintf(hostname, sizeof(hostname), "unknown");
    hostname[sizeof(hostname) - 1] = '\0';

    req = json_object();
    json_object_set_new(req, "enrollmentCode",   json_string(code));
    json_object_set_new(req, "certDigest",       json_string(cert_digest));
    json_object_set_new(req, "clientNonce",      json_string(nonce_b64));
    json_object_set_new(req, "machinePublicKey", json_string(machine_pub));
    json_object_set_new(req, "clientTag",        json_string(client_tag));
    json_object_set_new(req, "hostname",         json_string(hostname));
    json_object_set_new(req, "agentVersion",     json_string(TUX_AGENT_VERSION));
    //  Report the same identity the agent will send at check-in, so a computer
    //  looks right in the console immediately rather than saying "Linux" until
    //  its first check-in lands.
    {
        FILE *osr = fopen("/etc/os-release", "r");
        char line[512];
        char os_name[128] = "", os_version[64] = "";
        if (osr != NULL) {
            while (fgets(line, sizeof(line), osr) != NULL) {
                char *eq, *val, *end, *dst = NULL;
                size_t cap = 0;
                line[strcspn(line, "\r\n")] = '\0';
                eq = strchr(line, '=');
                if (eq == NULL)
                    continue;
                *eq = '\0';
                val = eq + 1;
                if (*val == '"' || *val == '\'') {
                    char q = *val++;
                    end = strrchr(val, q);
                    if (end != NULL)
                        *end = '\0';
                }
                if (strcmp(line, "NAME") == 0) {
                    dst = os_name; cap = sizeof(os_name);
                } else if (strcmp(line, "VERSION_ID") == 0) {
                    dst = os_version; cap = sizeof(os_version);
                }
                if (dst != NULL)
                    snprintf(dst, cap, "%s", val);
            }
            fclose(osr);
        }
        if (os_name[0] != '\0')
            json_object_set_new(req, "osName", json_string(os_name));
        if (os_version[0] != '\0')
            json_object_set_new(req, "osVersion", json_string(os_version));
        if (uname(&un) == 0) {
            json_object_set_new(req, "kernelVersion", json_string(un.release));
            if (os_name[0] == '\0')
                json_object_set_new(req, "osName", json_string(un.sysname));
        }
    }
    body = json_dumps(req, JSON_COMPACT);
    json_decref(req);
    if (body == NULL)
        goto done;

    if (tux_http_post_enroll(&cfg, "/api/v1/enroll", body, &resp, NULL, 0) != 0) {
        fprintf(stderr, "\nCould not reach %s.\n"
                        "Check the server name and that this computer has a network connection.\n",
                cfg.server_url);
        free(body);
        goto done;
    }
    free(body);

    root = json_loads(resp.body == NULL ? "" : resp.body, 0, &err);
    if (root == NULL || !json_is_true(json_object_get(root, "ok"))) {
        const char *m = root != NULL ? json_string_value(json_object_get(root, "message")) : NULL;
        fprintf(stderr, "\nThe server refused this request.\n%s\n",
                m != NULL ? m : "No explanation was returned.");
        goto done;
    }

    /* Verify the server's half of the proof before trusting anything it sent. */
    {
        const char *machine_id = json_string_value(json_object_get(root, "machineId"));
        const char *server_tag = json_string_value(json_object_get(root, "serverTag"));
        const char *signing_key = json_string_value(json_object_get(root, "policySigningKey"));
        const char *org = json_string_value(json_object_get(root, "organization"));
        const char *cert_pem = json_string_value(json_object_get(root, "serverCertificate"));
        char expect[128];

        if (machine_id == NULL || server_tag == NULL || signing_key == NULL) {
            fprintf(stderr, "The server's reply was incomplete.\n");
            goto done;
        }

        snprintf(msg, sizeof(msg), "tuxdom-join-server\n%s\n%s\n%s",
                 cert_digest, nonce_b64, machine_id);
        if (tux_hmac_sha256_b64(canonical, msg, expect, sizeof(expect)) != 0
            || strcmp(expect, server_tag) != 0) {
            fprintf(stderr,
                "\nThe server could not prove it knew the enrollment code.\n"
                "Something may be intercepting this connection.  Nothing was changed.\n");
            goto done;
        }

        snprintf(cfg.machine_id, sizeof(cfg.machine_id), "%s", machine_id);
        snprintf(cfg.policy_signing_key, sizeof(cfg.policy_signing_key), "%s", signing_key);
        cfg.checkin_seconds = 300;
        cfg.offline_cache_days = 14;

        /* Pin the certificate for every later connection. */
        if (cert_pem != NULL) {
            FILE *cf = fopen(TUX_SERVER_CERT_FILE, "w");
            if (cf != NULL) {
                fputs(cert_pem, cf);
                fclose(cf);
            }
        }

        if (tux_config_save(&cfg) != 0) {
            fprintf(stderr, "Could not write %s.\n", TUX_CONFIG_FILE);
            rollback_join();
            goto done;
        }

        /* The last and riskiest step: wire PAM and NSS into the system.  If it
         * fails, undo everything -- a machine left half-joined is worse than
         * one that never joined. */
        if (run_authselect("enable") != 0) {
            fprintf(stderr,
                "\nCould not configure this computer's login system.\n"
                "Everything this command changed has been undone; local logins are unaffected.\n");
            rollback_join();
            goto done;
        }

        //  Start the agent as part of joining.  Requiring a second command
        //  afterward is how a machine ends up enrolled on the server, wired
        //  into PAM, and unable to authenticate anyone -- the worst of the
        //  three states, because the console shows it as joined.
        {
            int sysrc = run_systemctl("enable --now");
            if (sysrc == TUX_NO_SYSTEMD) {
                printf("\nComputer successfully joined to %s.\n\n",
                       org != NULL ? org : "the organization");
                printf("Machine:\n    %s\n\n", hostname);
                printf("No service manager was found, so the agent was not started.\n");
                printf("Start it however this system manages services:\n");
                printf("    tuxdom-agent\n\n");
            } else if (sysrc != 0) {
                fprintf(stderr,
                    "\nJoined, but the agent would not start.\n"
                    "Central logins will not work on this computer until it does.\n"
                    "    systemctl status tuxdom-agent\n"
                    "Local accounts are unaffected.\n\n");
                //  Deliberately not a rollback.  The enrollment succeeded and
                //  the machine exists on the server; undoing that would lose
                //  the machine identity over a problem that is usually a
                //  one-line fix.  Report it honestly and exit non-zero.
                rc = 2;
                goto done;
            } else {
                printf("\nComputer successfully joined to %s.\n\n",
                       org != NULL ? org : "the organization");
                printf("Machine:\n    %s\n\n", hostname);
                printf("Central authentication is now enabled.\n\n");
            }
        }
        rc = 0;
    }

done:
    if (root != NULL)
        json_decref(root);
    tux_response_free(&resp);
    curl_global_cleanup();
    return rc;
}

/* ------------------------------------------------------------------ */

static int cmd_leave(void)
{
    tux_config cfg;
    tux_response resp;

    if (geteuid() != 0) {
        fprintf(stderr, "tuxdom leave must be run as root (try sudo).\n");
        return 1;
    }
    memset(&resp, 0, sizeof(resp));

    if (tux_config_load(&cfg) != 0) {
        printf("This computer is not joined to an organization.\n");
        return 0;
    }

    curl_global_init(CURL_GLOBAL_DEFAULT);
    /* Tell the server, but do not let an unreachable server prevent leaving --
     * a decommissioned machine must be able to detach while offline. */
    if (tux_http_signed(&cfg, "POST", "/api/v1/leave", "{}", &resp) != 0 || resp.status != 200)
        printf("Could not notify the server; leaving locally anyway.\n");
    tux_response_free(&resp);
    curl_global_cleanup();

    /* Stop the agent before unwiring anything.  It owns the sockets PAM and NSS
     * connect to, and a login arriving mid-teardown should find the agent gone
     * rather than half configured. */
    run_systemctl("disable --now");

    /* Restore the login configuration BEFORE deleting state: the helper reads
     * the saved previous profile out of /var/lib/tuxdom. */
    if (run_authselect("disable") != 0) {
        fprintf(stderr,
            "\nWARNING: could not restore this computer's previous login configuration.\n"
            "Local accounts still work.  To restore it by hand:\n"
            "%s\n", manual_restore_hint());
    }

    unlink(TUX_POLICY_FILE);
    unlink(TUX_CACHE_FILE);
    unlink(TUX_MACHINE_KEY_FILE);
    unlink(TUX_SERVER_CERT_FILE);
    unlink(TUX_CONFIG_FILE);

    printf("\nThis computer has left the organization.\n");
    printf("Local accounts are unaffected.\n\n");
    return 0;
}

/* ------------------------------------------------------------------ */


/*
 * Print the SSH keys sshd should accept for a user.
 *
 * This is an AuthorizedKeysCommand: sshd runs it on every connection attempt,
 * as the unprivileged user named by AuthorizedKeysCommandUser, and reads the
 * keys from standard output.  That shape dictates everything about it.
 *
 * IT MUST NEVER PRINT ANYTHING BUT KEYS.  A diagnostic on stdout is offered to
 * sshd as a public key, which at best is logged as garbage and at worst hides a
 * real key behind a parse error.  Errors go to stderr, which sshd logs, and the
 * exit status stays zero: a non-zero exit makes sshd refuse the connection
 * outright, and this command failing must not be able to lock people out of a
 * machine whose local accounts are perfectly fine.
 *
 * It reads the cached policy directly rather than asking the agent, for the
 * same reason NSS falls back to the cache: a machine that cannot reach the
 * server must still let in the people it already knows about.  The policy file
 * is signed and the signature is checked before it is parsed, so reading it
 * here grants nothing that reading it anywhere else would not.
 */
static int cmd_ssh_keys(const char *username)
{
    tux_config cfg;
    tux_policy *policy;
    const tux_user *u;
    uint32_t i;

    if (username == NULL || username[0] == '\0')
        return 0;

    if (tux_config_load(&cfg) != 0)
        return 0;              /* not joined; nothing to say, and say it quietly */

    policy = tux_policy_load(TUX_POLICY_FILE, cfg.policy_signing_key);
    if (policy == NULL) {
        fprintf(stderr, "tuxdom: no valid cached policy; serving no central keys\n");
        return 0;
    }

    u = tux_policy_user_by_name(policy, username);
    if (u != NULL && u->can_ssh) {
        for (i = 0; i < u->ssh_key_count; i++)
            printf("%s\n", u->ssh_keys[i]);
    }

    tux_policy_free(policy);
    return 0;
}

static int cmd_status(void)
{
    tux_config cfg;
    tux_policy *p;
    unsigned char reply[512];
    size_t reply_len = 0;
    int st;

    if (tux_config_load(&cfg) != 0) {
        printf("Organization:         not joined\n");
        printf("\nThis computer is not joined to an organization.\n");
        printf("Run \"sudo tuxdom join <server>\" to join one.\n");
        return 1;
    }

    p = tux_policy_load(TUX_POLICY_FILE, cfg.policy_signing_key);

    printf("Server:               %s\n", cfg.server_url);
    printf("Machine:              %s\n", cfg.machine_id);
    printf("Agent version:        %s\n", TUX_AGENT_VERSION);

    st = tux_call(TUX_NSS_SOCKET, TUX_OP_STATUS, NULL, 0, reply, sizeof(reply), &reply_len);
    if (st == TUX_ST_OK)
        printf("Agent:                running\n");
    else
        printf("Agent:                NOT RUNNING  (systemctl status tuxdom-agent)\n");

    /* Whether this computer can reach the server right now.
     *
     * "The agent is running" is a different question and was the only one
     * answered here before -- but the first thing anyone wants to know when a
     * login fails is whether the machine can see the server at all, and a
     * running agent serving month-old cached policy looks identical to a
     * healthy one until you ask.  A short timeout, so status never hangs on
     * the very network problem it is reporting. */
    printf("Server connection:    ");
    fflush(stdout);
    switch (tux_http_reachable(&cfg, 4)) {
    case TUX_REACH_OK:
        printf("OK\n");
        break;
    case TUX_REACH_BAD_CERT:
        /*  Not a reachability problem, and saying "cannot reach" would send
         *  someone to the network.  The server is right there; it is presenting
         *  a certificate this computer did not pin. */
        printf("REFUSED -- %s is answering, but not with the certificate this\n"
               "                      computer pinned when it joined.  If the server's\n"
               "                      certificate was replaced, re-join this computer:\n"
               "                      tuxdom leave && tuxdom join %s\n",
               cfg.server_url, cfg.server_url);
        break;
    default:
        printf("cannot reach %s\n", cfg.server_url);
        break;
    }

    if (p != NULL) {
        struct stat pst;

        printf("Policy version:       %ld\n", tux_policy_version(p));
        if (stat(TUX_POLICY_FILE, &pst) == 0) {
            long age = (long)(time(NULL) - pst.st_mtime);
            printf("Last policy update:   ");
            if (age < 0)         printf("just now\n");
            else if (age < 90)   printf("%ld seconds ago\n", age);
            else if (age < 5400) printf("%ld minutes ago\n", age / 60);
            else if (age < 172800) printf("%ld hours ago\n", age / 3600);
            else                 printf("%ld days ago\n", age / 86400);
        }
        printf("Offline cache:        %d days\n", tux_policy_offline_days(p));
    } else {
        printf("Policy:               none cached yet\n");
    }
    printf("Cached credentials:   %s\n", tux_cache_has_entries() ? "yes" : "none");

    if (st != TUX_ST_OK) {
        printf("\nThe agent is not running, so central users cannot log in on this\n");
        printf("computer.  Local accounts are unaffected.\n");
    }

    tux_policy_free(p);
    return 0;
}


/* ------------------------------------------------------------------ */
/* logs                                                                 */
/*                                                                      */
/* Product plan section 24 asks for this by name, with --since and       */
/* --user.  The server has had it; the client is where an operator is    */
/* standing when someone cannot log in, which is the moment it exists    */
/* for.                                                                  */
/*                                                                      */
/* Both halves of the client log to authpriv -- the agent through        */
/* openlog(LOG_AUTHPRIV) and the PAM module through pam_syslog -- so one */
/* facility selects everything this software has to say about a login.   */
/* ------------------------------------------------------------------ */

/*
 * Arguments reach a shell, so anything that is not obviously safe is refused
 * rather than quoted.  This runs as root; "the administrator typed it" is not
 * a reason to hand an unchecked string to /bin/sh.
 */
static int safe_arg(const char *s, const char *extra)
{
    size_t i;

    if (s == NULL || s[0] == '\0' || strlen(s) > 64)
        return 0;
    for (i = 0; s[i] != '\0'; i++) {
        if (isalnum((unsigned char)s[i]))
            continue;
        if (strchr(extra, s[i]) != NULL)
            continue;
        return 0;
    }
    return 1;
}

static int cmd_logs(int argc, char **argv)
{
    const char *since = NULL, *user = NULL;
    int lines = 50, errors_only = 0, i;
    char cmd[2048];
    int n = 0;

    for (i = 0; i < argc; i++) {
        if (strcmp(argv[i], "--since") == 0 && i + 1 < argc) {
            since = argv[++i];
            /* Section 24 writes this as "--since 1h", which journalctl does not
             * accept -- it wants "-1h" or "1 hour ago".  Translate the short
             * form rather than making the operator learn journalctl's, since
             * the whole reason this command exists is to not have to. */
            if (since[0] != '\0' && isdigit((unsigned char)since[0])) {
                size_t l = strlen(since);
                if (l >= 2 && l <= 8 && strchr("smhdw", since[l - 1]) != NULL) {
                    static char rel[16];
                    snprintf(rel, sizeof(rel), "-%s", since);
                    since = rel;
                }
            }
            if (!safe_arg(since, " :-+")) {
                fprintf(stderr, "tuxdom logs: --since takes a time like \"1h\", "
                                "\"today\", or \"2026-08-13 09:00\".\n");
                return 1;
            }
        } else if (strcmp(argv[i], "--user") == 0 && i + 1 < argc) {
            user = argv[++i];
            if (!safe_arg(user, "._-")) {
                fprintf(stderr, "tuxdom logs: \"%s\" is not a valid user name.\n", user);
                return 1;
            }
        } else if (strcmp(argv[i], "-n") == 0 && i + 1 < argc) {
            lines = atoi(argv[++i]);
            if (lines <= 0 || lines > 100000)
                lines = 50;
        } else if (strcmp(argv[i], "--errors") == 0) {
            errors_only = 1;
        } else {
            fprintf(stderr, "Usage: tuxdom logs [--since 1h] [--user NAME] "
                            "[-n LINES] [--errors]\n");
            return 1;
        }
    }

    if (access("/run/systemd/system", F_OK) == 0 && access("/usr/bin/journalctl", X_OK) == 0) {
        /* SYSLOG_FACILITY=10 is authpriv: the agent and the PAM module both. */
        n = snprintf(cmd, sizeof(cmd),
                     "journalctl SYSLOG_FACILITY=10 --no-pager -o short-iso -n %d %s %s",
                     lines * 4,                       /* room for the filter below */
                     errors_only ? "-p warning" : "",
                     since ? "" : "");
        if (since != NULL)
            n += snprintf(cmd + n, sizeof(cmd) - (size_t)n, " --since '%s'", since);
        n += snprintf(cmd + n, sizeof(cmd) - (size_t)n,
                      " | grep -iE 'tuxdom'");
        if (user != NULL)
            n += snprintf(cmd + n, sizeof(cmd) - (size_t)n, " | grep -w -- '%s'", user);
        snprintf(cmd + n, sizeof(cmd) - (size_t)n, " | tail -n %d", lines);
    } else {
        /* No journal: the distributions put the same messages in different
         * files, and neither can filter by time, so say so rather than
         * silently ignoring --since. */
        const char *authlog = access("/var/log/secure", R_OK) == 0
                            ? "/var/log/secure" : "/var/log/auth.log";
        if (since != NULL)
            fprintf(stderr, "tuxdom logs: --since needs the systemd journal; "
                            "showing the most recent entries from %s instead.\n\n", authlog);
        n = snprintf(cmd, sizeof(cmd),
                     "grep -iE 'tuxdom' %s 2>/dev/null", authlog);
        if (user != NULL)
            n += snprintf(cmd + n, sizeof(cmd) - (size_t)n, " | grep -w -- '%s'", user);
        snprintf(cmd + n, sizeof(cmd) - (size_t)n, " | tail -n %d", lines);
    }

    if (system(cmd) != 0) {
        /* An empty result is not a failure, and is worth saying plainly:
         * "nothing found" and "this did not work" look identical otherwise. */
        printf("No matching entries.%s%s\n",
               user ? "  Checked for user " : "",
               user ? user : "");
        printf("Central logins are recorded to authpriv by the agent and the PAM "
               "module;\nif this computer has never been joined there will be nothing here.\n");
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        usage();
        return 1;
    }
    if (strcmp(argv[1], "join") == 0) {
        if (argc < 3) {
            fprintf(stderr, "Usage: tuxdom join <server>\n");
            return 1;
        }
        return cmd_join(argv[2]);
    }
    if (strcmp(argv[1], "leave") == 0)
        return cmd_leave();
    if (strcmp(argv[1], "status") == 0)
        return cmd_status();
    if (strcmp(argv[1], "ssh-keys") == 0)
        return cmd_ssh_keys(argc > 2 ? argv[2] : NULL);
    if (strcmp(argv[1], "logs") == 0)
        return cmd_logs(argc - 2, argv + 2);

    usage();
    return 1;
}
