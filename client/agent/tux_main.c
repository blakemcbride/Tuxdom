/*
 * tuxdom agent -- daemon.
 *
 * Serves two Unix sockets and periodically checks in with the server.
 *
 * The socket split is the security-relevant part.  nss.sock is world
 * connectable and answers only identity lookups whose answers are equivalent to
 * the contents of /etc/passwd.  pam.sock is 0600 and is the only path that
 * carries a password or returns an access decision.  Every local user can reach
 * the first; only root can reach the second.
 */

#include "tux_agent.h"

#include <curl/curl.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <jansson.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t running = 1;
static tux_config  config;
static tux_policy *policy;

/* ------------------------------------------------------------------ */
/* Reply builders                                                       */
/* ------------------------------------------------------------------ */

static void reply_passwd(tux_wbuf *w, const tux_user *u)
{
    tux_put_u32(w, u->uid);
    tux_put_u32(w, u->gid);
    tux_put_str(w, u->name);
    tux_put_str(w, "x");
    tux_put_str(w, u->gecos);
    tux_put_str(w, u->home);
    tux_put_str(w, u->shell);
}

static void reply_group(tux_wbuf *w, const tux_group *g)
{
    uint32_t i;
    tux_put_u32(w, g->gid);
    tux_put_str(w, g->name);
    tux_put_str(w, "x");
    tux_put_u32(w, g->member_count);
    for (i = 0; i < g->member_count; i++)
        tux_put_str(w, g->members[i]);
}

/* ------------------------------------------------------------------ */
/* Online / offline authentication                                      */
/* ------------------------------------------------------------------ */

static int authenticate(const char *user, const char *password)
{
    json_t *req;
    char *body;
    tux_response resp;
    int result = TUX_ST_UNAVAIL;

    memset(&resp, 0, sizeof(resp));

    req = json_object();
    json_object_set_new(req, "username", json_string(user));
    json_object_set_new(req, "password", json_string(password));
    body = json_dumps(req, JSON_COMPACT);
    json_decref(req);
    if (body == NULL)
        return TUX_ST_ERROR;

    if (tux_http_signed(&config, "POST", "/api/v1/authenticate", body, &resp) == 0 && resp.status == 200) {
        json_error_t err;
        json_t *root = json_loads(resp.body, 0, &err);
        if (root != NULL) {
            result = json_is_true(json_object_get(root, "authenticated")) ? TUX_ST_OK : TUX_ST_DENIED;
            json_decref(root);
        }
        if (result == TUX_ST_OK) {
            /* This is the one moment the agent legitimately holds the
             * plaintext, so it is the only moment it can build the offline
             * verifier.  The server's hash is never sent to a client. */
            tux_cache_put(user, password);
        }
    } else if (resp.status == 403) {
        result = TUX_ST_DENIED;
    }

    /* Scrub the request body -- it contains the password. */
    memset(body, 0, strlen(body));
    free(body);
    tux_response_free(&resp);

    if (result == TUX_ST_UNAVAIL) {
        int days = policy != NULL ? tux_policy_offline_days(policy) : config.offline_cache_days;
        if (tux_cache_verify(user, password, days) == 0) {
            tux_log(LOG_NOTICE, "authenticated %s from the offline cache; the server is unreachable", user);
            return TUX_ST_OK;
        }
        tux_log(LOG_WARNING, "cannot reach the central server and %s has no usable offline credential", user);
    }
    return result;
}

/* ------------------------------------------------------------------ */
/* Socket handling                                                      */
/* ------------------------------------------------------------------ */

static int listen_socket(const char *path, mode_t mode)
{
    struct sockaddr_un addr;
    int fd;

    unlink(path);
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);

    /* umask, then bind, then chmod: bind() applies umask, so setting the mode
     * explicitly afterward is what actually guarantees pam.sock is 0600 rather
     * than whatever the inherited umask allowed. */
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    if (chmod(path, mode) != 0) {
        close(fd);
        unlink(path);
        return -1;
    }
    if (listen(fd, 64) != 0) {
        close(fd);
        unlink(path);
        return -1;
    }
    return fd;
}

static void handle_request(int fd, int privileged)
{
    unsigned char inbuf[TUX_MAX_MSG];
    unsigned char outbuf[TUX_MAX_MSG];
    unsigned char header[6];
    tux_wbuf w;
    tux_rbuf r;
    uint32_t len;
    uint16_t opcode;
    uint16_t status = TUX_ST_NOTFOUND;
    struct timespec deadline;
    ssize_t n;
    size_t got = 0;

    /* Read the frame.  Any malformed length is a closed connection, not an
     * allocation. */
    while (got < 6) {
        n = read(fd, header + got, 6 - got);
        if (n <= 0)
            return;
        got += (size_t)n;
    }
    len = (uint32_t)header[0] | ((uint32_t)header[1] << 8)
        | ((uint32_t)header[2] << 16) | ((uint32_t)header[3] << 24);
    opcode = (uint16_t)(header[4] | (header[5] << 8));
    if (len < 2 || len > TUX_MAX_MSG)
        return;
    len -= 2;

    got = 0;
    while (got < len) {
        n = read(fd, inbuf + got, len - got);
        if (n <= 0)
            return;
        got += (size_t)n;
    }

    tux_rbuf_init(&r, inbuf, len);
    tux_wbuf_init(&w, outbuf, sizeof(outbuf));

    /* Authentication opcodes are refused outright on the unprivileged socket.
     * The socket mode already prevents a non-root process from connecting, but
     * a second check here means a future change to the mode cannot silently
     * expose the authentication interface. */
    if (!privileged && opcode >= TUX_OP_AUTHENTICATE && opcode <= TUX_OP_OPEN_SESSION) {
        status = TUX_ST_DENIED;
        goto respond;
    }

    switch (opcode) {
    case TUX_OP_GETPWNAM: {
        const char *name = tux_get_str(&r);
        const tux_user *u = name != NULL ? tux_policy_user_by_name(policy, name) : NULL;
        if (u != NULL) {
            reply_passwd(&w, u);
            status = TUX_ST_OK;
        }
        break;
    }
    case TUX_OP_GETPWUID: {
        uint32_t uid = tux_get_u32(&r);
        const tux_user *u = tux_policy_user_by_uid(policy, uid);
        if (u != NULL) {
            reply_passwd(&w, u);
            status = TUX_ST_OK;
        }
        break;
    }
    case TUX_OP_GETPWENT: {
        uint32_t idx = tux_get_u32(&r);
        const tux_user *u = tux_policy_user_at(policy, idx);
        if (u != NULL) {
            reply_passwd(&w, u);
            status = TUX_ST_OK;
        }
        break;
    }
    case TUX_OP_GETGRNAM: {
        const char *name = tux_get_str(&r);
        const tux_group *g = name != NULL ? tux_policy_group_by_name(policy, name) : NULL;
        if (g != NULL) {
            reply_group(&w, g);
            status = TUX_ST_OK;
        }
        break;
    }
    case TUX_OP_GETGRGID: {
        uint32_t gid = tux_get_u32(&r);
        const tux_group *g = tux_policy_group_by_gid(policy, gid);
        if (g != NULL) {
            reply_group(&w, g);
            status = TUX_ST_OK;
        }
        break;
    }
    case TUX_OP_GETGRENT: {
        uint32_t idx = tux_get_u32(&r);
        const tux_group *g = tux_policy_group_at(policy, idx);
        if (g != NULL) {
            reply_group(&w, g);
            status = TUX_ST_OK;
        }
        break;
    }
    case TUX_OP_GETSPNAM: {
        const char *name = tux_get_str(&r);
        const tux_user *u = name != NULL ? tux_policy_user_by_name(policy, name) : NULL;
        if (u != NULL) {
            /*  Only the name travels.  The NSS module supplies "*" for the
             *  password field itself -- there is no hash on this machine to
             *  send, and there never should be. */
            tux_put_str(&w, u->name);
            status = TUX_ST_OK;
        }
        break;
    }
    case TUX_OP_INITGROUPS: {
        const char *name = tux_get_str(&r);
        const tux_user *u = name != NULL ? tux_policy_user_by_name(policy, name) : NULL;
        if (u != NULL) {
            uint32_t i;
            tux_put_u32(&w, u->group_count);
            for (i = 0; i < u->group_count; i++)
                tux_put_u32(&w, u->groups[i]);
            status = TUX_ST_OK;
        }
        break;
    }
    case TUX_OP_AUTHENTICATE: {
        const char *name = tux_get_str(&r);
        const char *pass = tux_get_str(&r);
        if (name != NULL && pass != NULL) {
            if (tux_policy_user_by_name(policy, name) == NULL) {
                status = TUX_ST_NOTFOUND;
            } else {
                status = (uint16_t)authenticate(name, pass);
            }
        }
        break;
    }
    case TUX_OP_ACCOUNT: {
        const char *name = tux_get_str(&r);
        const tux_user *u = name != NULL ? tux_policy_user_by_name(policy, name) : NULL;
        if (u == NULL)
            status = TUX_ST_NOTFOUND;
        else
            status = u->can_login ? TUX_ST_OK : TUX_ST_DENIED;
        break;
    }
    case TUX_OP_OPEN_SESSION: {
        const char *name = tux_get_str(&r);
        const tux_user *u = name != NULL ? tux_policy_user_by_name(policy, name) : NULL;
        if (u == NULL)
            status = TUX_ST_NOTFOUND;
        else
            status = tux_home_ensure(u) == 0 ? TUX_ST_OK : TUX_ST_ERROR;
        break;
    }
    case TUX_OP_STATUS: {
        char buf[256];
        snprintf(buf, sizeof(buf), "policyVersion=%ld users=%u",
                 tux_policy_version(policy),
                 policy != NULL ? 1u : 0u);
        tux_put_str(&w, buf);
        status = TUX_ST_OK;
        break;
    }
    default:
        status = TUX_ST_ERROR;
        break;
    }

respond:
    if (w.overflow) {
        status = TUX_ST_ERROR;
        w.len = 0;
    }
    {
        uint32_t total = (uint32_t)(w.len + 2);
        unsigned char out_hdr[6];
        out_hdr[0] = (unsigned char)(total & 0xff);
        out_hdr[1] = (unsigned char)((total >> 8) & 0xff);
        out_hdr[2] = (unsigned char)((total >> 16) & 0xff);
        out_hdr[3] = (unsigned char)((total >> 24) & 0xff);
        out_hdr[4] = (unsigned char)(status & 0xff);
        out_hdr[5] = (unsigned char)((status >> 8) & 0xff);
        if (write(fd, out_hdr, 6) != 6)
            return;
        if (w.len > 0 && write(fd, outbuf, w.len) != (ssize_t)w.len)
            return;
    }
    /* The request buffer may have held a password. */
    memset(inbuf, 0, sizeof(inbuf));
    (void)deadline;
}

/* ------------------------------------------------------------------ */
/* Check-in                                                             */
/* ------------------------------------------------------------------ */

static void refresh_policy(void)
{
    tux_response resp;
    memset(&resp, 0, sizeof(resp));

    if (tux_http_signed(&config, "GET", "/api/v1/policy", NULL, &resp) != 0 || resp.status != 200) {
        if (resp.status == 403)
            tux_log(LOG_ERR, "this computer's access has been revoked by the server");
        tux_response_free(&resp);
        return;
    }

    if (tux_policy_store(TUX_POLICY_FILE, resp.body, config.policy_signing_key) == 0) {
        tux_policy *fresh = tux_policy_load(TUX_POLICY_FILE, config.policy_signing_key);
        if (fresh != NULL) {
            tux_policy *old = policy;
            policy = fresh;
            tux_policy_free(old);
            tux_cache_purge_missing(policy);
            //  Recorded here, on the network path only, and recorded even when
            //  the version went BACKWARDS.
            //
            //  Going backwards is legitimate exactly once: the server's own
            //  database was restored from a backup, so its idea of the current
            //  version is older than what this machine already holds.  That
            //  answer arrives over the channel authenticated by this machine's
            //  own credential, so it is the server's current word and is taken
            //  as such.  A policy that merely turns up on disk carries no such
            //  claim, which is why the startup path treats the same event as
            //  tampering and this one does not.
            //
            //  Refusing a lower version here instead would wedge every laptop
            //  in the organization the first time a server was restored -- the
            //  fleet-wide lockout this product exists to avoid.
            tux_policy_record_version(tux_policy_version(policy));
            tux_log(LOG_INFO, "policy updated to version %ld", tux_policy_version(policy));
            //  Apply the settings the server resolved.  Only after the new
            //  policy is stored and loaded: applying from a document that
            //  failed to verify would be taking configuration from an
            //  unauthenticated source.
            tux_policy_apply_settings(policy);

            //  Software, immediately, because the server just changed it.
            tux_software_apply(policy, 1);
        }
    }

    tux_response_free(&resp);
}

/*
 * Read NAME and VERSION_ID out of /etc/os-release.
 *
 * uname reports "Linux", which tells an administrator nothing they did not
 * already know.  What they need on the Computers screen is "Fedora Linux 44" --
 * the thing that distinguishes one managed machine from another.
 */
static void read_os_release(char *name, size_t name_cap, char *version, size_t version_cap)
{
    FILE *f;
    char line[512];

    name[0] = '\0';
    version[0] = '\0';

    f = fopen("/etc/os-release", "r");
    if (f == NULL)
        return;

    while (fgets(line, sizeof(line), f) != NULL) {
        char *eq, *val, *end;
        char *dst = NULL;
        size_t cap = 0;

        line[strcspn(line, "\r\n")] = '\0';
        eq = strchr(line, '=');
        if (eq == NULL)
            continue;
        *eq = '\0';
        val = eq + 1;

        /* Values may or may not be quoted; both forms are legal. */
        if (*val == '"' || *val == '\'') {
            char q = *val++;
            end = strrchr(val, q);
            if (end != NULL)
                *end = '\0';
        }

        if (strcmp(line, "NAME") == 0) {
            dst = name;
            cap = name_cap;
        } else if (strcmp(line, "VERSION_ID") == 0) {
            dst = version;
            cap = version_cap;
        }
        if (dst != NULL)
            snprintf(dst, cap, "%s", val);
    }
    fclose(f);
}

static void checkin(void)
{
    json_t *req;
    char *body;
    tux_response resp;
    struct utsname un;
    char os_name[128], os_version[64];

    memset(&resp, 0, sizeof(resp));
    req = json_object();
    json_object_set_new(req, "agentVersion", json_string(TUX_AGENT_VERSION));

    read_os_release(os_name, sizeof(os_name), os_version, sizeof(os_version));
    if (os_name[0] != '\0')
        json_object_set_new(req, "osName", json_string(os_name));
    if (os_version[0] != '\0')
        json_object_set_new(req, "osVersion", json_string(os_version));

    if (uname(&un) == 0) {
        json_object_set_new(req, "kernelVersion", json_string(un.release));
        if (os_name[0] == '\0')
            json_object_set_new(req, "osName", json_string(un.sysname));
    }
    json_object_set_new(req, "policyVersionApplied", json_integer(tux_policy_version(policy)));
    tux_inventory_add(req);
    tux_inventory_add_packages(req, policy);
    json_object_set_new(req, "hasCachedCredentials", tux_cache_has_entries() ? json_true() : json_false());
    body = json_dumps(req, JSON_COMPACT);
    json_decref(req);
    if (body == NULL)
        return;

    if (tux_http_signed(&config, "POST", "/api/v1/checkin", body, &resp) == 0 && resp.status == 200) {
        json_error_t err;
        json_t *root = json_loads(resp.body, 0, &err);
        if (root != NULL) {
            long server_version = (long)json_integer_value(json_object_get(root, "policyVersion"));
            if (server_version != tux_policy_version(policy))
                refresh_policy();
            else if (policy != NULL) {
                //  Record on an UNCHANGED version too, not only when the
                //  policy moves -- the same trap the software reconcile below
                //  documents, walked into once more while writing this.
                //
                //  refresh_policy only runs when the versions differ, so a
                //  mark written only there never appears on a machine whose
                //  policy is already current.  Every existing computer in an
                //  organization is in exactly that state the moment this
                //  version of the agent is installed, which would leave the
                //  rollback check inert on the whole fleet until somebody
                //  happened to change a permission.
                //
                //  The server answering with the version we already hold is
                //  the confirmation that matters: it says this document is
                //  current, which is the thing being recorded.
                tux_policy_record_version(tux_policy_version(policy));
            }
            json_decref(root);

            //  Reconcile software on EVERY successful check-in, not only when
            //  the version moved.  tux_software_apply has its own slow cadence,
            //  so this costs nothing on the usual pass.
            //
            //  This call belongs here rather than inside refresh_policy(), and
            //  putting it there was the same mistake twice: refresh_policy only
            //  runs when the server's version differs from ours, so a reconcile
            //  written "outside the policy-changed branch" was still inside a
            //  larger one, and a package removed by hand from a machine whose
            //  policy never changes would never have come back.  Enforcement
            //  tied to an administrator editing something is not enforcement.
            tux_software_apply(policy, 0);

            //  Kerberos configuration, for the same reason and with the same
            //  history: writing it only when the policy VERSION changed meant a
            //  machine that restarted, or whose krb5.conf was edited by hand,
            //  kept the wrong one until an administrator happened to change
            //  something unrelated.  It is idempotent and rewrites nothing that
            //  already matches, so running it every check-in costs nothing.
            tux_kerberos_apply(policy, &config);

            //  Shared directories, every check-in and for the same reason:
            //  configuration written only when the policy version moved would
            //  leave a machine wrong until an administrator changed something
            //  unrelated.
            tux_shares_apply(policy);

            //  An offered agent release, last of all.  It goes after software
            //  and settings deliberately: those are cheap and reversible, and
            //  this one ends with the process being replaced.
            {
                const tux_agent_update *upd = tux_policy_agent_update(policy);
                if (upd != NULL)
                    tux_upgrade_apply(&config, upd);
            }
        }
    } else if (resp.status == 403) {
        tux_log(LOG_ERR, "this computer has been revoked; central logins are no longer served");
    } else if (resp.error != NULL) {
        /* The request never reached the server, so there is no status and no
         * body to report -- only the transport's reason.  Saying "http 0: no
         * response body", as this once did, describes the absence of an answer
         * rather than the cause, and sends an administrator to the network for
         * a problem that may be entirely local to this computer's pinned
         * certificate.  A rotated server certificate is exactly that case, and
         * it is common enough to name. */
        if (strstr(resp.error, "certificate") != NULL || strstr(resp.error, "SSL") != NULL)
            tux_log(LOG_WARNING,
                   "check-in to %s failed: %s.  The server is answering but is not presenting "
                   "the certificate this computer pinned when it joined.  If the server's "
                   "certificate was replaced, this computer has to be re-joined.",
                   config.server_url, resp.error);
        else
            tux_log(LOG_WARNING, "check-in to %s failed: %s", config.server_url, resp.error);
    } else {
        /* Report why, not just that it failed.  A check-in that fails quietly
         * leaves an administrator with a machine that never updates policy and
         * no indication of the reason. */
        tux_log(LOG_WARNING, "check-in to %s failed (http %ld): %s",
               config.server_url, resp.status,
               resp.body != NULL && resp.body[0] != '\0' ? resp.body : "no response body");
    }

    free(body);
    tux_response_free(&resp);
}

/* ------------------------------------------------------------------ */

static void on_signal(int sig)
{
    (void)sig;
    running = 0;
}

int main(int argc, char **argv)
{
    int nss_fd, pam_fd;
    int foreground = 0;
    int verify_upgrade = 0;
    time_t next_checkin = 0;
    int i;

    /*  An unknown argument is refused, rather than ignored.
     *
     *  This loop used to skip anything it did not recognise and carry on into
     *  the main daemon.  So "tuxdom-agent --version" -- a reasonable
     *  thing for anybody to type -- silently started a second, full agent, and
     *  during this project's own testing one of those ran unnoticed for twenty
     *  minutes in an administrator's shell.  It was UNCONFINED, because it was
     *  started from a login session rather than by systemd, so it happily did
     *  the package installs that the real service was being denied.  The
     *  feature appeared to work, twice, and the evidence was worthless.
     *
     *  A daemon started by accident is worse than an error message. */
    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--foreground") == 0 || strcmp(argv[i], "-f") == 0) {
            foreground = 1;
        } else if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-V") == 0) {
            printf("tuxdom-agent %s\n", TUX_AGENT_VERSION);
            return 0;
        } else if (strcmp(argv[i], "--verify-upgrade") == 0) {
            //  Run by systemd as its own unit, right after an upgrade, to prove
            //  the newly installed agent can actually serve lookups -- and to
            //  put the previous version back if it cannot.  It must not be part
            //  of the agent service, because the failure it exists to catch is
            //  the agent service dying.
            verify_upgrade = 1;
        } else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            printf("Usage: tuxdom-agent [--foreground] [--version]\n"
                   "\n"
                   "The agent is normally started by systemd, not by hand:\n"
                   "    systemctl start tuxdom-agent\n");
            return 0;
        } else {
            fprintf(stderr, "tuxdom-agent: unrecognised option \"%s\"\n"
                            "Try \"tuxdom-agent --help\".\n", argv[i]);
            return 2;
        }
    }

    tux_log_init("tuxdom-agent", foreground);



    if (tux_config_load(&config) != 0) {
        tux_log(LOG_ERR, "this computer is not joined to an organization "
                        "(no %s).  Run \"tuxdom join <server>\".", TUX_CONFIG_FILE);
        return 1;
    }

    curl_global_init(CURL_GLOBAL_DEFAULT);

    if (verify_upgrade) {
        //  Not the agent: the post-upgrade verifier.  Does its work and exits.
        tux_upgrade_run_verification(&config);
        return 0;
    }

    if (mkdir(TUX_RUN_DIR, 0755) != 0 && errno != EEXIST) {
        tux_log(LOG_ERR, "could not create %s: %s", TUX_RUN_DIR, strerror(errno));
        return 1;
    }

    policy = tux_policy_load(TUX_POLICY_FILE, config.policy_signing_key);
    if (policy != NULL) {
        //  A signature proves the server wrote this document.  It does not
        //  prove the server wrote it recently, and that is the whole of the
        //  problem: yesterday's policy is signed exactly as validly as
        //  today's.  Somebody who keeps a copy of the file while they still
        //  have an entitlement, and puts it back after losing it, gets the
        //  entitlement back -- and, off the network, keeps it.  The same thing
        //  happens with nobody attacking anything when a laptop is restored
        //  from a months-old disk image, which reinstates months-old
        //  permissions silently.
        //
        //  So a version lower than the highest ever adopted is refused, and
        //  refused closed: no policy, so no central user logs in here until
        //  this machine reaches the server and is told what is true now.  The
        //  local recovery account still works -- pam_localuser comes first in
        //  the account stack precisely so this kind of refusal cannot leave
        //  anybody with no way into the machine.
        long seen = tux_policy_seen_version();
        if (tux_policy_version(policy) < seen) {
            tux_log(LOG_ERR,
                   "the cached policy on this computer is version %ld but version %ld was already applied here; "
                   "it has been replaced with an older copy and is being ignored.  "
                   "Central users cannot log in until this computer reaches the server.",
                   tux_policy_version(policy), seen);
            tux_policy_free(policy);
            policy = NULL;
        }
    }
    if (policy == NULL)
        tux_log(LOG_WARNING, "no valid cached policy yet; central users cannot log in until the first check-in succeeds");
    //  Settings are deliberately NOT applied here from the cached policy.
    //
    //  The check-in that follows fetches the current policy and applies it, and
    //  applying the cached one first means acting on what the server said last
    //  time -- which is wrong exactly when it matters.  It locked this session
    //  out of a test machine twice: cached policy said "no root SSH", the
    //  server had since been changed to allow it, and the agent enforced the
    //  stale answer for the seconds before the check-in completed.
    //
    //  A machine that boots with no network keeps whatever configuration it
    //  already has, which is the fail-safe direction: the alternative is an
    //  offline machine re-imposing an answer nobody can correct.


    nss_fd = listen_socket(TUX_NSS_SOCKET, 0666);
    pam_fd = listen_socket(TUX_PAM_SOCKET, 0600);
    if (nss_fd < 0 || pam_fd < 0) {
        tux_log(LOG_ERR, "could not create the agent sockets in %s", TUX_RUN_DIR);
        return 1;
    }

    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);
    signal(SIGPIPE, SIG_IGN);

    tux_log(LOG_INFO, "tuxdom agent %s started; policy version %ld",
           TUX_AGENT_VERSION, tux_policy_version(policy));

    //  If the previous run installed an upgrade, this agent has to prove it can
    //  serve lookups.  It runs HERE -- after the sockets exist, before the loop
    //  -- and in a forked child, because the test asks this process a question
    //  over its own socket and this process is single-threaded: testing itself
    //  inline would block waiting for an answer only it can give.
    tux_upgrade_verify_after_start(&config);

    while (running) {
        fd_set rfds;
        struct timeval tv;
        int maxfd, rc;
        time_t now = time(NULL);

        if (now >= next_checkin) {
            checkin();
            next_checkin = now + (config.checkin_seconds > 0 ? config.checkin_seconds : 300);
        }

        FD_ZERO(&rfds);
        FD_SET(nss_fd, &rfds);
        FD_SET(pam_fd, &rfds);
        maxfd = nss_fd > pam_fd ? nss_fd : pam_fd;

        tv.tv_sec = 5;
        tv.tv_usec = 0;
        rc = select(maxfd + 1, &rfds, NULL, NULL, &tv);
        if (rc < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (rc == 0)
            continue;

        if (FD_ISSET(nss_fd, &rfds)) {
            int c = accept(nss_fd, NULL, NULL);
            if (c >= 0) {
                handle_request(c, 0);
                close(c);
            }
        }
        if (FD_ISSET(pam_fd, &rfds)) {
            int c = accept(pam_fd, NULL, NULL);
            if (c >= 0) {
                handle_request(c, 1);
                close(c);
            }
        }
    }

    tux_log(LOG_INFO, "tuxdom agent stopping");
    close(nss_fd);
    close(pam_fd);
    unlink(TUX_NSS_SOCKET);
    unlink(TUX_PAM_SOCKET);
    tux_policy_free(policy);
    curl_global_cleanup();
    return 0;
}
