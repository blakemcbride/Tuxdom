/*
 * Upgrading this agent, on this machine.
 *
 * Version 2 plan sections 25 and 26.  Section 26 opens with the sentence that
 * governs every decision in this file:
 *
 *     "An agent upgrade must never break login."
 *
 * and closes with the one that makes it concrete: "If the new agent cannot
 * start, the local emergency administrator must still be able to log in."
 *
 * WHY THIS IS THE MOST DANGEROUS FEATURE IN THE SYSTEM
 *
 * Everything else here fails locally.  A policy that will not apply affects one
 * setting; a package that will not install affects one package.  An agent
 * upgrade that goes wrong takes away the mechanism by which anybody logs in --
 * on every computer that accepted it, at once, with no way back in except the
 * console of each machine.  It is the one feature that can turn a management
 * system into an outage.
 *
 * So the order of operations is chosen to make that outcome structurally
 * unlikely rather than merely unlikely:
 *
 *   1. verify the hash BEFORE installing, against a value that arrived inside
 *      the Ed25519-signed policy document.  A package that does not match is
 *      not a package this organization published;
 *   2. record what is installed now, so there is something to go back to;
 *   3. install through systemd, as its own transient unit, so the transaction
 *      is not a child of the process being replaced;
 *   4. SELF-TEST the new agent by the thing that actually matters -- can a user
 *      be looked up -- not by whether the process is running.  A daemon that
 *      starts and answers nothing passes every liveness check and breaks every
 *      login;
 *   5. roll back on failure, and say so.
 *
 * WHAT IS DELIBERATELY NOT ATTEMPTED
 *
 * The agent does not replace its own binary in place, and does not exec the new
 * one.  It asks the package manager to do it and lets systemd restart the
 * service.  In-place self-replacement saves a few seconds and puts the code
 * doing the replacing inside the file being replaced.
 */

#include "tux_agent.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define UPGRADE_DIR      "/var/lib/tuxdom/upgrade"
#define ROLLBACK_KEEP    UPGRADE_DIR "/previous"

/*  One attempt per this many seconds, however often check-in runs. */
#define RETRY_SECONDS    (60 * 60)

static time_t last_attempt = 0;
static char   last_failed_version[64];

/* ------------------------------------------------------------------ */

static int run_quiet(char *const argv[])
{
    pid_t pid;
    int   status;

    pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO)
                close(devnull);
        }
        execv(argv[0], argv);
        _exit(127);
    }
    if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status))
        return -1;
    return WEXITSTATUS(status);
}

/*
 * A version that failed verification is refused from then on.
 *
 * The in-memory backoff a few lines below is useless for this case and it took
 * a real machine to see why: the process that learns the upgrade is bad is the
 * process being replaced by it, so the lesson dies with it.  What actually
 * happened was a loop -- install the broken agent, verify, roll back, restart,
 * be offered the same version, install it again -- with the machine spending
 * its life reinstalling packages and never serving a login.
 *
 * The refusal therefore lives on disk, where it survives the upgrade that
 * created it.  Publishing a corrected release with a new version number gets
 * past it, which is the right way to recover; re-publishing the same version
 * number does not, which is also right, because "the same version, but fixed"
 * is not a thing a machine can verify.
 */
static void refuse_version(const char *version)
{
    char path[TUX_MAX_PATH];
    FILE *f;

    snprintf(path, sizeof(path), "%s/refused-%s", UPGRADE_DIR, version);
    f = fopen(path, "w");
    if (f != NULL) {
        fprintf(f, "verification failed\n");
        fclose(f);
    }
}

static int version_is_refused(const char *version)
{
    char path[TUX_MAX_PATH];

    snprintf(path, sizeof(path), "%s/refused-%s", UPGRADE_DIR, version);
    return access(path, F_OK) == 0;
}

/*
 * Where this agent's own binary lives.
 *
 * Read from /proc/self/exe rather than assumed.  The RPM installs to /usr/bin
 * and the Debian package to /usr/sbin, and the post-upgrade verifier is started
 * by path -- so a hardcoded /usr/bin meant that on Debian the verifier could
 * not be started at all.  The self-test never ran, and a broken agent was never
 * rolled back: the one safety property this whole file exists for, absent on
 * half the supported distributions.
 *
 * Asking the kernel where we are removes the guess entirely.
 */
static const char *agent_path(void)
{
    static char path[TUX_MAX_PATH];
    ssize_t n;

    if (path[0] != '\0')
        return path;
    n = readlink("/proc/self/exe", path, sizeof(path) - 1);
    if (n > 0) {
        path[n] = '\0';
        return path;
    }
    /*  Fall back to the two places it is actually packaged, in the order that
     *  makes the Debian layout work when /proc is unavailable. */
    if (access("/usr/sbin/tuxdom-agent", X_OK) == 0)
        snprintf(path, sizeof(path), "%s", "/usr/sbin/tuxdom-agent");
    else
        snprintf(path, sizeof(path), "%s", "/usr/bin/tuxdom-agent");
    return path;
}

/*  Whether the package manager reports this exact agent version as installed. */
static int installed_version_is(const char *version)
{
    char want[160];

    if (tux_pkg_detect() == TUX_PKG_DEB) {
        //  dpkg-query prints the version; compare it rather than trusting the
        //  exit status, which is 0 for a package it merely knows about.
        int   fds[2];
        pid_t pid;
        char  buf[128];
        ssize_t got;
        int   status;
        char *argv[] = { (char *)"/usr/bin/dpkg-query", (char *)"-W",
                         (char *)"-f=${Version}", (char *)"tuxdom-client", NULL };

        if (pipe(fds) != 0)
            return 0;
        pid = fork();
        if (pid < 0) {
            close(fds[0]);
            close(fds[1]);
            return 0;
        }
        if (pid == 0) {
            int devnull = open("/dev/null", O_WRONLY);
            close(fds[0]);
            dup2(fds[1], STDOUT_FILENO);
            if (devnull >= 0)
                dup2(devnull, STDERR_FILENO);
            execv(argv[0], argv);
            _exit(127);
        }
        close(fds[1]);
        got = read(fds[0], buf, sizeof(buf) - 1);
        close(fds[0]);
        waitpid(pid, &status, 0);
        if (got <= 0)
            return 0;
        buf[got] = '\0';
        //  The Debian version carries a revision ("0.2.0-1"), so match the
        //  upstream part rather than requiring equality.
        return strncmp(buf, version, strlen(version)) == 0;
    }

    {
        char *argv[] = { (char *)"/usr/bin/rpm", (char *)"-q", want, NULL };
        snprintf(want, sizeof(want), "tuxdom-client-%s", version);
        return run_quiet(argv) == 0;
    }
}

/*  SHA-256 of a file, as lower-case hex. */
static int sha256_file(const char *path, char *out, size_t cap)
{
    FILE          *f;
    unsigned char *buf;
    long           len;
    size_t         got;
    int            rc = -1;

    f = fopen(path, "rb");
    if (f == NULL)
        return -1;
    if (fseek(f, 0, SEEK_END) != 0)
        goto done;
    len = ftell(f);
    /*  A package this large is not one we published; refusing to read it into
     *  memory is also a refusal to be turned into an out-of-memory kill by a
     *  server that has been tampered with. */
    if (len <= 0 || len > 256L * 1024 * 1024)
        goto done;
    rewind(f);

    buf = malloc((size_t)len);
    if (buf == NULL)
        goto done;
    got = fread(buf, 1, (size_t)len, f);
    if (got == (size_t)len)
        rc = tux_sha256_hex(buf, got, out, cap);
    free(buf);

done:
    fclose(f);
    return rc;
}

/*  Fetch a path into a file, using the machine-signed request path. */
static int download_to(const tux_config *cfg, const char *path, const char *dest)
{
    tux_response resp;
    FILE       *f;
    size_t      written;
    size_t      expected;

    memset(&resp, 0, sizeof(resp));
    if (tux_http_signed(cfg, "GET", path, NULL, &resp) != 0 || resp.status != 200) {
        tux_response_free(&resp);
        return -1;
    }
    if (resp.body == NULL || resp.len == 0) {
        tux_response_free(&resp);
        return -1;
    }

    f = fopen(dest, "wb");
    if (f == NULL) {
        tux_response_free(&resp);
        return -1;
    }
    /*  Capture the length BEFORE freeing the response.  Comparing against
     *  resp.len after tux_response_free reads a field of a structure that has
     *  just been cleared, so a download that wrote every byte correctly
     *  reported failure -- the package was on disk, the right size, and the
     *  agent said "could not download agent 0.2.0". */
    expected = resp.len;
    written = fwrite(resp.body, 1, expected, f);
    fflush(f);
    fsync(fileno(f));
    fclose(f);
    tux_response_free(&resp);
    return written == expected ? 0 : -1;
}

/*
 * Ask the running agent for a name lookup over its own NSS socket.
 *
 * This is the self-test, and it deliberately goes through the socket rather
 * than calling getpwnam: getpwnam from inside the agent would route back to
 * this same process through the NSS module and deadlock.  What it proves is the
 * thing that matters -- something is listening AND answering on the path every
 * login takes.
 */
static int nss_socket_answers(void)
{
    unsigned char reply[4096];
    size_t        reply_len = 0;
    int           status;
    /*  Any name will do.  A "no such user" answer is a perfectly good result:
     *  it proves the agent parsed the request and replied.  Only silence, or a
     *  refused connection, means logins would fail -- which is why the test is
     *  "did it answer", not "did it find the user". */
    static const char probe[] = "tuxdom-self-test";

    status = tux_call(TUX_NSS_SOCKET, TUX_OP_GETPWNAM,
                     (const unsigned char *)probe, sizeof(probe),
                     reply, sizeof(reply), &reply_len);
    return status != TUX_ST_UNAVAIL;
}

/*
 * Compare dotted versions numerically.
 *
 * "0.10.0" is newer than "0.9.0", which string comparison gets backwards.  The
 * consequence of getting this wrong is not cosmetic here: it decides whether a
 * machine installs a package, so a reversed comparison would have the fleet
 * "upgrading" itself to an older agent on every check-in, forever.
 */
int tux_upgrade_version_compare(const char *a, const char *b)
{
    while (a != NULL && b != NULL) {
        long av = 0, bv = 0;

        while (*a >= '0' && *a <= '9')
            av = av * 10 + (*a++ - '0');
        while (*b >= '0' && *b <= '9')
            bv = bv * 10 + (*b++ - '0');
        if (av != bv)
            return av < bv ? -1 : 1;

        while (*a != '\0' && (*a < '0' || *a > '9'))
            a++;
        while (*b != '\0' && (*b < '0' || *b > '9'))
            b++;
        if (*a == '\0' && *b == '\0')
            return 0;
        if (*a == '\0')
            return -1;
        if (*b == '\0')
            return 1;
    }
    return 0;
}

/*
 * The self-test that decides whether an upgrade stands.
 *
 * It asks the question the plan actually cares about -- can a central user be
 * resolved on this machine -- by going through the agent's own NSS socket, the
 * same path getpwnam takes.  "Is the process running" and "did systemctl say
 * active" are both true of an agent that has started and cannot answer, which
 * is exactly the failure that locks everybody out.
 *
 * Returns 1 when logins can still be served.
 */
int tux_upgrade_self_test(void)
{
    struct stat st;
    int         tries;

    /*  The agent recreates its sockets on start; give the new one a moment. */
    for (tries = 0; tries < 30; tries++) {
        if (stat(TUX_NSS_SOCKET, &st) == 0 && S_ISSOCK(st.st_mode))
            break;
        sleep(1);
    }
    if (tries >= 30) {
        tux_log(LOG_ERR, "upgrade: the new agent did not create %s", TUX_NSS_SOCKET);
        return 0;
    }

    /*  And it must actually answer.  A socket that exists but is not being
     *  served is indistinguishable from a working one until somebody logs in. */
    if (!nss_socket_answers()) {
        tux_log(LOG_ERR, "upgrade: the new agent is running but does not answer "
                        "name lookups; logins would fail");
        return 0;
    }
    return 1;
}

/*
 * Put back the package that was there before.
 *
 * Best effort by design: if this fails there is nothing further this process
 * can do, and the honest thing is to say so loudly enough that somebody goes to
 * the machine, rather than to keep trying and appear to be handling it.
 */
static int rollback(const char *package_path, const char *want_version)
{
    char  pkgbuf[TUX_MAX_PATH];
    char *argv[12];
    int   rc = -1, i = 0, attempt;

    if (package_path == NULL || access(package_path, R_OK) != 0) {
        tux_log(LOG_ERR, "upgrade: cannot roll back -- %s is not readable.  This computer "
                        "may need attention at its console.",
                        package_path == NULL ? "(none)" : package_path);
        return 0;
    }
    snprintf(pkgbuf, sizeof(pkgbuf), "%s", package_path);

    argv[i++] = (char *)"/usr/bin/systemd-run";
    argv[i++] = (char *)"--collect";
    argv[i++] = (char *)"--wait";
    argv[i++] = (char *)"--quiet";
    argv[i++] = (char *)"--property=Type=oneshot";
    argv[i++] = (char *)"--property=TimeoutStartSec=600";
    if (tux_pkg_detect() == TUX_PKG_DEB) {
        //  dpkg installs an older version happily; there is no --oldpackage to
        //  ask for.  --force-downgrade is only needed for a lower version, and
        //  saying it always is simpler than deciding each time.
        argv[i++] = (char *)"/usr/bin/dpkg";
        argv[i++] = (char *)"--force-downgrade";
        argv[i++] = (char *)"-i";
    } else {
        argv[i++] = (char *)"/usr/bin/rpm";
        argv[i++] = (char *)"-Uvh";
        argv[i++] = (char *)"--force";
        argv[i++] = (char *)"--oldpackage";
    }
    argv[i++] = pkgbuf;
    argv[i]   = NULL;

    /*  Retry, because the one moment a rollback happens is the moment just
     *  after a package transaction -- and rpm holds its database lock a little
     *  longer than the process that ran it.  Observed exactly that: the
     *  verifier correctly detected a broken agent and then failed to put the
     *  old one back with "can't create transaction lock", which turns a
     *  recoverable upgrade into a machine somebody has to visit. */
    /*  Wait for the upgrade transaction to let go of the package database.
     *
     *  The rollback runs seconds after the install that prompted it, and rpm
     *  holds its lock a little past the exit of the process that ran it.
     *  Observed: "can't create transaction lock (Resource temporarily
     *  unavailable)". */
    tux_log(LOG_WARNING, "upgrade: rolling back to %s", pkgbuf);
    for (attempt = 0; attempt < 20; attempt++) {
        rc = run_quiet(argv);
        /*  Do not trust the exit status alone.  ASK THE PACKAGE MANAGER.
         *
         *  systemd-run --wait once reported success for a unit that had failed
         *  -- SELinux denied it permission to read the unit's status, so it had
         *  no exit code to report and said nothing was wrong.  The rollback had
         *  not happened, the broken agent was still installed, and the log said
         *  "rolled back successfully".
         *
         *  The only answer worth acting on is what is actually installed. */
        if (installed_version_is(want_version))
            return 1;
        sleep(3);
    }
    {
        tux_log(LOG_ERR, "upgrade: ROLLBACK FAILED (status %d).  Central logins on this "
                        "computer may be broken; use the local emergency administrator "
                        "account at the console.", rc);
        return 0;
    }
}

/* ------------------------------------------------------------------ */

int tux_upgrade_apply(const tux_config *cfg, const tux_agent_update *upd)
{
    char   download[TUX_MAX_PATH];
    char   keep[TUX_MAX_PATH];
    char   actual[65];
    time_t now = time(NULL);
    int    rc;

    if (cfg == NULL || upd == NULL || upd->version[0] == '\0')
        return 0;

    /*  Already current, or older than what is running. */
    if (tux_upgrade_version_compare(upd->version, TUX_AGENT_VERSION) <= 0)
        return 0;

    /*  Section 25: "notify me first" means exactly that.  The offer is
     *  reported at check-in and nothing is installed. */
    if (strcmp(upd->mode, "AUTOMATIC") != 0) {
        static char told[64];
        if (strcmp(told, upd->version) != 0) {
            tux_log(LOG_NOTICE, "upgrade: agent %s is available; this computer is set to "
                               "notify rather than install", upd->version);
            snprintf(told, sizeof(told), "%s", upd->version);
        }
        return 0;
    }

    /*  One attempt an hour, and never twice for a version that just failed.
     *  Without this a release that cannot install here becomes a download and a
     *  package transaction every five minutes, forever, on every machine it
     *  reaches. */
    if (strcmp(last_failed_version, upd->version) == 0
        && last_attempt != 0 && (now - last_attempt) < RETRY_SECONDS)
        return 0;

    /*  A version this computer already rolled back is never installed again.
     *  See refuse_version: without this the machine loops, reinstalling a
     *  broken agent every time it restarts. */
    if (version_is_refused(upd->version)) {
        static char told[64];
        if (strcmp(told, upd->version) != 0) {
            tux_log(LOG_WARNING, "upgrade: agent %s was rolled back on this computer and "
                                "will not be installed again.  Publish a corrected release "
                                "with a new version number.", upd->version);
            snprintf(told, sizeof(told), "%s", upd->version);
        }
        return 0;
    }
    last_attempt = now;

    if (mkdir(UPGRADE_DIR, 0700) != 0 && errno != EEXIST) {
        tux_log(LOG_WARNING, "upgrade: cannot create %s (%s)", UPGRADE_DIR, strerror(errno));
        return 0;
    }

    snprintf(download, sizeof(download), "%s/%s", UPGRADE_DIR, upd->filename);

    tux_log(LOG_NOTICE, "upgrade: fetching agent %s", upd->version);
    if (download_to(cfg, "/api/v1/agent-package", download) != 0) {
        tux_log(LOG_WARNING, "upgrade: could not download agent %s", upd->version);
        snprintf(last_failed_version, sizeof(last_failed_version), "%s", upd->version);
        return 0;
    }

    /*  STEP 2, and the one that must never be skipped or reordered.  The hash
     *  came from a document signed with the organization's key; a file that
     *  does not match it is not the file this organization published, whatever
     *  the transport says. */
    if (sha256_file(download, actual, sizeof(actual)) != 0
        || strcasecmp(actual, upd->sha256) != 0) {
        tux_log(LOG_ERR, "upgrade: REFUSING agent %s -- the downloaded package does not "
                        "match the signed hash (expected %s)", upd->version, upd->sha256);
        unlink(download);
        snprintf(last_failed_version, sizeof(last_failed_version), "%s", upd->version);
        return 0;
    }

    /*  Keep what is installed now, so there is a way back.  A rollback path
     *  that has to be downloaded is a rollback path that does not exist when
     *  the network is the problem. */
    /*  A rollback path has to EXIST before it is needed, and rpm does not keep
     *  the package it installed.  So the currently running version is fetched
     *  from the server now, while the network is known to work -- downloading it
     *  after a failed upgrade would mean needing the network at exactly the
     *  moment the machine may have lost the ability to reach it.
     *
     *  Section 26 says "retain rollback path where practical".  When the server
     *  has not published the running version there is no path, and this says so
     *  rather than pretending: the self-test still protects the machine, and the
     *  local emergency administrator still works, but an administrator reading
     *  the log should know which of those two nets is missing. */
    snprintf(keep, sizeof(keep), "%s/rollback-%s.%s", UPGRADE_DIR, TUX_AGENT_VERSION,
             tux_pkg_detect() == TUX_PKG_DEB ? "deb" : "rpm");
    if (access(keep, R_OK) != 0) {
        /*  Its own endpoint rather than a query parameter: the machine
         *  signature covers the request path, and a query string that the
         *  server strips before verifying turns every such request into a
         *  signature mismatch.  One more route is cheaper than a signing rule
         *  with an exception in it. */
        if (download_to(cfg, "/api/v1/agent-rollback-package", keep) != 0) {
            unlink(keep);
            tux_log(LOG_WARNING, "upgrade: no rollback package is available for the running "
                                "version %s; proceeding without a rollback path",
                                TUX_AGENT_VERSION);
        }
    }

    /*  THE MARKER IS WRITTEN BEFORE THE INSTALL, NOT AFTER.
     *
     *  Installing this package replaces this binary and restarts this service,
     *  so systemd kills this process partway through -- which means the code
     *  after the install may never run.  Written afterwards, the marker was
     *  never created: the upgrade completed, the agent came back as the new
     *  version, and the self-test that decides whether it can serve logins was
     *  silently skipped.  The one check protecting the fleet was the one thing
     *  the upgrade removed.
     *
     *  Written first, both paths are covered: if this process is killed, the
     *  new agent finds the marker and proves itself; if the install fails and
     *  this process survives, the marker is removed below. */
    {
        FILE *f = fopen(UPGRADE_DIR "/pending", "w");
        if (f != NULL) {
            fprintf(f, "%s\n%s\n%s\n", TUX_AGENT_VERSION, upd->version, keep);
            fclose(f);
        }
    }

    tux_log(LOG_NOTICE, "upgrade: installing agent %s", upd->version);
    {
        /*  NOT --wait.
         *
         *  Waiting looks obviously right and is obviously wrong: installing this
         *  package restarts this service, so systemd kills this process -- and
         *  with it the systemd-run client that is waiting.  On Debian that took
         *  the transaction down mid-unpack, and dpkg reported the archive it was
         *  reading had disappeared.  The machine was left with the package
         *  half-installed and NO AGENT RUNNING AT ALL, which is worse than any
         *  outcome the upgrade was risking.
         *
         *  It never showed on Fedora because rpm's scriptlet ordering happened
         *  to let the wait finish first.  A supervisor that survives only by
         *  luck of packaging order is not a supervisor.
         *
         *  So: start the transaction and let go.  The marker written above is
         *  what carries the intent across the replacement, and the agent that
         *  comes back verifies the result -- which is the only process in a
         *  position to.
         */
        /*  Scheduled a few seconds out, not started immediately.
         *
         *  Installing this package stops this service, and everything this
         *  process has spawned dies with it -- including the systemd-run client
         *  that is still asking PID 1 to start the transaction.  On Debian that
         *  race was reliably lost: the request never completed, no unit was
         *  ever created, and the agent reported that it could not start its own
         *  upgrade.  Earlier, when the request did get through, dpkg was killed
         *  partway and left the archive it was reading unreadable.
         *
         *  A timer removes the race rather than narrowing it.  systemd creates
         *  the timer, this process can die whenever it likes, and the install
         *  runs a few seconds later owned entirely by PID 1.  Nothing the agent
         *  does afterwards can interrupt it, because by then the agent is not
         *  involved.
         */
        char *argv[] = { (char *)"/usr/bin/systemd-run", (char *)"--collect",
                         (char *)"--quiet", (char *)"--on-active=5s",
                         (char *)"--property=Type=oneshot",
                         (char *)"--property=TimeoutStartSec=900",
                         (char *)"/usr/bin/rpm", (char *)"-Uvh", download, NULL };
        if (tux_pkg_detect() == TUX_PKG_DEB) {
            argv[6] = (char *)"/usr/bin/dpkg";
            argv[7] = (char *)"-i";
        }
        rc = run_quiet(argv);
    }
    if (rc != 0) {
        /*  The transaction could not even be STARTED.  Nothing has changed, so
         *  the marker and the download come back off. */
        tux_log(LOG_ERR, "upgrade: could not start the install of agent %s (status %d); "
                        "nothing was changed", upd->version, rc);
        unlink(UPGRADE_DIR "/pending");
        unlink(download);
        snprintf(last_failed_version, sizeof(last_failed_version), "%s", upd->version);
        return 0;
    }

    /*  Scheduled.  This process is now waiting to be replaced; whether the
     *  upgrade actually happened is decided by the agent that comes back. */
    tux_log(LOG_NOTICE, "upgrade: install of agent %s scheduled; this agent is being replaced",
           upd->version);

    /*  The package manager has replaced the binary and systemd will restart the
     *  service, which means this process is about to be terminated.  Whether
     *  the upgrade STANDS is decided by the agent that comes back, in
     *  tux_upgrade_verify_after_start, on its first run.  Recording the intent
     *  here is what lets the new process know it has something to prove.
     *
     *  Doing the self-test in this process would mean testing the old agent,
     *  which is still the one answering. */
    return 1;
}

/*
 * Called early on every start.  If the previous run installed an upgrade, prove
 * that this agent works -- and undo it if not.
 */
/*
 * Called on every start.  If the previous run installed an upgrade, hand the
 * verification to a separate systemd unit and return immediately.
 *
 * The marker is RENAMED rather than read here, so that exactly one verifier
 * ever claims it: a crash-looping agent restarts every few seconds, and each
 * start would otherwise launch another verifier against the same upgrade.
 */
void tux_upgrade_verify_after_start(const tux_config *cfg)
{
    struct stat st;
    char        unit[96];
    char        selfpath[TUX_MAX_PATH];
    char       *argv[10];
    int         i = 0;

    if (stat(UPGRADE_DIR "/pending", &st) != 0)
        return;
    if (rename(UPGRADE_DIR "/pending", UPGRADE_DIR "/verifying") != 0) {
        tux_log(LOG_WARNING, "upgrade: cannot claim the pending marker (%s)", strerror(errno));
        return;
    }

    /*  The verifier runs as its own systemd unit, NOT as a child of this
     *  process.
     *
     *  Forking was the obvious thing and it does not work.  systemd kills the
     *  whole control group when a service stops, so a forked verifier dies with
     *  the agent it was sent to check -- and the case that matters most is
     *  exactly the one where the new agent keeps dying.  Tested with an agent
     *  deliberately built not to serve lookups: it crash-looped every five
     *  seconds, the verifier was killed with it every time, and the machine sat
     *  restarting a broken agent indefinitely.  Nothing rolled back, because the
     *  thing that was meant to roll it back was inside what was breaking.
     *
     *  As its own unit it is a child of PID 1, so it survives this agent
     *  crashing, restarting, or being stopped, and can still put the previous
     *  version back.  Started without --wait: this process must not block, and
     *  may well not live long enough to see it finish. */
    snprintf(unit, sizeof(unit), "--unit=tuxdom-verify-%ld", (long)getpid());
    argv[i++] = (char *)"/usr/bin/systemd-run";
    argv[i++] = unit;
    argv[i++] = (char *)"--collect";
    argv[i++] = (char *)"--quiet";
    argv[i++] = (char *)"--property=TimeoutStartSec=300";
    snprintf(selfpath, sizeof(selfpath), "%s", agent_path());
    argv[i++] = selfpath;
    argv[i++] = (char *)"--verify-upgrade";
    argv[i]   = NULL;

    if (run_quiet(argv) == 0)
        return;

    /*  If the verifier cannot be started as a unit, do the work here.  A check
     *  that might be killed is still better than no check. */
    tux_log(LOG_WARNING, "upgrade: could not start the verifier as its own unit; "
                        "checking inline instead");
    tux_upgrade_run_verification(cfg);
}

/*
 * Prove the running agent can serve lookups, and undo the upgrade if it cannot.
 *
 * Runs as its own systemd unit (tuxdom-agent --verify-upgrade), so it is
 * unaffected by whatever the agent service is doing.
 */
void tux_upgrade_run_verification(const tux_config *cfg)
{
    FILE *f;
    char  from[64] = "", to[64] = "", prev_pkg[TUX_MAX_PATH] = "";

    f = fopen(UPGRADE_DIR "/verifying", "r");
    if (f == NULL)
        return;
    if (fgets(from, sizeof(from), f) == NULL)
        from[0] = '\0';
    if (fgets(to, sizeof(to), f) == NULL)
        to[0] = '\0';
    if (fgets(prev_pkg, sizeof(prev_pkg), f) == NULL)
        prev_pkg[0] = '\0';
    fclose(f);
    from[strcspn(from, "\r\n")] = '\0';
    to[strcspn(to, "\r\n")] = '\0';
    prev_pkg[strcspn(prev_pkg, "\r\n")] = '\0';

    /*  Remove the marker before testing.  If this process were to die partway
     *  through, a marker left behind would have the machine verifying and
     *  rolling back on every restart -- a management agent reinstalling
     *  packages in a loop is worse than the upgrade it was undoing. */
    unlink(UPGRADE_DIR "/verifying");

    if (to[0] == '\0')
        return;

    tux_log(LOG_NOTICE, "upgrade: verifying agent %s (was %s)", to, from);

    /*  Did the install actually happen?
     *
     *  Since the install is started and not waited on, "the agent is answering"
     *  is no longer evidence that the upgrade succeeded -- the OLD agent
     *  answering perfectly well looks identical.  Without this check a failed
     *  install would be reported to the server as SUCCEEDED, which is a worse
     *  outcome than the failure: the console would show a fleet on a version it
     *  is not running.
     */
    if (!installed_version_is(to)) {
        tux_log(LOG_ERR, "upgrade: agent %s did not install; this computer is still on %s",
               to, from);
        refuse_version(to);
        tux_upgrade_report(cfg, to, "FAILED", "The package did not install.");
        return;
    }

    if (tux_upgrade_self_test()) {
        tux_log(LOG_NOTICE, "upgrade: agent %s is serving lookups; upgrade complete", to);
        tux_upgrade_report(cfg, to, "SUCCEEDED", "Self-test passed.");
        return;
    }

    if (prev_pkg[0] == '\0') {
        tux_log(LOG_ERR, "upgrade: agent %s does not answer and there is no rollback "
                        "package.  Central logins on this computer are broken; use the "
                        "local emergency administrator at the console.", to);
        refuse_version(to);
        tux_upgrade_report(cfg, to, "FAILED", "New agent does not answer; no rollback path.");
        return;
    }

    refuse_version(to);
    if (rollback(prev_pkg, from)) {
        tux_log(LOG_WARNING, "upgrade: rolled back to %s successfully", from);
        /*  Put the service back on its feet.  Rolling back the package while
         *  leaving a crash-looping unit alone would restore the right binary
         *  and still serve no logins. */
        char *argv[] = { (char *)"/usr/bin/systemctl", (char *)"restart",
                         (char *)"tuxdom-agent", NULL };
        run_quiet(argv);
        tux_upgrade_report(cfg, to, "ROLLED_BACK", "The new agent did not answer name lookups.");
    } else {
        tux_upgrade_report(cfg, to, "FAILED", "The new agent did not answer, and rollback failed.");
    }
}

void tux_upgrade_report(const tux_config *cfg, const char *version, const char *outcome, const char *detail)
{
    tux_response resp;
    char        body[512];

    if (version == NULL || outcome == NULL)
        return;

    snprintf(body, sizeof(body),
             "{\"version\":\"%s\",\"outcome\":\"%s\",\"detail\":\"%s\"}",
             version, outcome, detail == NULL ? "" : detail);

    memset(&resp, 0, sizeof(resp));
    if (cfg == NULL)
        return;
    if (tux_http_signed(cfg, "POST", "/api/v1/upgrade-report", body, &resp) != 0
        || resp.status != 200)
        tux_log(LOG_WARNING, "upgrade: could not report the %s outcome to the server", outcome);
    tux_response_free(&resp);
}
