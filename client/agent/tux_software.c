/*
 * Software installation policy.
 *
 * Version 2 plan sections 18 to 20: a policy may require software, and (section
 * 20, "use this feature conservatively") prohibit it.
 *
 * THE ASYMMETRY IS THE WHOLE DESIGN
 *
 * Installing and removing are not mirror images, and treating them as one
 * "apply software" operation is how a management system destroys a fleet.
 *
 *   - Installing pulls in dependencies.  That is wanted: asking for git and
 *     getting the libraries git needs is the entire point of a package manager,
 *     so installation goes through dnf/apt, which resolve dependencies.
 *
 *   - Removing pushes them over.  "dnf remove telnet" will happily take out
 *     anything that depends on telnet, and the administrator who typed
 *     "telnet" into a policy did not agree to that.  So removal deliberately
 *     does NOT go through dnf/apt.  It goes through rpm -e / dpkg --remove,
 *     which refuse outright when another package depends on the target.
 *
 * That refusal is the feature.  The plan says version 2 "may initially support
 * only a safe subset of package-removal operations", and the safe subset is
 * exactly: remove packages nothing else needs, and decline the rest with a
 * message an administrator can act on.  A policy that cannot be applied safely
 * is reported, not forced.
 *
 * WHY THE PACKAGE MANAGER RUNS OUTSIDE THIS PROCESS
 *
 * The agent's unit is sandboxed with ProtectSystem=strict, so /usr is read-only
 * and nothing forked from the agent can install a package -- correctly, since
 * that sandbox is what stops a compromised agent from rewriting the system.
 * Loosening it so the agent can run dnf would give away the protection
 * permanently to enable an operation that happens rarely.
 *
 * Instead the transaction runs as its own transient systemd unit.  systemd-run
 * asks PID 1 to start it, so it is a child of PID 1 rather than of the agent
 * and does not inherit the agent's sandbox at all.  Three things fall out of
 * that for free: a package transaction survives an agent restart, it is logged
 * in the journal under its own unit name where an administrator would look for
 * it, and RuntimeMaxSec puts a hard ceiling on a package manager that hangs on
 * an unreachable mirror.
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

/*
 * Packages this agent will not remove, whatever the server says.
 *
 * The server refuses these too, in SoftwareCatalog.NEVER_REMOVE.  Checking
 * again here is not redundancy for its own sake: the server's copy protects an
 * administrator from a typo, and this copy protects the machine from the
 * server.  If the server is ever wrong, compromised, or simply newer than this
 * agent understands, the machine still declines to remove the pieces that would
 * make it unbootable or unreachable -- and being unreachable is the failure
 * that cannot be fixed remotely, by definition.
 */
static const char *const never_remove[] = {
    "systemd", "systemd-libs", "systemd-udev",
    "kernel", "kernel-core", "linux-image-amd64", "linux-image-generic",
    "glibc", "libc6", "bash", "coreutils", "util-linux",
    "openssh-server", "openssh-clients", "openssh-client", "openssh",
    "sudo", "polkit", "dbus", "dbus-broker",
    "pam", "libpam-modules", "libpam0g",
    "dnf", "dnf5", "rpm", "apt", "dpkg",
    "tuxdom-client", "tuxdom-server",
    NULL
};

/*
 * Which package manager this machine has: TUX_PKG_RPM, TUX_PKG_DEB, or none.
 *
 * Exposed because the agent's own upgrade needs the same answer.  Every command
 * in that path -- install, query, roll back -- differs between the two, and
 * assuming one of them is how a feature comes to work on the distribution it
 * was developed on and nowhere else.
 */
tux_pkg_kind tux_pkg_detect(void)
{
    if (access("/usr/bin/dnf5", F_OK) == 0 || access("/usr/bin/dnf", F_OK) == 0
        || access("/usr/bin/rpm", F_OK) == 0)
        return TUX_PKG_RPM;
    if (access("/usr/bin/apt-get", F_OK) == 0 || access("/usr/bin/dpkg", F_OK) == 0)
        return TUX_PKG_DEB;
    return TUX_PKG_NONE;
}

int tux_software_protected(const char *pkg)
{
    int i;

    if (pkg == NULL || pkg[0] == '\0')
        return 1;                       /*  an empty name is never safe to act on  */
    for (i = 0; never_remove[i] != NULL; i++)
        if (strcasecmp(pkg, never_remove[i]) == 0)
            return 1;
    return 0;
}

/* ------------------------------------------------------------------ */

typedef enum { PKG_NONE, PKG_DNF, PKG_APT } pkg_kind;

static pkg_kind detect_manager(char *cmd, size_t cap)
{
    static const struct { const char *path; pkg_kind kind; } candidates[] = {
        { "/usr/bin/dnf5",    PKG_DNF },
        { "/usr/bin/dnf",     PKG_DNF },
        { "/usr/bin/apt-get", PKG_APT },
        { NULL, PKG_NONE }
    };
    int i;

    /*  F_OK, not X_OK.  Under SELinux, asking "may I execute this?" is itself a
     *  permission check against the agent's domain, and it failed here on a
     *  perfectly ordinary Fedora machine: the agent has no execute rights on
     *  rpm_exec_t, so access(X_OK) said dnf did not exist and the whole feature
     *  reported "no supported package manager" on the distribution it was
     *  written for.  The agent never execs the package manager itself anyway --
     *  systemd does, in a separate unit -- so existence is the honest question
     *  and the only one that needs asking. */
    for (i = 0; candidates[i].path != NULL; i++) {
        if (access(candidates[i].path, F_OK) == 0) {
            snprintf(cmd, cap, "%s", candidates[i].path);
            return candidates[i].kind;
        }
    }
    cmd[0] = '\0';
    return PKG_NONE;
}

/*
 * A package name arrives over the network.  The server validates it, but a
 * client that trusts the server's validation is one server bug away from
 * passing an arbitrary string to a command line, so it is checked again here
 * against the same rule.
 */
static int name_is_sane(const char *s)
{
    size_t i;

    if (s == NULL || s[0] == '\0' || strlen(s) > 64)
        return 0;
    if (!((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')
          || (s[0] >= '0' && s[0] <= '9')))
        return 0;
    for (i = 0; s[i] != '\0'; i++) {
        char c = s[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
            || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '+' || c == '-')
            continue;
        return 0;
    }
    return 1;
}

/*
 * Run a command with no shell involved and return its exit status.
 *
 * execv rather than system(): a package name reaching a shell is a command
 * injection whatever the validation above says, and there is no reason to
 * involve a shell to run a program with fixed arguments.  -1 means the command
 * could not be run at all, which callers must not confuse with "it ran and said
 * no".
 */
static int run(char *const argv[], int quiet)
{
    pid_t pid;
    int   status;
    int   errpipe[2];
    int   child_errno = 0;

    /*  A close-on-exec pipe carries the child's errno back when execv fails.
     *
     *  Without it every failure to start a program looks the same from the
     *  parent -- one exit status, no reason -- and this cost real time here:
     *  "status 127" was equally consistent with the program being absent, the
     *  agent lacking permission to execute it, and the sandbox blocking the
     *  syscall, which are three different bugs with three different fixes.
     *  The pipe closes on a successful exec, so no data means the program ran. */
    if (pipe(errpipe) != 0)
        return -1;
    if (fcntl(errpipe[1], F_SETFD, FD_CLOEXEC) != 0) {
        close(errpipe[0]);
        close(errpipe[1]);
        return -1;
    }

    pid = fork();
    if (pid < 0) {
        close(errpipe[0]);
        close(errpipe[1]);
        return -1;
    }
    if (pid == 0) {
        int e;
        close(errpipe[0]);
        if (quiet) {
            int devnull = open("/dev/null", O_WRONLY);
            if (devnull >= 0) {
                dup2(devnull, STDOUT_FILENO);
                dup2(devnull, STDERR_FILENO);
                if (devnull > STDERR_FILENO)
                    close(devnull);
            }
        }
        execv(argv[0], argv);
        e = errno;
        if (write(errpipe[1], &e, sizeof(e)) != sizeof(e))
            _exit(127);
        _exit(127);
    }

    close(errpipe[1]);
    if (read(errpipe[0], &child_errno, sizeof(child_errno)) != (ssize_t)sizeof(child_errno))
        child_errno = 0;
    close(errpipe[0]);

    if (waitpid(pid, &status, 0) < 0)
        return -1;
    if (child_errno != 0) {
        tux_log(LOG_WARNING, "software: cannot run %s (%s)", argv[0], strerror(child_errno));
        return -1;
    }
    if (!WIFEXITED(status))
        return -1;
    return WEXITSTATUS(status);
}

/*
 * Whether a package is installed: 1 yes, 0 no, -1 could not tell.
 *
 * The third answer is the one that matters.  This returned a plain yes/no at
 * first, so a query that could not run at all -- SELinux refused to let the
 * agent execute rpm, which is exactly what happened -- came back as "not
 * installed".  For a required package that means trying to install something
 * already present, forever; for a prohibited one it means silently deciding
 * there is nothing to remove.  Both are wrong, and neither leaves a trace that
 * would lead anybody to the real cause.  "I do not know" has to be sayable.
 */
static int is_installed(pkg_kind kind, const char *pkg)
{
    char pkgbuf[72];

    snprintf(pkgbuf, sizeof(pkgbuf), "%s", pkg);
    if (kind == PKG_DNF) {
        char *argv[] = { (char *)"/usr/bin/rpm", (char *)"-q", pkgbuf, NULL };
        int   rc = run(argv, 1);
        if (rc < 0)
            return -1;                  /*  could not ask; run() has said why  */
        return rc == 0;
    } else {
        /*  dpkg-query exits 0 for a package it merely knows about, including one
         *  that has been removed but not purged, so the status has to be read
         *  rather than the exit code trusted. */
        char *argv[] = { (char *)"/usr/bin/dpkg-query", (char *)"-W",
                         (char *)"-f=${db:Status-Status}", pkgbuf, NULL };
        int   fds[2];
        pid_t pid;
        char  buf[64];
        ssize_t n;
        int   status;

        if (pipe(fds) != 0)
            return -1;
        pid = fork();
        if (pid < 0) {
            close(fds[0]);
            close(fds[1]);
            return -1;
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
        n = read(fds[0], buf, sizeof(buf) - 1);
        close(fds[0]);
        waitpid(pid, &status, 0);
        if (n < 0)
            return -1;
        buf[n < 0 ? 0 : n] = '\0';
        return strcmp(buf, "installed") == 0;
    }
}

/*
 * Run a package transaction in its own transient unit.
 *
 * Falls back to running it directly when systemd-run is unavailable (a
 * container, or a machine not running systemd).  The direct path will fail
 * under the agent's sandbox, and that failure is reported rather than worked
 * around -- quietly weakening the sandbox to make an install succeed would
 * trade a permanent protection for one operation.
 */
static int run_transaction(char *const *pkg_argv, int npkg_argv, const char *what)
{
    char       *argv[24];
    char        unitname[96];
    int         i = 0;
    int         j;
    int         rc;
    static unsigned long seq = 0;

    if (access("/usr/bin/systemd-run", F_OK) == 0) {
        snprintf(unitname, sizeof(unitname), "--unit=tuxdom-pkg-%lu-%lu",
                 (unsigned long)getpid(), seq++);
        argv[i++] = (char *)"/usr/bin/systemd-run";
        argv[i++] = (char *)unitname;
        argv[i++] = (char *)"--collect";        /*  do not leave a failed unit behind  */
        argv[i++] = (char *)"--wait";
        argv[i++] = (char *)"--quiet";
        /*  TimeoutStartSec, not RuntimeMaxSec.  systemd ignores RuntimeMaxSec on
         *  a Type=oneshot unit and says so in the journal -- which is exactly
         *  how this was caught: the ceiling on a package manager hanging against
         *  an unreachable mirror was being silently discarded, so the protection
         *  read correctly in the source and did nothing on the machine. */
        argv[i++] = (char *)"--property=Type=oneshot";
        argv[i++] = (char *)"--property=TimeoutStartSec=900";
    }
    for (j = 0; j < npkg_argv && i < (int)(sizeof(argv) / sizeof(argv[0])) - 1; j++)
        argv[i++] = pkg_argv[j];
    argv[i] = NULL;

    rc = run(argv, 1);
    if (rc != 0)
        tux_log(LOG_WARNING, "software: %s did not succeed (status %d)", what, rc);
    return rc;
}

/*
 * Do not retry a failing package endlessly.
 *
 * A package that is not in any configured repository fails every time, and a
 * check-in happens every few minutes.  Without a backoff, one typo in a policy
 * becomes a machine that runs a package-manager transaction -- and the network
 * traffic behind it -- every few minutes forever, across the whole fleet.
 * The failure is logged once and retried on a much slower cadence.
 */
#define FAIL_MEMORY 32
#define FAIL_RETRY_SECONDS (60 * 60)

static struct {
    char   pkg[65];
    time_t when;
} recent_failures[FAIL_MEMORY];

static int recently_failed(const char *pkg)
{
    time_t now = time(NULL);
    int    i;

    for (i = 0; i < FAIL_MEMORY; i++)
        if (recent_failures[i].pkg[0] != '\0' && strcmp(recent_failures[i].pkg, pkg) == 0)
            return (now - recent_failures[i].when) < FAIL_RETRY_SECONDS;
    return 0;
}

static void note_failure(const char *pkg)
{
    static int next = 0;

    snprintf(recent_failures[next].pkg, sizeof(recent_failures[next].pkg), "%s", pkg);
    recent_failures[next].when = time(NULL);
    next = (next + 1) % FAIL_MEMORY;
}

/* ------------------------------------------------------------------ */

/*
 * Whether one policy-named package is installed here: 1 yes, 0 no, -1 unknown.
 *
 * Exposed for the inventory, which reports to the server which required
 * packages are present.  It keeps the third answer for the same reason the
 * internal check does: an unknown reported as "no" becomes a compliance alarm
 * about a package that may well be installed, and a fleet of false alarms is
 * indistinguishable from a fleet with no alarms.
 */
int tux_software_installed(const tux_software *w)
{
    char        manager[TUX_MAX_PATH];
    pkg_kind    kind;
    const char *pkg;

    if (w == NULL)
        return -1;
    kind = detect_manager(manager, sizeof(manager));
    if (kind == PKG_NONE)
        return -1;
    pkg = (kind == PKG_DNF) ? w->fedora : w->debian;
    if (pkg == NULL || pkg[0] == '\0')
        pkg = w->name;
    if (!name_is_sane(pkg))
        return -1;
    return is_installed(kind, pkg);
}

/*
 * How often software is reconciled when the policy has NOT changed.
 *
 * Section 19: "If a user removes a required package, the agent may reinstall it
 * at the next policy application."  That cannot mean only when the policy
 * changes -- a policy that is correct and stable would then never be enforced
 * again, and a package removed by hand would stay removed forever on a fleet
 * whose console shows it as required.  It equally cannot mean every check-in:
 * that is an rpm query per named package every few minutes on every computer in
 * the organization, to answer a question whose answer almost never changes.
 *
 * Six hours is the compromise, and the reason to state it here rather than
 * bury it in a caller: a machine that drifts is corrected the same day, and a
 * machine that has not drifted costs nothing measurable.
 */
#define RECONCILE_SECONDS (6 * 60 * 60)

int tux_software_apply(const tux_policy *p, int policy_changed)
{
    static time_t last_run = 0;
    time_t        now = time(NULL);

    char     manager[TUX_MAX_PATH];
    pkg_kind kind;
    uint32_t n, i;
    int      changed = 0;

    if (p == NULL)
        return 0;
    if (!policy_changed && last_run != 0 && (now - last_run) < RECONCILE_SECONDS)
        return 0;
    n = tux_policy_software_count(p);
    if (n == 0) {
        last_run = now;
        return 0;
    }
    last_run = now;

    kind = detect_manager(manager, sizeof(manager));
    if (kind == PKG_NONE) {
        tux_log(LOG_WARNING, "software: policy names %u package(s) but no supported "
                            "package manager was found; nothing applied", (unsigned)n);
        return -1;
    }

    for (i = 0; i < n; i++) {
        const tux_software *w = tux_policy_software(p, i);
        const char        *pkg;
        int                installed;

        if (w == NULL)
            continue;

        pkg = (kind == PKG_DNF) ? w->fedora : w->debian;
        if (pkg == NULL || pkg[0] == '\0')
            pkg = w->name;

        if (!name_is_sane(pkg)) {
            tux_log(LOG_WARNING, "software: refusing to act on \"%s\" -- not a package name", pkg);
            continue;
        }

        installed = is_installed(kind, pkg);
        if (installed < 0) {
            /*  Do nothing rather than guess.  Acting on an unknown state is how
             *  an agent installs the same package every few minutes, or reports
             *  a prohibited package as absent because it could not look. */
            if (!recently_failed(pkg)) {
                tux_log(LOG_WARNING, "software: cannot tell whether %s is installed; "
                                    "leaving it alone", pkg);
                note_failure(pkg);
            }
            continue;
        }

        if (!w->prohibited) {
            if (installed)
                continue;
            if (recently_failed(pkg))
                continue;

            tux_log(LOG_NOTICE, "software: policy requires %s; installing", pkg);
            {
                char *argv[6];
                char  pkgbuf[72];
                int   k = 0;

                snprintf(pkgbuf, sizeof(pkgbuf), "%s", pkg);
                argv[k++] = manager;
                argv[k++] = (char *)"-y";
                argv[k++] = (char *)"install";
                argv[k++] = pkgbuf;
                argv[k]   = NULL;
                if (run_transaction(argv, k, "installing") == 0) {
                    tux_log(LOG_NOTICE, "software: installed %s", pkg);
                    changed++;
                } else {
                    note_failure(pkg);
                }
            }
            continue;
        }

        /*  Prohibited.  */
        if (!installed)
            continue;

        if (tux_software_protected(pkg) || tux_software_protected(w->name)) {
            tux_log(LOG_ERR, "software: policy prohibits %s, but removing it would break "
                            "this computer or make it unreachable; NOT removed", pkg);
            continue;
        }
        if (recently_failed(pkg))
            continue;

        /*  rpm -e / dpkg --remove, deliberately not dnf/apt: these refuse when
         *  another package depends on the target instead of removing that one
         *  too.  See the comment at the top of this file. */
        tux_log(LOG_NOTICE, "software: policy prohibits %s; removing", pkg);
        {
            char *argv[6];
            char  pkgbuf[72];
            int   k = 0;

            snprintf(pkgbuf, sizeof(pkgbuf), "%s", pkg);
            if (kind == PKG_DNF) {
                argv[k++] = (char *)"/usr/bin/rpm";
                argv[k++] = (char *)"-e";
            } else {
                argv[k++] = (char *)"/usr/bin/dpkg";
                argv[k++] = (char *)"--remove";
            }
            argv[k++] = pkgbuf;
            argv[k]   = NULL;
            if (run_transaction(argv, k, "removing") == 0) {
                tux_log(LOG_NOTICE, "software: removed %s", pkg);
                changed++;
            } else {
                tux_log(LOG_WARNING, "software: %s was not removed -- something else on this "
                                    "computer depends on it.  Remove the dependent software "
                                    "first, or take %s out of the policy.", pkg, pkg);
                note_failure(pkg);
            }
        }
    }

    return changed;
}
