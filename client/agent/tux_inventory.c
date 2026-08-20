/*
 * What this computer is, reported at check-in.
 *
 * Version 2 plan section 22.  The list is modest on purpose -- "avoid
 * hardware-management detail that does not help normal administration" -- and
 * everything here answers a question an administrator actually asks: can this
 * machine run what we need, is it nearly full, is it still being used, is its
 * agent current.
 *
 * CHEAP FACTS EVERY TIME, EXPENSIVE FACTS RARELY
 *
 * The split down the middle of this file is the important part.  CPU count,
 * memory, disk usage and the primary address are three system calls and a file
 * read; they go with every check-in, which is every five minutes.
 *
 * Counting installed packages and asking whether security updates are waiting
 * are not like that.  The first enumerates the whole package database; the
 * second reaches the network and talks to every configured repository.  Doing
 * either every five minutes on every computer in an organization is a
 * self-inflicted denial of service against your own mirror, and it would show
 * up as this agent being the reason the machines are slow.  They run at most
 * once every six hours, and the last answer is reported in between.
 *
 * A stale package count is a fine thing to have.  An agent that hammers the
 * network to keep it fresh is not.
 */

#include "tux_agent.h"

#include <jansson.h>

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/statvfs.h>
#include <sys/sysinfo.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

/*  Expensive facts are refreshed no more often than this. */
#define SLOW_FACTS_SECONDS (6 * 60 * 60)

static int    cached_package_count   = -1;
static int    cached_security_count  = -1;
static time_t cached_at              = 0;

/* ------------------------------------------------------------------ */

/*
 * The first address that could actually be used to reach this machine.
 *
 * Loopback is skipped, and so is an interface that is down.  This deliberately
 * reports one address rather than all of them: section 22 asks for "primary IP
 * addresses" to help an administrator recognise a machine, not to be a network
 * inventory, and a list of six addresses from bridges and container interfaces
 * makes the answer harder to use rather than more complete.
 */
static void primary_ip(char *out, size_t cap)
{
    struct ifaddrs *ifs = NULL, *p;

    out[0] = '\0';
    if (getifaddrs(&ifs) != 0)
        return;

    for (p = ifs; p != NULL; p = p->ifa_next) {
        if (p->ifa_addr == NULL || p->ifa_addr->sa_family != AF_INET)
            continue;
        if ((p->ifa_flags & IFF_UP) == 0 || (p->ifa_flags & IFF_LOOPBACK) != 0)
            continue;
        {
            struct sockaddr_in *sin = (struct sockaddr_in *)(void *)p->ifa_addr;
            if (inet_ntop(AF_INET, &sin->sin_addr, out, (socklen_t)cap) != NULL)
                break;
        }
    }
    freeifaddrs(ifs);
}

/*  The CPU's name, from the first "model name" line /proc/cpuinfo offers. */
static void cpu_model(char *out, size_t cap)
{
    FILE *f;
    char  line[256];

    out[0] = '\0';
    f = fopen("/proc/cpuinfo", "r");
    if (f == NULL)
        return;
    while (fgets(line, sizeof(line), f) != NULL) {
        char *colon;
        if (strncmp(line, "model name", 10) != 0 && strncmp(line, "Model", 5) != 0)
            continue;
        colon = strchr(line, ':');
        if (colon == NULL)
            continue;
        colon++;
        while (*colon == ' ' || *colon == '\t')
            colon++;
        snprintf(out, cap, "%s", colon);
        {   /*  strip the newline  */
            size_t n = strlen(out);
            while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r'))
                out[--n] = '\0';
        }
        break;
    }
    fclose(f);
}

/*
 * Run a command and return the number of lines it printed.
 *
 * Returns -1 when the command could not be run or did not finish, which the
 * caller must keep distinct from zero -- "no packages" and "I could not count"
 * are different answers, and reporting the second as the first is how a
 * dashboard ends up confidently wrong.
 */
static int count_lines(char *const argv[], int accept_status)
{
    int   fds[2];
    pid_t pid;
    int   status;
    int   lines = 0;
    char  buf[4096];
    ssize_t n;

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
    while ((n = read(fds[0], buf, sizeof(buf))) > 0) {
        ssize_t i;
        for (i = 0; i < n; i++)
            if (buf[i] == '\n')
                lines++;
    }
    close(fds[0]);
    if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status))
        return -1;
    if (WEXITSTATUS(status) != 0 && WEXITSTATUS(status) != accept_status)
        return -1;
    return lines;
}

/*
 * Count output lines containing both substrings.
 *
 * Returns -1 when the command could not be run, which must stay distinct from
 * zero: "no security updates" and "I could not ask" are different answers and
 * only one of them is reassuring.
 */
static int count_matching(char *const argv[], const char *a, const char *b)
{
    int   fds[2];
    pid_t pid;
    int   status;
    int   hits = 0;
    char  line[1024];
    size_t len = 0;
    char  buf[4096];
    ssize_t n, i;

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
    while ((n = read(fds[0], buf, sizeof(buf))) > 0) {
        for (i = 0; i < n; i++) {
            if (buf[i] == '\n' || len == sizeof(line) - 1) {
                line[len] = '\0';
                if (strstr(line, a) != NULL && strstr(line, b) != NULL)
                    hits++;
                len = 0;
            } else {
                line[len++] = buf[i];
            }
        }
    }
    if (len > 0) {
        line[len] = '\0';
        if (strstr(line, a) != NULL && strstr(line, b) != NULL)
            hits++;
    }
    close(fds[0]);
    if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status))
        return -1;
    if (WEXITSTATUS(status) != 0)
        return -1;
    return hits;
}

/*
 * Refresh the facts that cost something, if enough time has passed.
 */
static void refresh_slow_facts(void)
{
    time_t now = time(NULL);

    if (cached_at != 0 && (now - cached_at) < SLOW_FACTS_SECONDS)
        return;
    cached_at = now;

    if (access("/usr/bin/rpm", F_OK) == 0) {
        char *argv[] = { (char *)"/usr/bin/rpm", (char *)"-qa", NULL };
        cached_package_count = count_lines(argv, 0);
    } else if (access("/usr/bin/dpkg-query", F_OK) == 0) {
        char *argv[] = { (char *)"/usr/bin/dpkg-query", (char *)"-f=${binary:Package}\n",
                         (char *)"-W", NULL };
        cached_package_count = count_lines(argv, 0);
    }

    /*  Security updates.  dnf exits 100 when updates are available and 0 when
     *  none are, so 100 is a success here rather than a failure -- reading it
     *  as an error would report every machine that HAS updates as one that
     *  could not be asked. */
    if (access("/usr/bin/apt-get", F_OK) == 0) {
        /*  Debian and Ubuntu.
         *
         *  This branch did not exist, and its absence did not look like a bug:
         *  the count simply stayed at its initial value and the console showed
         *  "0 security updates waiting" for every Debian machine in the fleet.
         *  Not a measurement -- the absence of one, reported as a clean result.
         *  Exactly the shape of the disk and CPU failures found earlier: a
         *  compliance rule whose input is never collected reports everything as
         *  fine.
         *
         *  -s is a simulation: it resolves what WOULD be upgraded and installs
         *  nothing.  Lines begin "Inst <package> ..." and name the origin, so
         *  the security ones can be counted without parsing a package format.
         */
        char *argv[] = { (char *)"/usr/bin/apt-get", (char *)"-s",
                         (char *)"-o", (char *)"Debug::NoLocking=true",
                         (char *)"upgrade", NULL };
        cached_security_count = count_matching(argv, "Inst ", "security");
    } else if (access("/usr/bin/dnf5", F_OK) == 0 || access("/usr/bin/dnf", F_OK) == 0) {
        char *argv[] = { (char *)(access("/usr/bin/dnf5", F_OK) == 0
                                  ? "/usr/bin/dnf5" : "/usr/bin/dnf"),
                         (char *)"-q", (char *)"--security", (char *)"check-update", NULL };
        int n = count_lines(argv, 100);
        /*  dnf prints a header line before the list, so the count is one less
         *  than the lines.  A negative result stays negative: "could not ask"
         *  must not collapse into "none waiting", which would report an
         *  unreachable machine as fully patched.  (It did, briefly -- the clamp
         *  that fixed a display detail undid the distinction the line above it
         *  exists to preserve.) */
        if (n < 0)
            cached_security_count = -1;
        else
            cached_security_count = n > 0 ? n - 1 : 0;
    }
}

/* ------------------------------------------------------------------ */

void tux_inventory_add(void *req_json)
{
    json_t *req = (json_t *)req_json;
    struct utsname un;
    struct statvfs vfs;
    struct sysinfo si;
    char   buf[256];
    long   ncpu;

    if (req == NULL)
        return;

    if (uname(&un) == 0)
        json_object_set_new(req, "architecture", json_string(un.machine));

    ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu > 0)
        json_object_set_new(req, "cpuCount", json_integer(ncpu));

    cpu_model(buf, sizeof(buf));
    if (buf[0] != '\0') {
        json_object_set_new(req, "cpuModel", json_string(buf));
    } else {
        static int complained = 0;
        if (!complained) {
            tux_log(LOG_WARNING, "inventory: could not read the CPU model from /proc/cpuinfo");
            complained = 1;
        }
    }

    {
        long pages = sysconf(_SC_PHYS_PAGES);
        long psize = sysconf(_SC_PAGE_SIZE);
        if (pages > 0 && psize > 0)
            json_object_set_new(req, "memoryBytes", json_integer((json_int_t)pages * psize));
    }

    /*  The root filesystem.  Not every mount: an administrator asking "which
     *  machines are nearly full" means the one that stops the machine working,
     *  and a per-mount report is a different, larger feature. */
    /*  A failure here is logged rather than passed over.  When these fields
     *  first arrived empty from a machine that obviously had a disk, nothing in
     *  any log said why, and the silence cost more time than the bug: an
     *  omitted fact and a fact that is genuinely absent look identical on the
     *  server, and the compliance rule that depends on it reports "fine". */
    if (statvfs("/", &vfs) != 0) {
        static int complained = 0;
        if (!complained) {
            tux_log(LOG_WARNING, "inventory: cannot read disk usage for / (%s); "
                                "free-space reporting and the nearly-full check "
                                "will have nothing to work with", strerror(errno));
            complained = 1;
        }
    } else {
        json_int_t total = (json_int_t)vfs.f_blocks * vfs.f_frsize;
        /*  f_bavail, not f_bfree: the reserved blocks are not available to
         *  anything an administrator can run, so counting them as free reports
         *  a machine as healthy while ordinary writes are already failing. */
        json_int_t avail = (json_int_t)vfs.f_bavail * vfs.f_frsize;
        json_object_set_new(req, "storageBytes", json_integer(total));
        json_object_set_new(req, "storageFreeBytes", json_integer(avail));
    }

    primary_ip(buf, sizeof(buf));
    if (buf[0] != '\0')
        json_object_set_new(req, "primaryIp", json_string(buf));

    if (sysinfo(&si) == 0)
        json_object_set_new(req, "bootedSecondsAgo", json_integer((json_int_t)si.uptime));

    refresh_slow_facts();
    if (cached_package_count >= 0)
        json_object_set_new(req, "packageCount", json_integer(cached_package_count));
    if (cached_security_count >= 0)
        json_object_set_new(req, "securityUpdates", json_integer(cached_security_count));
}

/*
 * Which of the packages policy names are installed on this computer.
 *
 * Only the ones policy mentions.  The server needs this to answer "is required
 * software missing", and sending the machine's entire package list to answer
 * that would be thousands of names per check-in for a question about three.
 */
void tux_inventory_add_packages(void *req_json, const tux_policy *p)
{
    json_t  *req = (json_t *)req_json;
    json_t  *arr;
    uint32_t n, i;

    if (req == NULL || p == NULL)
        return;
    n = tux_policy_software_count(p);
    if (n == 0)
        return;

    arr = json_array();
    if (arr == NULL)
        return;

    for (i = 0; i < n; i++) {
        const tux_software *w = tux_policy_software(p, i);
        int state;
        if (w == NULL || w->prohibited)
            continue;
        state = tux_software_installed(w);
        if (state < 0) {
            /*  An incomplete answer is worse than no answer here.  The server
             *  treats a required package absent from this list as missing, so
             *  sending a partial list because one query failed would raise a
             *  compliance alarm about a package that is very likely installed.
             *  Say nothing, and the server keeps what it last knew. */
            json_decref(arr);
            return;
        }
        if (state > 0)
            json_array_append_new(arr, json_string(w->name));
    }
    json_object_set_new(req, "policyPackages", arr);
}
