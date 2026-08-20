/*
 * The policy version high-water mark.
 *
 * A signed policy proves the server wrote it.  It does not prove the server
 * wrote it recently -- yesterday's document is signed exactly as validly as
 * today's -- so without a record of how far this machine has already come, a
 * kept copy of an old policy is indistinguishable from the current one.  These
 * checks cover the record itself; tests/vm/disconnected-laptop-test.sh covers
 * the agent actually refusing to go backwards.
 *
 * Runs as root because it writes TUX_POLICY_SEEN_FILE under /var/lib.
 */

#include "tux_agent.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int failures;

static void check(int ok, const char *what)
{
    printf("  %s  %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok)
        failures++;
}

static void write_raw(const char *text)
{
    FILE *f = fopen(TUX_POLICY_SEEN_FILE, "w");
    if (f == NULL) {
        printf("  FAIL  could not write %s\n", TUX_POLICY_SEEN_FILE);
        failures++;
        return;
    }
    fputs(text, f);
    fclose(f);
}

int main(void)
{
    struct stat st;

    printf("== no mark yet\n");
    unlink(TUX_POLICY_SEEN_FILE);
    check(tux_policy_seen_version() == 0,
          "a machine that has never adopted a policy reports 0");

    printf("\n== recording and reading back\n");
    check(tux_policy_record_version(7) == 0, "version 7 recorded");
    check(tux_policy_seen_version() == 7, "version 7 read back");
    check(tux_policy_record_version(12) == 0, "version 12 recorded");
    check(tux_policy_seen_version() == 12, "the mark moves forward");

    /*  The mark is what the machine has SEEN, not what it prefers.  The agent
     *  decides whether going backwards is allowed -- it is, on the network
     *  path, because a server restored from backup legitimately reports an
     *  older version and every laptop must follow it rather than wedge. */
    check(tux_policy_record_version(3) == 0, "an older version can be recorded");
    check(tux_policy_seen_version() == 3,
          "recording is the caller's decision, not the file's");

    printf("\n== the mark is not readable by ordinary users\n");
    /*  It is not a secret, but it is a security-relevant record, and a file
     *  every user can read is a file somebody will eventually think they may
     *  also write. */
    check(stat(TUX_POLICY_SEEN_FILE, &st) == 0, "the mark exists");
    check((st.st_mode & 0077) == 0, "no group or world access");

    printf("\n== a damaged mark does not lock the machine out\n");
    /*  This decides which way the failure falls, so it is the check that
     *  matters most here.  A corrupt mark reading as "very high" would refuse
     *  every real policy and lock out every central user on the machine, with
     *  a message about versions that names nothing anybody can act on.
     *  Reading as 0 accepts what is on disk -- the same position as a machine
     *  that has never adopted a policy, which is recoverable. */
    write_raw("not a number\n");
    check(tux_policy_seen_version() == 0, "garbage reads as 0, not as a huge number");

    write_raw("");
    check(tux_policy_seen_version() == 0, "an empty mark reads as 0");

    write_raw("-5\n");
    check(tux_policy_seen_version() == 0, "a negative mark reads as 0");

    printf("\n== a missing mark file is not an error\n");
    unlink(TUX_POLICY_SEEN_FILE);
    check(tux_policy_seen_version() == 0,
          "an agent upgraded from a version without this file starts from 0");

    printf("\n%s  (%d failure%s)\n", failures == 0 ? "OK" : "FAILED",
           failures, failures == 1 ? "" : "s");
    return failures == 0 ? 0 : 1;
}
