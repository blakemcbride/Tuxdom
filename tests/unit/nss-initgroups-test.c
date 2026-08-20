/*
 * Regression test: _nss_tuxdom_initgroups_dyn must honour `limit`.
 *
 * Found by tests/fuzz/nss-fuzz.c.  The limit check used to sit inside the
 * "caller's array is full" branch, where both paths broke anyway -- so it was
 * dead code and `limit` was never enforced independently of the array size.
 *
 * glibc calls this with -1 or NGROUPS_MAX and the module caps replies at
 * TUX_MAX_GROUPS, so nothing in the current system reached it.  The module ABI
 * is shared with every other libc and every future caller, though, and a caller
 * that sized its array from `limit` and got more entries back would be the one
 * to find out.
 *
 * Built and run by tests/unit/Makefile; needs -Wl,--wrap=tux_call.
 */

#include <grp.h>
#include <nss.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../client/common/tux_proto.h"

enum nss_status _nss_tuxdom_initgroups_dyn(const char *, gid_t, long int *, long int *,
                                                 gid_t **, long int, int *);

static unsigned char g_reply[256];
static size_t        g_reply_len;

int __wrap_tux_call(const char *socket_path, uint16_t opcode,
                   const unsigned char *req, size_t req_len,
                   unsigned char *reply, size_t reply_cap, size_t *reply_len);

int __wrap_tux_call(const char *socket_path, uint16_t opcode,
                   const unsigned char *req, size_t req_len,
                   unsigned char *reply, size_t reply_cap, size_t *reply_len)
{
    size_t n = g_reply_len < reply_cap ? g_reply_len : reply_cap;
    (void)socket_path; (void)opcode; (void)req; (void)req_len;
    memcpy(reply, g_reply, n);
    *reply_len = n;
    return TUX_ST_OK;
}

static int failures;

static void ok(const char *what)   { printf("  PASS  %s\n", what); }
static void bad(const char *what)  { printf("  FAIL  %s\n", what); failures++; }

/* Little-endian, matching tux_put_u32 in common/tux_proto.c. */
static size_t put_u32(size_t at, uint32_t v)
{
    g_reply[at + 0] = (unsigned char)(v & 0xff);
    g_reply[at + 1] = (unsigned char)((v >> 8) & 0xff);
    g_reply[at + 2] = (unsigned char)((v >> 16) & 0xff);
    g_reply[at + 3] = (unsigned char)((v >> 24) & 0xff);
    return at + 4;
}

/* A reply carrying `n` distinct gids, none of them the primary group. */
static void reply_with(uint32_t n)
{
    size_t at = put_u32(0, n);
    uint32_t i;
    for (i = 0; i < n; i++)
        at = put_u32(at, 100000 + i);
    g_reply_len = at;
}

int main(void)
{
    long int start, size, limit;
    gid_t *groups;
    int err = 0;

    printf("nss initgroups_dyn limit handling\n");

    /* The case the fuzzer found: an array with room for eight, a caller that
     * will accept only two, and four groups on offer. */
    reply_with(4);
    size = 8;
    start = 0;
    limit = 2;
    groups = calloc((size_t)size, sizeof(gid_t));
    _nss_tuxdom_initgroups_dyn("mary", (gid_t)1889048193,
                                     &start, &size, &groups, limit, &err);
    if (start <= limit)
        ok("stops at limit when the array has room to spare");
    else {
        printf("        returned %ld entries for a limit of %ld\n", start, limit);
        bad("stops at limit when the array has room to spare");
    }
    free(groups);

    /* limit <= 0 means no limit: fill the array. */
    reply_with(4);
    size = 8;
    start = 0;
    groups = calloc((size_t)size, sizeof(gid_t));
    _nss_tuxdom_initgroups_dyn("mary", (gid_t)1889048193,
                                     &start, &size, &groups, 0, &err);
    if (start == 4)
        ok("limit of 0 means no limit");
    else {
        printf("        returned %ld entries, expected 4\n", start);
        bad("limit of 0 means no limit");
    }
    free(groups);

    /* The array is the tighter bound: never write past *size. */
    reply_with(10);
    size = 3;
    start = 0;
    groups = calloc((size_t)size, sizeof(gid_t));
    _nss_tuxdom_initgroups_dyn("mary", (gid_t)1889048193,
                                     &start, &size, &groups, 100, &err);
    if (start <= size)
        ok("never writes past the caller's array");
    else {
        printf("        returned %ld entries for an array of %ld\n", start, size);
        bad("never writes past the caller's array");
    }
    free(groups);

    /* A caller that hands us a *start already past the limit gets nothing
     * added -- and must not have it reduced either. */
    reply_with(4);
    size = 8;
    start = 5;
    limit = 2;
    groups = calloc((size_t)size, sizeof(gid_t));
    _nss_tuxdom_initgroups_dyn("mary", (gid_t)1889048193,
                                     &start, &size, &groups, limit, &err);
    if (start == 5)
        ok("leaves a *start already past the limit alone");
    else {
        printf("        *start moved from 5 to %ld\n", start);
        bad("leaves a *start already past the limit alone");
    }
    free(groups);

    printf(failures ? "\nFAILURES: %d\n" : "\nALL PASS (0 failures)\n", failures);
    return failures ? 1 : 0;
}
