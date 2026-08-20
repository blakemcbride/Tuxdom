/*
 * Fuzz target for libnss_tuxdom.
 *
 * IMPLEMENTATION-PLAN.md ranks the NSS module as risk #1 -- "highest severity,
 * highest likelihood" -- and names a fuzz target as one of four mitigations.
 * This is it.  The other three (the section 4.2 rules, "files"-first ordering,
 * and the userdb alternative held in reserve) were built long ago.
 *
 * WHY THIS SURFACE
 *
 * The module is dlopen'd into every process that resolves a user, including
 * setuid ones, so a memory-safety defect here is a local privilege escalation
 * inside a library root runs.  What gets fuzzed is the part the plan names:
 * buffer packing and ERANGE handling, "where NSS modules classically corrupt
 * memory".  glibc calls these functions with a caller-supplied buffer that may
 * be too small, repeatedly, growing it each time -- so the interesting inputs
 * are (reply, buffer size) pairs, especially sizes that fall in the middle of a
 * string or a pointer array.
 *
 * The socket protocol is fuzzed only as the vehicle for that.  A malicious
 * local user cannot impersonate the agent -- nss.sock is answered by a
 * root-owned process -- so the threat is a buggy or compromised agent and
 * ordinary corruption, not an attacker choosing the bytes.  Robustness against
 * a malformed reply is still required: NSS must never corrupt its caller.
 *
 * HOW THE REPLY IS INJECTED
 *
 * tux_call() is the single point where data enters the module, and it is
 * replaced at link time with -Wl,--wrap=tux_call.  The module under test is
 * therefore compiled exactly as it ships: no test hooks, no #ifdefs, nothing
 * that could make the fuzzed code differ from the shipped code.
 *
 * WHAT IS CHECKED
 *
 * ASan catches writes outside the caller's buffer, which is the defect class
 * that matters most -- and the buffer is malloc'd at exactly the requested size
 * so that a one-byte overrun is a heap-buffer-overflow rather than slack in a
 * static array.  On top of that, check_* below assert the contract glibc
 * relies on: on success every pointer returned points inside the caller's
 * buffer and is NUL-terminated inside it, and on overflow the status is
 * TRYAGAIN with ERANGE.  A module that returned success while pointing at its
 * own stack would pass a crash-only fuzzer and destroy its caller.
 *
 * DRIVERS
 *
 * The body is LLVMFuzzerTestOneInput, so this builds as a libFuzzer target
 * where clang is available (coverage-guided, the better tool).  Where it is
 * not, TUX_STANDALONE_FUZZ compiles a driver that replays the committed corpus
 * and then mutates: structure-aware generation plus random bytes.  For a
 * surface this small and this structured the difference matters less than it
 * would elsewhere, but the libFuzzer build should be preferred when possible.
 */

#include <assert.h>
#include <errno.h>
#include <grp.h>
#include <nss.h>
#include <pwd.h>
#include <shadow.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../client/common/tux_proto.h"

/* The module exports these to glibc by name; there is no header, because
 * nothing else in the tree calls them.  Declared here rather than adding a
 * header to the shipping source, which would exist only for the test. */
enum nss_status _nss_tuxdom_getpwnam_r(const char *, struct passwd *, char *, size_t, int *);
enum nss_status _nss_tuxdom_getpwuid_r(uid_t, struct passwd *, char *, size_t, int *);
enum nss_status _nss_tuxdom_setpwent(int);
enum nss_status _nss_tuxdom_endpwent(void);
enum nss_status _nss_tuxdom_getpwent_r(struct passwd *, char *, size_t, int *);
enum nss_status _nss_tuxdom_getspnam_r(const char *, struct spwd *, char *, size_t, int *);
enum nss_status _nss_tuxdom_getgrnam_r(const char *, struct group *, char *, size_t, int *);
enum nss_status _nss_tuxdom_getgrgid_r(gid_t, struct group *, char *, size_t, int *);
enum nss_status _nss_tuxdom_setgrent(int);
enum nss_status _nss_tuxdom_endgrent(void);
enum nss_status _nss_tuxdom_getgrent_r(struct group *, char *, size_t, int *);
enum nss_status _nss_tuxdom_initgroups_dyn(const char *, gid_t, long int *, long int *,
                                                 gid_t **, long int, int *);

/* ------------------------------------------------------------------ */
/* The wrapped transport                                                */
/* ------------------------------------------------------------------ */

static const unsigned char *g_reply;
static size_t               g_reply_len;
static int                  g_status;

int __wrap_tux_call(const char *socket_path, uint16_t opcode,
                   const unsigned char *req, size_t req_len,
                   unsigned char *reply, size_t reply_cap, size_t *reply_len);

int __wrap_tux_call(const char *socket_path, uint16_t opcode,
                   const unsigned char *req, size_t req_len,
                   unsigned char *reply, size_t reply_cap, size_t *reply_len)
{
    size_t n;

    (void)socket_path; (void)opcode; (void)req; (void)req_len;

    if (g_status != TUX_ST_OK)
        return g_status;

    n = g_reply_len < reply_cap ? g_reply_len : reply_cap;
    if (n > 0)
        memcpy(reply, g_reply, n);
    *reply_len = n;
    return TUX_ST_OK;
}

/* ------------------------------------------------------------------ */
/* Contract checks                                                      */
/* ------------------------------------------------------------------ */

/* Is s a NUL-terminated string living entirely inside the caller's buffer? */
static void check_in_buffer(const char *s, const char *buf, size_t buflen, const char *what)
{
    size_t i;

    if (s == NULL) {
        fprintf(stderr, "CONTRACT: %s is NULL after NSS_STATUS_SUCCESS\n", what);
        abort();
    }
    if (s < buf || s >= buf + buflen) {
        fprintf(stderr, "CONTRACT: %s points outside the caller's buffer\n", what);
        abort();
    }
    for (i = (size_t)(s - buf); i < buflen; i++) {
        if (buf[i] == '\0')
            return;
    }
    fprintf(stderr, "CONTRACT: %s is not NUL-terminated inside the buffer\n", what);
    abort();
}

static void check_overflow_status(enum nss_status st, int err, const char *what)
{
    if (st == NSS_STATUS_TRYAGAIN && err != ERANGE) {
        fprintf(stderr, "CONTRACT: %s returned TRYAGAIN with errno %d, expected ERANGE\n",
                what, err);
        abort();
    }
}

/* ------------------------------------------------------------------ */

/* Buffer sizes chosen to land inside strings and pointer arrays, not just
 * at comfortable boundaries.  Size 1 and 2 are deliberate: every reply
 * overflows them, so they exercise the ERANGE path on every field. */
static const size_t BUFSIZES[] = {
    1, 2, 3, 5, 7, 8, 9, 15, 16, 17, 23, 31, 32, 33, 47, 63, 64, 65,
    96, 127, 128, 200, 255, 256, 512, 1024, 4096
};
#define NBUFSIZES (sizeof(BUFSIZES) / sizeof(BUFSIZES[0]))

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    unsigned op, szsel, stsel, aux;
    size_t buflen;
    char *buf;
    int err = 0;
    enum nss_status st;

    if (size < 5)
        return 0;

    op    = data[0] % 7;
    szsel = data[1] % NBUFSIZES;
    stsel = data[2];
    aux   = data[3];
    g_reply     = data + 4;
    g_reply_len = size - 4;

    /* Mostly answer OK -- the non-OK paths are shallow and already covered by
     * the unit tests, and spending fuzzer time there would starve the packer. */
    g_status = (stsel < 240) ? TUX_ST_OK
             : (stsel < 246) ? TUX_ST_NOTFOUND
             : (stsel < 252) ? TUX_ST_UNAVAIL
                             : TUX_ST_ERROR;

    buflen = BUFSIZES[szsel];
    buf = (char *)malloc(buflen);       /* exact size: ASan guards both ends */
    if (buf == NULL)
        return 0;
    memset(buf, 0, buflen);

    switch (op) {
    case 0: {
        struct passwd pw;
        memset(&pw, 0, sizeof(pw));
        st = _nss_tuxdom_getpwnam_r("mary", &pw, buf, buflen, &err);
        check_overflow_status(st, err, "getpwnam_r");
        if (st == NSS_STATUS_SUCCESS) {
            check_in_buffer(pw.pw_name,   buf, buflen, "pw_name");
            check_in_buffer(pw.pw_passwd, buf, buflen, "pw_passwd");
            check_in_buffer(pw.pw_gecos,  buf, buflen, "pw_gecos");
            check_in_buffer(pw.pw_dir,    buf, buflen, "pw_dir");
            check_in_buffer(pw.pw_shell,  buf, buflen, "pw_shell");
        }
        break;
    }
    case 1: {
        struct passwd pw;
        memset(&pw, 0, sizeof(pw));
        st = _nss_tuxdom_getpwuid_r((uid_t)1879048193, &pw, buf, buflen, &err);
        check_overflow_status(st, err, "getpwuid_r");
        if (st == NSS_STATUS_SUCCESS) {
            check_in_buffer(pw.pw_name,   buf, buflen, "pw_name");
            check_in_buffer(pw.pw_passwd, buf, buflen, "pw_passwd");
            check_in_buffer(pw.pw_gecos,  buf, buflen, "pw_gecos");
            check_in_buffer(pw.pw_dir,    buf, buflen, "pw_dir");
            check_in_buffer(pw.pw_shell,  buf, buflen, "pw_shell");
        }
        break;
    }
    case 2: {
        struct group gr;
        memset(&gr, 0, sizeof(gr));
        st = _nss_tuxdom_getgrnam_r("accounting", &gr, buf, buflen, &err);
        check_overflow_status(st, err, "getgrnam_r");
        if (st == NSS_STATUS_SUCCESS) {
            size_t i;
            check_in_buffer(gr.gr_name,   buf, buflen, "gr_name");
            check_in_buffer(gr.gr_passwd, buf, buflen, "gr_passwd");
            if ((char *)gr.gr_mem < buf || (char *)gr.gr_mem >= buf + buflen) {
                fprintf(stderr, "CONTRACT: gr_mem array is outside the caller's buffer\n");
                abort();
            }
            for (i = 0; gr.gr_mem[i] != NULL; i++) {
                if ((char *)&gr.gr_mem[i + 1] > buf + buflen) {
                    fprintf(stderr, "CONTRACT: gr_mem is not NULL-terminated inside the buffer\n");
                    abort();
                }
                check_in_buffer(gr.gr_mem[i], buf, buflen, "gr_mem[i]");
            }
        }
        break;
    }
    case 3: {
        struct group gr;
        memset(&gr, 0, sizeof(gr));
        st = _nss_tuxdom_getgrgid_r((gid_t)1889048193, &gr, buf, buflen, &err);
        check_overflow_status(st, err, "getgrgid_r");
        if (st == NSS_STATUS_SUCCESS) {
            size_t i;
            check_in_buffer(gr.gr_name,   buf, buflen, "gr_name");
            check_in_buffer(gr.gr_passwd, buf, buflen, "gr_passwd");
            if ((char *)gr.gr_mem < buf || (char *)gr.gr_mem >= buf + buflen) {
                fprintf(stderr, "CONTRACT: gr_mem array is outside the caller's buffer\n");
                abort();
            }
            for (i = 0; gr.gr_mem[i] != NULL; i++)
                check_in_buffer(gr.gr_mem[i], buf, buflen, "gr_mem[i]");
        }
        break;
    }
    case 4: {
        struct spwd sp;
        memset(&sp, 0, sizeof(sp));
        st = _nss_tuxdom_getspnam_r("mary", &sp, buf, buflen, &err);
        check_overflow_status(st, err, "getspnam_r");
        if (st == NSS_STATUS_SUCCESS) {
            check_in_buffer(sp.sp_namp, buf, buflen, "sp_namp");
            check_in_buffer(sp.sp_pwdp, buf, buflen, "sp_pwdp");
        }
        break;
    }
    case 5: {
        /* initgroups_dyn writes into the CALLER's gid array, which is a
         * different corruption surface from the string packer: the module must
         * respect *size and limit and never grow the array itself. */
        long int start, arrsize, limit;
        gid_t *groups;
        long int before;

        arrsize = (long int)(1 + (aux % 16));
        start   = (long int)((aux >> 4) % (unsigned)arrsize);
        limit   = (aux & 0x80) ? (long int)(1 + (aux % 12)) : 0;

        groups = (gid_t *)malloc((size_t)arrsize * sizeof(gid_t));
        if (groups == NULL)
            break;
        memset(groups, 0, (size_t)arrsize * sizeof(gid_t));
        before = start;

        st = _nss_tuxdom_initgroups_dyn("mary", (gid_t)1889048193,
                                              &start, &arrsize, &groups, limit, &err);
        (void)st;
        if (start < before) {
            fprintf(stderr, "CONTRACT: initgroups_dyn decreased *start\n");
            abort();
        }
        if (start > arrsize) {
            fprintf(stderr, "CONTRACT: initgroups_dyn wrote past *size (%ld > %ld)\n",
                    start, arrsize);
            abort();
        }
        /* The module must not push *start past limit.  It cannot undo a
         * caller that already handed it a *start above the limit, so the
         * bound is whichever of the two was larger on entry -- asserting
         * plain "start <= limit" would blame the module for the caller. */
        if (limit > 0 && start > (before > limit ? before : limit)) {
            fprintf(stderr, "CONTRACT: initgroups_dyn raised *start past limit "
                            "(%ld > %ld, entered at %ld)\n", start, limit, before);
            abort();
        }
        free(groups);
        break;
    }
    default: {
        /* Enumeration: glibc calls these in a loop, and the module must not
         * carry state across a failed unpack. */
        struct passwd pw;
        struct group gr;
        memset(&pw, 0, sizeof(pw));
        memset(&gr, 0, sizeof(gr));
        _nss_tuxdom_setpwent(0);
        st = _nss_tuxdom_getpwent_r(&pw, buf, buflen, &err);
        check_overflow_status(st, err, "getpwent_r");
        if (st == NSS_STATUS_SUCCESS)
            check_in_buffer(pw.pw_name, buf, buflen, "pw_name");
        _nss_tuxdom_endpwent();

        _nss_tuxdom_setgrent(0);
        st = _nss_tuxdom_getgrent_r(&gr, buf, buflen, &err);
        check_overflow_status(st, err, "getgrent_r");
        if (st == NSS_STATUS_SUCCESS)
            check_in_buffer(gr.gr_name, buf, buflen, "gr_name");
        _nss_tuxdom_endgrent();
        break;
    }
    }

    free(buf);
    return 0;
}

/* ------------------------------------------------------------------ */
/* Standalone driver                                                    */
/* ------------------------------------------------------------------ */

#ifdef TUX_STANDALONE_FUZZ

/* xorshift, so a run is reproducible from its seed and a finding can be
 * replayed without the corpus file. */
static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;

static uint64_t rnd(void)
{
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return rng_state;
}

/* The wire format is little-endian (tux_put_u32 in common/tux_proto.c).  Getting
 * this backwards is not a cosmetic error: every count and every id comes out
 * byte-swapped, so a generated reply is rejected in its first four bytes and
 * the fuzzer exercises nothing but the early-rejection path while reporting
 * millions of clean executions. */
static size_t put_u32(uint8_t *p, size_t at, uint32_t v)
{
    p[at + 0] = (uint8_t)(v & 0xff);        p[at + 1] = (uint8_t)((v >> 8) & 0xff);
    p[at + 2] = (uint8_t)((v >> 16) & 0xff); p[at + 3] = (uint8_t)((v >> 24) & 0xff);
    return at + 4;
}

static size_t put_str(uint8_t *p, size_t at, size_t cap, size_t len, int terminate)
{
    size_t i;
    for (i = 0; i < len && at < cap; i++)
        p[at++] = (uint8_t)('a' + (rnd() % 26));
    if (terminate && at < cap)
        p[at++] = 0;
    return at;
}

/*
 * Structure-aware generation.
 *
 * Purely random bytes almost never survive the length-prefixed reply reader, so
 * they would exercise the rejection path over and over and never reach the
 * packer -- which is the code this target exists for.  These build replies that
 * are shaped correctly and wrong in one specific way: a string that runs to the
 * end without a terminator, a member count that disagrees with what follows, a
 * field truncated mid-way.
 */
static size_t generate(uint8_t *out, size_t cap)
{
    size_t at = 4;
    unsigned kind = (unsigned)(rnd() % 3);
    unsigned flaw = (unsigned)(rnd() % 5);
    uint32_t count, i;

    /* Pair the reply shape with an entry point that parses it most of the
     * time.  Choosing them independently means a well-formed group reply is
     * usually handed to getpwnam_r, which rejects it in the first few bytes --
     * so the packer, which is what this target exists to exercise, is reached
     * far less often than the execution count suggests. */
    if ((rnd() & 3) != 0)
        out[0] = (uint8_t)(kind == 0 ? (rnd() & 1)            /* passwd ops */
                         : kind == 1 ? 2 + (rnd() % 2)        /* group ops  */
                                     : 5);                    /* initgroups */
    else
        out[0] = (uint8_t)(rnd() % 7);
    out[1] = (uint8_t)rnd();
    out[2] = (uint8_t)(rnd() % 256);
    out[3] = (uint8_t)rnd();                                  /* bit 7 enables limit */

    switch (kind) {
    case 0:   /* passwd: u32 uid, u32 gid, five strings */
        at = put_u32(out, at, (uint32_t)rnd());
        at = put_u32(out, at, (uint32_t)rnd());
        for (i = 0; i < 5; i++) {
            size_t len = (size_t)(rnd() % 40);
            int term = !(flaw == 1 && i == 4);      /* last string unterminated */
            at = put_str(out, at, cap, len, term);
            if (flaw == 2 && i == 2)
                return at;                           /* truncated mid-record */
        }
        break;
    case 1:   /* group: u32 gid, name, passwd, u32 count, count members */
        at = put_u32(out, at, (uint32_t)rnd());
        at = put_str(out, at, cap, (size_t)(rnd() % 24), 1);
        at = put_str(out, at, cap, (size_t)(rnd() % 8), 1);
        count = (uint32_t)(rnd() % 40);
        if (flaw == 3)
            count = (uint32_t)(rnd() % 100000);      /* count disagrees wildly */
        at = put_u32(out, at, count);
        for (i = 0; i < count && at < cap; i++) {
            at = put_str(out, at, cap, (size_t)(rnd() % 20), !(flaw == 1 && i + 1 == count));
            if (flaw == 2 && i == count / 2)
                return at;
        }
        break;
    default:  /* initgroups: u32 count, count gids */
        count = (uint32_t)(rnd() % 200);
        if (flaw == 3)
            count = (uint32_t)(rnd() % 100000);
        at = put_u32(out, at, count);
        for (i = 0; i < count && at + 4 <= cap; i++)
            at = put_u32(out, at, (uint32_t)rnd());
        break;
    }

    if (flaw == 4 && at > 4)
        at -= 1 + (rnd() % 3);                       /* clip the tail */
    return at;
}

static void run_file(const char *path)
{
    uint8_t buf[TUX_MAX_MSG + 16];
    FILE *f = fopen(path, "rb");
    size_t n;

    if (f == NULL) {
        fprintf(stderr, "cannot open %s\n", path);
        return;
    }
    n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    LLVMFuzzerTestOneInput(buf, n);
}

int main(int argc, char **argv)
{
    long iterations = 2000000;
    const char *corpus = NULL;
    uint8_t buf[TUX_MAX_MSG + 16];
    long i;
    int a;

    for (a = 1; a < argc; a++) {
        if (strcmp(argv[a], "-n") == 0 && a + 1 < argc)
            iterations = atol(argv[++a]);
        else if (strcmp(argv[a], "-seed") == 0 && a + 1 < argc)
            rng_state = (uint64_t)atoll(argv[++a]) | 1ULL;
        else if (strcmp(argv[a], "-corpus") == 0 && a + 1 < argc)
            corpus = argv[++a];
        else
            run_file(argv[a]);          /* replay one case */
    }

    if (corpus != NULL) {
        /* Replay the committed corpus first: these are the cases previous runs
         * found interesting, and a regression should be caught in the first
         * second rather than after an hour of mutation. */
        char cmd[1024];
        FILE *p;
        snprintf(cmd, sizeof(cmd), "ls -1 '%s'/* 2>/dev/null", corpus);
        p = popen(cmd, "r");
        if (p != NULL) {
            char line[512];
            long n = 0;
            while (fgets(line, sizeof(line), p) != NULL) {
                line[strcspn(line, "\n")] = 0;
                run_file(line);
                n++;
            }
            pclose(p);
            printf("corpus: %ld case(s) replayed clean\n", n);
        }
    }

    for (i = 0; i < iterations; i++) {
        size_t n;
        if ((rnd() & 7) == 0) {
            /* Pure random, so the structured generator's blind spots are not
             * the fuzzer's blind spots too. */
            n = 5 + (size_t)(rnd() % 512);
            if (n > sizeof(buf)) n = sizeof(buf);
            for (size_t k = 0; k < n; k++)
                buf[k] = (uint8_t)rnd();
        } else {
            n = generate(buf, sizeof(buf));
        }
        LLVMFuzzerTestOneInput(buf, n);

        if (((i + 1) % 500000) == 0) {
            printf("  %ld executions\n", i + 1);
            fflush(stdout);
        }
    }
    printf("ALL PASS (%ld executions, no crash, no contract violation)\n", iterations);
    return 0;
}

#endif /* TUX_STANDALONE_FUZZ */
