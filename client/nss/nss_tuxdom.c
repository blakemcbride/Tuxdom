/*
 * tuxdom -- NSS module.
 *
 * READ THIS BEFORE CHANGING ANYTHING IN THIS FILE.
 *
 * glibc dlopen's this module into EVERY process that resolves a user or group.
 * That includes setuid binaries, sshd, sudo, systemd, and processes running
 * during early boot.  A bug here does not produce a failed login; it produces a
 * machine that cannot boot or cannot be logged into, on every computer in the
 * organization at once.
 *
 * The rules, from IMPLEMENTATION-PLAN.md section 4.2:
 *
 *   - Link nothing but libc.  No OpenSSL, no libcurl, no JSON parser.  This is
 *     why the agent protocol is hand-rolled binary rather than JSON.
 *   - Never allocate on the caller's behalf.  glibc supplies a buffer; fill it
 *     and return NSS_STATUS_TRYAGAIN with *errnop = ERANGE when it is too
 *     small.  glibc will retry with a larger one.  Writing past it corrupts the
 *     caller's heap.
 *   - Never block indefinitely.  Every socket operation has a hard timeout,
 *     after which the answer is NSS_STATUS_UNAVAIL and the system falls through
 *     to the next source.
 *   - Never fork, exec, exit, install a signal handler, or touch stdio.
 *   - Set CLOEXEC on every descriptor.
 *   - Be reentrant.  Assume no locking from the caller.
 *
 * "files" precedes this module in nsswitch.conf, so root and every local
 * account resolve from /etc/passwd without this code being consulted at all.
 * That ordering is what keeps a broken agent from locking anyone out.
 */

#include "../common/tux_proto.h"

#include <errno.h>
#include <grp.h>
#include <nss.h>
#include <pwd.h>
#include <shadow.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Buffer packing helpers                                               */
/*                                                                      */
/* Each takes the caller's buffer and a cursor, and refuses to write     */
/* past the end.  Every caller checks the return before using the        */
/* pointer -- that check is the whole defense against heap corruption.   */
/* ------------------------------------------------------------------ */

struct packer {
    char   *buf;
    size_t  cap;
    size_t  used;
    int     overflow;
};

static void packer_init(struct packer *p, char *buffer, size_t buflen)
{
    p->buf = buffer;
    p->cap = buflen;
    p->used = 0;
    p->overflow = 0;
}

/* Copy a string into the caller's buffer, returning a pointer to it. */
static char *pack_str(struct packer *p, const char *s)
{
    size_t n;
    char *dst;

    if (s == NULL)
        s = "";
    n = strlen(s) + 1;
    if (p->overflow || p->used + n > p->cap) {
        p->overflow = 1;
        return NULL;
    }
    dst = p->buf + p->used;
    memcpy(dst, s, n);
    p->used += n;
    return dst;
}

/* Reserve pointer-aligned space for an array of n char pointers. */
static char **pack_ptr_array(struct packer *p, size_t n)
{
    size_t align, need;
    char **dst;

    align = (sizeof(char *) - (p->used % sizeof(char *))) % sizeof(char *);
    need = align + (n * sizeof(char *));
    if (p->overflow || p->used + need > p->cap) {
        p->overflow = 1;
        return NULL;
    }
    p->used += align;
    dst = (char **)(void *)(p->buf + p->used);
    p->used += n * sizeof(char *);
    return dst;
}

/* ------------------------------------------------------------------ */
/* Reply decoding                                                       */
/* ------------------------------------------------------------------ */

/*
 * passwd reply:  u32 uid, u32 gid, name\0 passwd\0 gecos\0 dir\0 shell\0
 */
static enum nss_status unpack_passwd(const unsigned char *reply, size_t len,
                                     struct passwd *out, char *buffer, size_t buflen,
                                     int *errnop)
{
    tux_rbuf r;
    struct packer p;
    uint32_t uid, gid;
    const char *name, *passwd, *gecos, *dir, *shell;

    tux_rbuf_init(&r, reply, len);
    uid    = tux_get_u32(&r);
    gid    = tux_get_u32(&r);
    name   = tux_get_str(&r);
    passwd = tux_get_str(&r);
    gecos  = tux_get_str(&r);
    dir    = tux_get_str(&r);
    shell  = tux_get_str(&r);

    if (r.bad || name == NULL || passwd == NULL || gecos == NULL || dir == NULL || shell == NULL) {
        *errnop = ENOENT;
        return NSS_STATUS_UNAVAIL;
    }

    packer_init(&p, buffer, buflen);
    out->pw_name   = pack_str(&p, name);
    out->pw_passwd = pack_str(&p, passwd);
    out->pw_gecos  = pack_str(&p, gecos);
    out->pw_dir    = pack_str(&p, dir);
    out->pw_shell  = pack_str(&p, shell);

    if (p.overflow) {
        *errnop = ERANGE;
        return NSS_STATUS_TRYAGAIN;
    }

    out->pw_uid = (uid_t)uid;
    out->pw_gid = (gid_t)gid;
    return NSS_STATUS_SUCCESS;
}

/*
 * group reply:  u32 gid, name\0 passwd\0, u32 count, member\0 * count
 */
static enum nss_status unpack_group(const unsigned char *reply, size_t len,
                                    struct group *out, char *buffer, size_t buflen,
                                    int *errnop)
{
    tux_rbuf r;
    struct packer p;
    uint32_t gid, count, i;
    const char *name, *passwd;
    char **members;

    tux_rbuf_init(&r, reply, len);
    gid    = tux_get_u32(&r);
    name   = tux_get_str(&r);
    passwd = tux_get_str(&r);
    count  = tux_get_u32(&r);

    if (r.bad || name == NULL || passwd == NULL || count > TUX_MAX_GROUPS) {
        *errnop = ENOENT;
        return NSS_STATUS_UNAVAIL;
    }

    packer_init(&p, buffer, buflen);
    out->gr_name   = pack_str(&p, name);
    out->gr_passwd = pack_str(&p, passwd);

    /* The pointer array is reserved before the strings it will point at, so
     * that a buffer too small to hold both fails here rather than half way
     * through writing member names. */
    members = pack_ptr_array(&p, (size_t)count + 1);
    if (members != NULL) {
        for (i = 0; i < count; i++) {
            const char *m = tux_get_str(&r);
            if (r.bad || m == NULL) {
                *errnop = ENOENT;
                return NSS_STATUS_UNAVAIL;
            }
            members[i] = pack_str(&p, m);
        }
        members[count] = NULL;
    }

    if (p.overflow) {
        *errnop = ERANGE;
        return NSS_STATUS_TRYAGAIN;
    }

    out->gr_gid = (gid_t)gid;
    out->gr_mem = members;
    return NSS_STATUS_SUCCESS;
}

/* Map a protocol status onto an NSS status. */
static enum nss_status map_status(int st, int *errnop)
{
    switch (st) {
    case TUX_ST_OK:
        return NSS_STATUS_SUCCESS;
    case TUX_ST_NOTFOUND:
        *errnop = ENOENT;
        return NSS_STATUS_NOTFOUND;
    default:
        /* UNAVAIL, not NOTFOUND: "I could not ask" must not be reported as
         * "there is no such user".  Reporting NOTFOUND here would make a
         * transient agent outage look like a deleted account. */
        *errnop = EAGAIN;
        return NSS_STATUS_UNAVAIL;
    }
}

/* ------------------------------------------------------------------ */
/* passwd                                                               */
/* ------------------------------------------------------------------ */

enum nss_status _nss_tuxdom_getpwnam_r(const char *name, struct passwd *result,
                                             char *buffer, size_t buflen, int *errnop)
{
    unsigned char req[TUX_MAX_NAME + 1];
    unsigned char reply[TUX_MAX_MSG];
    tux_wbuf w;
    size_t reply_len = 0;
    int st;

    if (name == NULL || buffer == NULL || buflen == 0) {
        *errnop = EINVAL;
        return NSS_STATUS_UNAVAIL;
    }
    if (strlen(name) >= TUX_MAX_NAME) {
        *errnop = ENOENT;
        return NSS_STATUS_NOTFOUND;
    }

    tux_wbuf_init(&w, req, sizeof(req));
    tux_put_str(&w, name);
    if (w.overflow) {
        *errnop = ENOENT;
        return NSS_STATUS_NOTFOUND;
    }

    st = tux_call(TUX_NSS_SOCKET, TUX_OP_GETPWNAM, req, w.len, reply, sizeof(reply), &reply_len);
    if (st != TUX_ST_OK)
        return map_status(st, errnop);
    return unpack_passwd(reply, reply_len, result, buffer, buflen, errnop);
}

enum nss_status _nss_tuxdom_getpwuid_r(uid_t uid, struct passwd *result,
                                             char *buffer, size_t buflen, int *errnop)
{
    unsigned char req[4];
    unsigned char reply[TUX_MAX_MSG];
    tux_wbuf w;
    size_t reply_len = 0;
    int st;

    if (buffer == NULL || buflen == 0) {
        *errnop = EINVAL;
        return NSS_STATUS_UNAVAIL;
    }

    tux_wbuf_init(&w, req, sizeof(req));
    tux_put_u32(&w, (uint32_t)uid);

    st = tux_call(TUX_NSS_SOCKET, TUX_OP_GETPWUID, req, w.len, reply, sizeof(reply), &reply_len);
    if (st != TUX_ST_OK)
        return map_status(st, errnop);
    return unpack_passwd(reply, reply_len, result, buffer, buflen, errnop);
}

/*
 * Enumeration.  The cursor is module-global, which is what the NSS enumeration
 * API requires -- setpwent/getpwent/endpwent have no handle to carry state in.
 * glibc serializes these three per process, so the global is safe here in a way
 * it would not be for the _r lookups above.
 */
static uint32_t pw_cursor;

enum nss_status _nss_tuxdom_setpwent(int stayopen)
{
    (void)stayopen;
    pw_cursor = 0;
    return NSS_STATUS_SUCCESS;
}

enum nss_status _nss_tuxdom_endpwent(void)
{
    pw_cursor = 0;
    return NSS_STATUS_SUCCESS;
}

enum nss_status _nss_tuxdom_getpwent_r(struct passwd *result, char *buffer,
                                             size_t buflen, int *errnop)
{
    unsigned char req[4];
    unsigned char reply[TUX_MAX_MSG];
    tux_wbuf w;
    size_t reply_len = 0;
    enum nss_status rc;
    int st;

    tux_wbuf_init(&w, req, sizeof(req));
    tux_put_u32(&w, pw_cursor);

    st = tux_call(TUX_NSS_SOCKET, TUX_OP_GETPWENT, req, w.len, reply, sizeof(reply), &reply_len);
    if (st != TUX_ST_OK)
        return map_status(st, errnop);

    rc = unpack_passwd(reply, reply_len, result, buffer, buflen, errnop);
    /* Advance only on success.  Advancing on ERANGE would silently skip the
     * entry glibc is about to ask for again with a bigger buffer. */
    if (rc == NSS_STATUS_SUCCESS)
        pw_cursor++;
    return rc;
}

/* ------------------------------------------------------------------ */
/* shadow                                                               */
/*                                                                      */
/* pam_unix's account stage calls getspnam() to check password aging,    */
/* and returns PAM_AUTHINFO_UNAVAIL when there is no entry.  Since       */
/* "account required pam_unix.so" comes before our module in every       */
/* stack, that failure denies every central user regardless of what we   */
/* decide -- so a central user is unloginnable without this.             */
/*                                                                      */
/* The returned entry carries "*" as the password field and no aging     */
/* constraints, which is what SSSD does.  It leaks nothing: the real     */
/* hash lives only on the server and never reaches a client at all, and  */
/* "*" matches no password, so pam_unix cannot authenticate anyone with  */
/* it -- authentication stays entirely on our own root-only socket.      */
/* ------------------------------------------------------------------ */

enum nss_status _nss_tuxdom_getspnam_r(const char *name, struct spwd *result,
                                             char *buffer, size_t buflen, int *errnop)
{
    unsigned char req[TUX_MAX_NAME + 1];
    unsigned char reply[TUX_MAX_MSG];
    tux_wbuf w;
    tux_rbuf r;
    struct packer p;
    size_t reply_len = 0;
    const char *sp_name;
    int st;

    if (name == NULL || buffer == NULL || buflen == 0) {
        *errnop = EINVAL;
        return NSS_STATUS_UNAVAIL;
    }
    if (strlen(name) >= TUX_MAX_NAME) {
        *errnop = ENOENT;
        return NSS_STATUS_NOTFOUND;
    }

    tux_wbuf_init(&w, req, sizeof(req));
    tux_put_str(&w, name);
    if (w.overflow) {
        *errnop = ENOENT;
        return NSS_STATUS_NOTFOUND;
    }

    st = tux_call(TUX_NSS_SOCKET, TUX_OP_GETSPNAM, req, w.len, reply, sizeof(reply), &reply_len);
    if (st != TUX_ST_OK)
        return map_status(st, errnop);

    tux_rbuf_init(&r, reply, reply_len);
    sp_name = tux_get_str(&r);
    if (r.bad || sp_name == NULL) {
        *errnop = ENOENT;
        return NSS_STATUS_UNAVAIL;
    }

    packer_init(&p, buffer, buflen);
    result->sp_namp = pack_str(&p, sp_name);
    result->sp_pwdp = pack_str(&p, "*");
    if (p.overflow) {
        *errnop = ERANGE;
        return NSS_STATUS_TRYAGAIN;
    }

    /* -1 means "not set" for every aging field, so nothing here can expire an
     * account behind the server's back. */
    result->sp_lstchg = -1;
    result->sp_min    = -1;
    result->sp_max    = -1;
    result->sp_warn   = -1;
    result->sp_inact  = -1;
    result->sp_expire = -1;
    result->sp_flag   = (unsigned long int)-1;

    return NSS_STATUS_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* group                                                                */
/* ------------------------------------------------------------------ */

enum nss_status _nss_tuxdom_getgrnam_r(const char *name, struct group *result,
                                             char *buffer, size_t buflen, int *errnop)
{
    unsigned char req[TUX_MAX_NAME + 1];
    unsigned char reply[TUX_MAX_MSG];
    tux_wbuf w;
    size_t reply_len = 0;
    int st;

    if (name == NULL || buffer == NULL || buflen == 0) {
        *errnop = EINVAL;
        return NSS_STATUS_UNAVAIL;
    }
    if (strlen(name) >= TUX_MAX_NAME) {
        *errnop = ENOENT;
        return NSS_STATUS_NOTFOUND;
    }

    tux_wbuf_init(&w, req, sizeof(req));
    tux_put_str(&w, name);
    if (w.overflow) {
        *errnop = ENOENT;
        return NSS_STATUS_NOTFOUND;
    }

    st = tux_call(TUX_NSS_SOCKET, TUX_OP_GETGRNAM, req, w.len, reply, sizeof(reply), &reply_len);
    if (st != TUX_ST_OK)
        return map_status(st, errnop);
    return unpack_group(reply, reply_len, result, buffer, buflen, errnop);
}

enum nss_status _nss_tuxdom_getgrgid_r(gid_t gid, struct group *result,
                                             char *buffer, size_t buflen, int *errnop)
{
    unsigned char req[4];
    unsigned char reply[TUX_MAX_MSG];
    tux_wbuf w;
    size_t reply_len = 0;
    int st;

    if (buffer == NULL || buflen == 0) {
        *errnop = EINVAL;
        return NSS_STATUS_UNAVAIL;
    }

    tux_wbuf_init(&w, req, sizeof(req));
    tux_put_u32(&w, (uint32_t)gid);

    st = tux_call(TUX_NSS_SOCKET, TUX_OP_GETGRGID, req, w.len, reply, sizeof(reply), &reply_len);
    if (st != TUX_ST_OK)
        return map_status(st, errnop);
    return unpack_group(reply, reply_len, result, buffer, buflen, errnop);
}

static uint32_t gr_cursor;

enum nss_status _nss_tuxdom_setgrent(int stayopen)
{
    (void)stayopen;
    gr_cursor = 0;
    return NSS_STATUS_SUCCESS;
}

enum nss_status _nss_tuxdom_endgrent(void)
{
    gr_cursor = 0;
    return NSS_STATUS_SUCCESS;
}

enum nss_status _nss_tuxdom_getgrent_r(struct group *result, char *buffer,
                                             size_t buflen, int *errnop)
{
    unsigned char req[4];
    unsigned char reply[TUX_MAX_MSG];
    tux_wbuf w;
    size_t reply_len = 0;
    enum nss_status rc;
    int st;

    tux_wbuf_init(&w, req, sizeof(req));
    tux_put_u32(&w, gr_cursor);

    st = tux_call(TUX_NSS_SOCKET, TUX_OP_GETGRENT, req, w.len, reply, sizeof(reply), &reply_len);
    if (st != TUX_ST_OK)
        return map_status(st, errnop);

    rc = unpack_group(reply, reply_len, result, buffer, buflen, errnop);
    if (rc == NSS_STATUS_SUCCESS)
        gr_cursor++;
    return rc;
}

/* ------------------------------------------------------------------ */
/* initgroups                                                           */
/*                                                                      */
/* This is what actually delivers supplementary group membership at      */
/* login, including the synthetic sudo group.  Without it, a central      */
/* user would log in with only their private group and sudo would deny    */
/* them regardless of policy.                                            */
/* ------------------------------------------------------------------ */

enum nss_status _nss_tuxdom_initgroups_dyn(const char *user, gid_t group,
                                                 long int *start, long int *size,
                                                 gid_t **groupsp, long int limit,
                                                 int *errnop)
{
    unsigned char req[TUX_MAX_NAME + 1];
    unsigned char reply[TUX_MAX_MSG];
    tux_wbuf w;
    tux_rbuf r;
    size_t reply_len = 0;
    uint32_t count, i;
    int st;

    if (user == NULL || strlen(user) >= TUX_MAX_NAME) {
        *errnop = ENOENT;
        return NSS_STATUS_NOTFOUND;
    }

    tux_wbuf_init(&w, req, sizeof(req));
    tux_put_str(&w, user);
    if (w.overflow) {
        *errnop = ENOENT;
        return NSS_STATUS_NOTFOUND;
    }

    st = tux_call(TUX_NSS_SOCKET, TUX_OP_INITGROUPS, req, w.len, reply, sizeof(reply), &reply_len);
    if (st != TUX_ST_OK)
        return map_status(st, errnop);

    tux_rbuf_init(&r, reply, reply_len);
    count = tux_get_u32(&r);
    if (r.bad || count > TUX_MAX_GROUPS) {
        *errnop = ENOENT;
        return NSS_STATUS_UNAVAIL;
    }

    for (i = 0; i < count; i++) {
        uint32_t gid = tux_get_u32(&r);
        long int j;
        int already;

        if (r.bad) {
            *errnop = ENOENT;
            return NSS_STATUS_UNAVAIL;
        }
        if ((gid_t)gid == group)
            continue;                     /* the primary group is already there */

        already = 0;
        for (j = 0; j < *start; j++) {
            if ((*groupsp)[j] == (gid_t)gid) {
                already = 1;
                break;
            }
        }
        if (already)
            continue;

        /* `limit`, when positive, is the most groups the caller will accept,
         * and it is independent of how big the array happens to be.  This was
         * previously checked inside the "array is full" branch below, where
         * both paths broke anyway -- so it was dead code and the limit was
         * never actually enforced.  Found by tests/fuzz/nss-fuzz.c.
         *
         * glibc calls this with -1 or NGROUPS_MAX and the reply is capped at
         * TUX_MAX_GROUPS, so nothing in the current system reaches it. That is
         * not a reason to leave it wrong: the module ABI is shared with every
         * other libc and every future caller, and returning more entries than
         * the caller asked for is how a caller that sized its array by `limit`
         * gets a surprise. */
        if (limit > 0 && *start >= limit)
            break;

        /* This module does not grow the caller's array.  glibc's contract
         * allows returning what fits; silently dropping the rest is better
         * than reallocating a buffer whose ownership is ambiguous. */
        if (*start >= *size)
            break;
        (*groupsp)[*start] = (gid_t)gid;
        (*start)++;
    }

    return NSS_STATUS_SUCCESS;
}
