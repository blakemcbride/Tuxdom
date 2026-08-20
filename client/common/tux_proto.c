/*
 * tuxdom -- local IPC protocol implementation.
 *
 * Compiled into the agent, the PAM module, and the NSS module.  Because the NSS
 * module links only libc, nothing in this file may call anything outside libc,
 * allocate memory, fork, install a signal handler, or write to stdio.
 */

#include "tux_proto.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

/* ------------------------------------------------------------------ */
/* Buffer writer                                                        */
/* ------------------------------------------------------------------ */

void tux_wbuf_init(tux_wbuf *w, unsigned char *storage, size_t cap)
{
    w->buf = storage;
    w->cap = cap;
    w->len = 0;
    w->overflow = 0;
}

static void wput(tux_wbuf *w, const void *data, size_t n)
{
    if (w->overflow)
        return;
    if (w->len + n > w->cap) {
        w->overflow = 1;
        return;
    }
    memcpy(w->buf + w->len, data, n);
    w->len += n;
}

void tux_put_u16(tux_wbuf *w, uint16_t v)
{
    unsigned char b[2];
    b[0] = (unsigned char)(v & 0xff);
    b[1] = (unsigned char)((v >> 8) & 0xff);
    wput(w, b, 2);
}

void tux_put_u32(tux_wbuf *w, uint32_t v)
{
    unsigned char b[4];
    b[0] = (unsigned char)(v & 0xff);
    b[1] = (unsigned char)((v >> 8) & 0xff);
    b[2] = (unsigned char)((v >> 16) & 0xff);
    b[3] = (unsigned char)((v >> 24) & 0xff);
    wput(w, b, 4);
}

void tux_put_str(tux_wbuf *w, const char *s)
{
    if (s == NULL)
        s = "";
    wput(w, s, strlen(s) + 1);
}

/* ------------------------------------------------------------------ */
/* Buffer reader                                                        */
/* ------------------------------------------------------------------ */

void tux_rbuf_init(tux_rbuf *r, const unsigned char *storage, size_t len)
{
    r->buf = storage;
    r->len = len;
    r->pos = 0;
    r->bad = 0;
}

uint16_t tux_get_u16(tux_rbuf *r)
{
    uint16_t v;
    if (r->bad || r->pos + 2 > r->len) {
        r->bad = 1;
        return 0;
    }
    v = (uint16_t)(r->buf[r->pos] | (r->buf[r->pos + 1] << 8));
    r->pos += 2;
    return v;
}

uint32_t tux_get_u32(tux_rbuf *r)
{
    uint32_t v;
    if (r->bad || r->pos + 4 > r->len) {
        r->bad = 1;
        return 0;
    }
    v = (uint32_t)r->buf[r->pos]
      | ((uint32_t)r->buf[r->pos + 1] << 8)
      | ((uint32_t)r->buf[r->pos + 2] << 16)
      | ((uint32_t)r->buf[r->pos + 3] << 24);
    r->pos += 4;
    return v;
}

const char *tux_get_str(tux_rbuf *r)
{
    size_t start = r->pos;
    size_t i;

    if (r->bad)
        return NULL;
    for (i = start; i < r->len; i++) {
        if (r->buf[i] == '\0') {
            r->pos = i + 1;
            return (const char *)(r->buf + start);
        }
    }
    /* No terminator before the end of the buffer: malformed, and returning a
     * pointer here would hand the caller an unterminated string. */
    r->bad = 1;
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Transport                                                            */
/* ------------------------------------------------------------------ */

/* Milliseconds remaining until a deadline, clamped at zero. */
static int ms_left(const struct timespec *deadline)
{
    struct timespec now;
    long ms;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return 0;
    ms = (long)(deadline->tv_sec - now.tv_sec) * 1000L
       + (deadline->tv_nsec - now.tv_nsec) / 1000000L;
    if (ms < 0)
        ms = 0;
    if (ms > TUX_IO_TIMEOUT_MS)
        ms = TUX_IO_TIMEOUT_MS;
    return (int)ms;
}

static void deadline_in(struct timespec *out, int ms)
{
    clock_gettime(CLOCK_MONOTONIC, out);
    out->tv_sec  += ms / 1000;
    out->tv_nsec += (long)(ms % 1000) * 1000000L;
    if (out->tv_nsec >= 1000000000L) {
        out->tv_sec  += 1;
        out->tv_nsec -= 1000000000L;
    }
}

int tux_connect(const char *path)
{
    struct sockaddr_un addr;
    struct timespec deadline;
    int fd, rc;

    if (path == NULL || strlen(path) >= sizeof(addr.sun_path))
        return -1;

    /* SOCK_CLOEXEC matters more than it looks: this code runs inside setuid
     * binaries, and a descriptor leaked across exec into a child is a way for
     * an unprivileged process to end up holding a connection it should not. */
    fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -1;

    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);

    deadline_in(&deadline, TUX_CONNECT_TIMEOUT_MS);

    rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (rc < 0) {
        struct pollfd pfd;
        int err = 0;
        socklen_t errlen = sizeof(err);

        if (errno != EINPROGRESS) {
            close(fd);
            return -1;
        }
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        rc = poll(&pfd, 1, ms_left(&deadline));
        if (rc <= 0) {
            close(fd);
            return -1;
        }
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &errlen) != 0 || err != 0) {
            close(fd);
            return -1;
        }
    }
    return fd;
}

/* Read exactly n bytes or fail.  Never blocks past the deadline. */
static int read_full(int fd, unsigned char *dst, size_t n, const struct timespec *deadline)
{
    size_t got = 0;

    while (got < n) {
        struct pollfd pfd;
        ssize_t r;
        int wait;

        wait = ms_left(deadline);
        if (wait <= 0)
            return -1;

        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        if (poll(&pfd, 1, wait) <= 0)
            return -1;

        r = read(fd, dst + got, n - got);
        if (r == 0)
            return -1;                       /* peer closed early */
        if (r < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
}

static int write_full(int fd, const unsigned char *src, size_t n, const struct timespec *deadline)
{
    size_t sent = 0;

    while (sent < n) {
        struct pollfd pfd;
        ssize_t w;
        int wait;

        wait = ms_left(deadline);
        if (wait <= 0)
            return -1;

        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        if (poll(&pfd, 1, wait) <= 0)
            return -1;

        w = write(fd, src + sent, n - sent);
        if (w < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
                continue;
            return -1;
        }
        sent += (size_t)w;
    }
    return 0;
}

int tux_request(int fd, uint16_t opcode,
               const unsigned char *req, size_t req_len,
               unsigned char *reply, size_t reply_cap, size_t *reply_len)
{
    unsigned char header[6];
    struct timespec deadline;
    uint32_t len;
    uint16_t status;

    if (req_len + 2 > TUX_MAX_MSG)
        return TUX_ST_ERROR;

    deadline_in(&deadline, TUX_IO_TIMEOUT_MS);

    len = (uint32_t)(req_len + 2);
    header[0] = (unsigned char)(len & 0xff);
    header[1] = (unsigned char)((len >> 8) & 0xff);
    header[2] = (unsigned char)((len >> 16) & 0xff);
    header[3] = (unsigned char)((len >> 24) & 0xff);
    header[4] = (unsigned char)(opcode & 0xff);
    header[5] = (unsigned char)((opcode >> 8) & 0xff);

    if (write_full(fd, header, 6, &deadline) != 0)
        return TUX_ST_UNAVAIL;
    if (req_len > 0 && write_full(fd, req, req_len, &deadline) != 0)
        return TUX_ST_UNAVAIL;

    if (read_full(fd, header, 4, &deadline) != 0)
        return TUX_ST_UNAVAIL;
    len = (uint32_t)header[0] | ((uint32_t)header[1] << 8)
        | ((uint32_t)header[2] << 16) | ((uint32_t)header[3] << 24);

    /* A length that is impossible is treated as transport failure, not as data.
     * Trusting it would size a read from an untrusted number. */
    if (len < 2 || len > TUX_MAX_MSG)
        return TUX_ST_UNAVAIL;

    if (read_full(fd, header, 2, &deadline) != 0)
        return TUX_ST_UNAVAIL;
    status = (uint16_t)(header[0] | (header[1] << 8));

    len -= 2;
    if (len > reply_cap)
        return TUX_ST_ERROR;
    if (len > 0 && read_full(fd, reply, len, &deadline) != 0)
        return TUX_ST_UNAVAIL;

    if (reply_len != NULL)
        *reply_len = len;
    return (int)status;
}

int tux_call(const char *socket_path, uint16_t opcode,
            const unsigned char *req, size_t req_len,
            unsigned char *reply, size_t reply_cap, size_t *reply_len)
{
    int fd, rc;

    fd = tux_connect(socket_path);
    if (fd < 0)
        return TUX_ST_UNAVAIL;
    rc = tux_request(fd, opcode, req, req_len, reply, reply_cap, reply_len);
    close(fd);
    return rc;
}
