/*
 * tuxdom -- local IPC protocol between the agent and the PAM/NSS modules.
 *
 * This is a hand-rolled binary protocol rather than JSON, and that is a
 * deliberate constraint rather than an optimization.  The NSS module is dlopen'd
 * into every process on the system that resolves a user or group -- including
 * setuid binaries -- so it must link nothing beyond libc.  A JSON parser in that
 * position is a dependency, an allocation strategy, and an attack surface the
 * module cannot afford.  Encoding and decoding here is a few hundred lines of
 * bounds-checked byte handling with no dynamic allocation at all.
 *
 * Framing:   [u32 length][u16 opcode-or-status][payload]
 * where length counts the opcode and payload, not itself.
 * All integers are little-endian; both ends are the same machine.
 *
 * See IMPLEMENTATION-PLAN.md sections 2 and 4.2.
 */

#ifndef TUX_PROTO_H
#define TUX_PROTO_H

#include <stdint.h>
#include <stddef.h>

/*
 * Two sockets, not one.  NSS lookups happen in every process, so nss.sock is
 * world-connectable and answers only questions whose answers are already public
 * in /etc/passwd terms.  Authentication happens only inside root-owned PAM
 * stacks, so pam.sock is 0600 and is the only path that ever carries a password
 * or returns an access decision.  Merging them would hand every local user the
 * authentication interface.
 */
#define TUX_RUN_DIR      "/run/tuxdom"
#define TUX_NSS_SOCKET   TUX_RUN_DIR "/nss.sock"
#define TUX_PAM_SOCKET   TUX_RUN_DIR "/pam.sock"

#define TUX_LIB_DIR      "/var/lib/tuxdom"
#define TUX_CONFIG_FILE  "/etc/tuxdom/agent.conf"

/* Largest single message.  Bounds every read; a policy with thousands of users
 * is delivered as many small replies, never as one enormous one. */
#define TUX_MAX_MSG      65536

/* Field limits, sized to the POSIX and schema limits they mirror. */
#define TUX_MAX_NAME     64
#define TUX_MAX_PATH     256
#define TUX_MAX_PASSWORD 1024
#define TUX_MAX_GROUPS   128

/* Opcodes on nss.sock -- non-sensitive identity lookups only. */
#define TUX_OP_GETPWNAM      1
#define TUX_OP_GETPWUID      2
#define TUX_OP_GETPWENT      3
#define TUX_OP_GETGRNAM      4
#define TUX_OP_GETGRGID      5
#define TUX_OP_GETGRENT      6
#define TUX_OP_INITGROUPS    7
#define TUX_OP_GETSPNAM      8

/* Opcodes on pam.sock -- root only. */
#define TUX_OP_AUTHENTICATE  100
#define TUX_OP_ACCOUNT       101
#define TUX_OP_OPEN_SESSION  102

/* Opcodes on either -- diagnostics. */
#define TUX_OP_STATUS        200

/* Reply statuses. */
#define TUX_ST_OK        0
#define TUX_ST_NOTFOUND  1
#define TUX_ST_UNAVAIL   2   /* agent cannot answer right now */
#define TUX_ST_DENIED    3   /* answered, and the answer is no */
#define TUX_ST_ERROR     4

/*
 * Timeouts.  An NSS module that blocks does not fail a lookup, it hangs the
 * process doing the lookup -- and when that process is systemd or sshd, it
 * hangs the machine.  These are hard ceilings, not hints.
 */
#define TUX_CONNECT_TIMEOUT_MS   300
#define TUX_IO_TIMEOUT_MS        1000

/* ------------------------------------------------------------------ */
/* Buffer writer/reader.  No allocation: callers supply storage.        */
/* ------------------------------------------------------------------ */

typedef struct {
    unsigned char *buf;
    size_t         cap;
    size_t         len;
    int            overflow;   /* set once a write did not fit */
} tux_wbuf;

typedef struct {
    const unsigned char *buf;
    size_t               len;
    size_t               pos;
    int                  bad;  /* set once a read ran past the end */
} tux_rbuf;

void tux_wbuf_init(tux_wbuf *w, unsigned char *storage, size_t cap);
void tux_put_u16(tux_wbuf *w, uint16_t v);
void tux_put_u32(tux_wbuf *w, uint32_t v);
void tux_put_str(tux_wbuf *w, const char *s);

void tux_rbuf_init(tux_rbuf *r, const unsigned char *storage, size_t len);
uint16_t tux_get_u16(tux_rbuf *r);
uint32_t tux_get_u32(tux_rbuf *r);
/* Returns a pointer into the buffer, or NULL when malformed.  The string is
 * not copied; it stays valid as long as the buffer does. */
const char *tux_get_str(tux_rbuf *r);

/* ------------------------------------------------------------------ */
/* Transport                                                            */
/* ------------------------------------------------------------------ */

/*
 * Connect to a socket with a hard timeout.
 * Returns the fd (already CLOEXEC) or -1.  Never blocks longer than
 * TUX_CONNECT_TIMEOUT_MS.
 */
int tux_connect(const char *path);

/*
 * Send a framed request and read the framed reply.
 *
 * req/req_len is the payload after the opcode.  reply receives the payload
 * after the status.  Returns the TUX_ST_* status, or TUX_ST_UNAVAIL on any
 * transport failure -- callers must treat "could not ask" and "the agent said
 * it does not know" as different things, which is why NOTFOUND and UNAVAIL are
 * distinct.
 */
int tux_request(int fd, uint16_t opcode,
               const unsigned char *req, size_t req_len,
               unsigned char *reply, size_t reply_cap, size_t *reply_len);

/* Convenience: connect, request, close. */
int tux_call(const char *socket_path, uint16_t opcode,
            const unsigned char *req, size_t req_len,
            unsigned char *reply, size_t reply_cap, size_t *reply_len);

#endif /* TUX_PROTO_H */
