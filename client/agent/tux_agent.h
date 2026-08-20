/*
 * tuxdom agent -- internal interfaces.
 *
 * Unlike the PAM and NSS modules, the agent is free to link OpenSSL, libcurl,
 * jansson, and libargon2.  It is one long-running root process, not a library
 * injected into every program on the system, so the dependency and blocking
 * rules that constrain those modules do not apply here.
 */

#ifndef TUX_AGENT_H
#define TUX_AGENT_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "../common/tux_proto.h"

#define TUX_AGENT_VERSION "0.1.0"

#define TUX_MACHINE_KEY_FILE  TUX_LIB_DIR "/machine.key"
#define TUX_SERVER_CERT_FILE  TUX_LIB_DIR "/server.pem"
#define TUX_POLICY_FILE       TUX_LIB_DIR "/policy.json"
#define TUX_CACHE_FILE        TUX_LIB_DIR "/cache.db"
#define TUX_POLICY_SEEN_FILE  TUX_LIB_DIR "/policy.seen"

/* ------------------------------------------------------------------ */
/* Configuration                                                        */
/* ------------------------------------------------------------------ */

typedef struct {
    char server_url[512];      /* https://host[:port] */
    char machine_id[96];
    char policy_signing_key[64];  /* server's Ed25519 public key, base64 */
    int  checkin_seconds;
    int  offline_cache_days;
    int  insecure;             /* development only: skip TLS verification */
} tux_config;

int  tux_config_load(tux_config *cfg);
int  tux_config_save(const tux_config *cfg);

/* ------------------------------------------------------------------ */
/* Crypto                                                               */
/* ------------------------------------------------------------------ */

#define TUX_ED25519_RAW 32
#define TUX_SIG_LEN     64

int  tux_b64_encode(const unsigned char *in, size_t n, char *out, size_t cap);
int  tux_b64_decode(const char *in, unsigned char *out, size_t cap, size_t *out_len);
int  tux_sha256_hex(const unsigned char *in, size_t n, char *out, size_t cap);
int  tux_random_bytes(unsigned char *out, size_t n);

/* Generate a machine key pair and write the private half 0600. */
int  tux_key_generate(const char *path, char *pub_b64, size_t cap);
/* Sign with the stored machine key. */
int  tux_key_sign(const char *path, const unsigned char *msg, size_t n,
                 unsigned char *sig, size_t cap);
/* Verify a detached signature against a raw base64 public key. */
int  tux_ed25519_verify(const char *pub_b64, const unsigned char *msg, size_t n,
                       const unsigned char *sig, size_t sig_len);

int  tux_hmac_sha256_b64(const char *key, const char *msg, char *out, size_t cap);

/* Argon2id verifier for the offline cache. */
int  tux_argon2_hash(const char *password, char *encoded, size_t cap);
int  tux_argon2_verify(const char *password, const char *encoded);

/*
 * Offline-cache encryption.
 *
 * The key is derived from the machine's own private key rather than stored in a
 * second file beside the data.  Two secrets sitting in the same directory with
 * the same permissions protect against nothing the first one did not; deriving
 * means there is exactly one secret on the machine, and "tuxdom leave",
 * which already deletes machine.key, renders the cache permanently unreadable
 * as a side effect rather than as a separate step someone could forget.
 *
 * HKDF with a distinct label keeps the encryption key separate from the signing
 * key -- the same secret must never be used directly for two primitives.
 *
 * What this defends against: the cache being copied into a backup or a
 * filesystem snapshot without the machine key, and a permissions mistake on one
 * file rather than both.  What it does NOT defend against: someone with root on
 * the machine, or someone who takes the disk and gets both files.  Full-disk
 * encryption remains the real defense for a laptop.
 */
int  tux_cache_key(unsigned char *out32);
int  tux_encrypt_to_file(const char *path, const unsigned char *plain, size_t n);
/* Caller frees *plain.  Returns 0 on success, -1 when absent or unreadable. */
int  tux_decrypt_from_file(const char *path, unsigned char **plain, size_t *n);

/* ------------------------------------------------------------------ */
/* HTTP                                                                 */
/* ------------------------------------------------------------------ */

typedef struct {
    long  status;
    char *body;      /* malloc'd, caller frees */
    size_t len;
    /*  Why the transport failed, when it did.  Without this a rejected
     *  certificate is logged as "http 0: no response body", which sends an
     *  administrator to look at the network for a problem that is entirely
     *  local to this computer's pinned copy.  Points at static storage owned by
     *  libcurl; never freed. */
    const char *error;
} tux_response;

void tux_response_free(tux_response *r);

/* Unsigned POST, used only for enrollment.  cert_digest_out receives the
 * SHA-256 hex of the certificate the server actually presented. */
int tux_http_post_enroll(const tux_config *cfg, const char *path, const char *body,
                        tux_response *out, char *cert_digest_out, size_t digest_cap);

/* Signed request using the machine key. */
int tux_http_signed(const tux_config *cfg, const char *method, const char *path,
                   const char *body, tux_response *out);

/* Fetch the server certificate digest without sending anything. */
int tux_http_probe_cert(const tux_config *cfg, char *digest_hex, size_t cap);
/*  0  the server answered and its certificate is the pinned one
 * -1  the server could not be reached at all
 * -2  the server answered, but presented a certificate this computer does not
 *     trust -- the rotation case, which is NOT a reachability problem and must
 *     not be reported as one. */
#define TUX_REACH_OK        0
#define TUX_REACH_NO_SERVER (-1)
#define TUX_REACH_BAD_CERT  (-2)
int tux_http_reachable(const tux_config *cfg, int timeout_secs);

/* ------------------------------------------------------------------ */
/* Policy                                                               */
/* ------------------------------------------------------------------ */

#ifndef TUX_MAX_SSH_KEYS
/*  Enough for a laptop, a desktop, a hardware token and a spare.  A bound
 *  rather than a list because this struct is copied into fixed-size cache
 *  records, and an unbounded array there is an allocation in a path that
 *  must not fail. */
#define TUX_MAX_SSH_KEYS 8
#define TUX_MAX_SSH_KEY  600
#endif

typedef struct {
    char     name[TUX_MAX_NAME];
    uint32_t uid;
    uint32_t gid;
    char     gecos[128];
    char     home[TUX_MAX_PATH];
    char     shell[TUX_MAX_PATH];
    int      can_login;
    int      can_sudo;
    /*  Section 9.1: the keys sshd should accept for this person on this
     *  computer.  The server sends them only for computers the person may
     *  actually reach over SSH, so an empty list here is an answer, not a
     *  missing field. */
    int      can_ssh;
    uint32_t ssh_key_count;
    char     ssh_keys[TUX_MAX_SSH_KEYS][TUX_MAX_SSH_KEY];
    uint32_t group_count;
    uint32_t groups[TUX_MAX_GROUPS];   /* gids, resolved after load */
    char     group_names[TUX_MAX_GROUPS][TUX_MAX_NAME];
} tux_user;

typedef struct {
    char     name[TUX_MAX_NAME];
    uint32_t gid;
    uint32_t member_count;
    char     members[TUX_MAX_GROUPS][TUX_MAX_NAME];
} tux_group;

typedef struct tux_policy tux_policy;

/* Load, verify the signature, and parse.  Returns NULL and leaves any previous
 * policy untouched when the file is missing, malformed, or unsigned. */
tux_policy *tux_policy_load(const char *path, const char *signing_key_b64);
void       tux_policy_free(tux_policy *p);

long        tux_policy_version(const tux_policy *p);
int         tux_policy_offline_days(const tux_policy *p);

/**
 * The highest policy version this machine has ever adopted, or 0 when it has
 * never adopted one.
 *
 * A signed policy proves the server wrote it.  It does not prove the server
 * wrote it *recently*, and an old policy is signed just as validly as a new
 * one -- so a copy of yesterday's file, kept and put back today, reinstates
 * yesterday's permissions and keeps them for as long as the machine stays off
 * the network.  This is the mark that makes going backwards detectable.
 */
long        tux_policy_seen_version(void);

/**
 * Record a version as adopted.
 *
 * @param v the version
 * @return 0 on success
 */
int         tux_policy_record_version(long v);
/*  -1 when policy says nothing; see the definition. */
int         tux_policy_ssh_root_login(const tux_policy *p);
/*  Apply the settings the server resolved.  Returns the number changed. */
int         tux_policy_apply_settings(const tux_policy *p);

/*  Kerberos, when the organization runs a realm.  NULL when it does not. */
const char *tux_policy_kerberos_realm(const tux_policy *p);
const char *tux_policy_kerberos_kdc(const tux_policy *p);
/*  Returns the parsed hosts array (jansson json_t *), or NULL.  Declared void*
 *  so that tux_agent.h does not drag jansson into every translation unit that
 *  includes it; tux_kerberos.c casts it back. */
void       *tux_policy_kerberos_hosts(const tux_policy *p);

/*  Write krb5.conf, the managed /etc/hosts block, and fetch the keytab.
 *  Returns how many of those changed, or 0 when there is no realm. */
int tux_kerberos_apply(const tux_policy *p, const tux_config *cfg);

/*  Shared directories this computer offers and mounts (jansson arrays). */
void *tux_policy_share_exports(const tux_policy *p);
void *tux_policy_share_mounts(const tux_policy *p);
/*  Apply both.  Returns how many of the two changed. */
int   tux_shares_apply(const tux_policy *p);

/*  One piece of software a policy names, with what it is called on each
 *  distribution.  The agent picks by the package manager it actually has --
 *  see the comment on the software block in PolicyBuilder for why the server
 *  does not choose. */
typedef struct {
    char name[65];
    char fedora[65];
    char debian[65];
    int  prohibited;
} tux_software;

uint32_t            tux_policy_software_count(const tux_policy *p);
const tux_software  *tux_policy_software(const tux_policy *p, uint32_t i);

/*  Install what policy requires and remove what it prohibits.  Returns the
 *  number of packages actually changed; -1 when no supported package manager
 *  was found.  policy_changed says the server just sent something new, which
 *  applies immediately; otherwise this reconciles on a slow cadence of its
 *  own. */
int         tux_software_apply(const tux_policy *p, int policy_changed);

/*  Whether a package must never be removed, whatever a policy says.  Exposed
 *  for the tests, which check the list is actually consulted. */
int         tux_software_protected(const char *pkg);

/*  Which package manager this machine has. */
typedef enum { TUX_PKG_NONE, TUX_PKG_RPM, TUX_PKG_DEB } tux_pkg_kind;
tux_pkg_kind tux_pkg_detect(void);

/*  Whether a policy-named package is installed: 1 yes, 0 no, -1 unknown. */
int         tux_software_installed(const tux_software *w);

/*  Inventory (version 2 plan section 22).  Both take a jansson object; the
 *  header does not include jansson, so the parameter is opaque here and the
 *  implementation casts it.  Keeping jansson out of this header stops every
 *  translation unit that needs one agent declaration from acquiring the JSON
 *  library's namespace as well. */
void        tux_inventory_add(void *req_json);
void        tux_inventory_add_packages(void *req_json, const tux_policy *p);

/*  An agent release this computer has been offered (plan sections 25-26). */
typedef struct {
    char version[64];
    char sha256[65];
    char filename[128];
    char mode[16];          /*  AUTOMATIC or NOTIFY  */
} tux_agent_update;

const tux_agent_update *tux_policy_agent_update(const tux_policy *p);

/*  Install an offered release.  Returns 1 when an install was started (after
 *  which this process is about to be replaced), 0 when nothing was done. */
int         tux_upgrade_apply(const tux_config *cfg, const tux_agent_update *upd);

/*  Run early on every start: if the previous run installed an upgrade, prove
 *  this agent serves lookups, and roll back if it does not. */
void        tux_upgrade_verify_after_start(const tux_config *cfg);

/*  The verification itself, run as its own systemd unit via --verify-upgrade. */
void        tux_upgrade_run_verification(const tux_config *cfg);

/*  Tell the server what happened.  Outcome is SUCCEEDED, FAILED or ROLLED_BACK. */
void        tux_upgrade_report(const tux_config *cfg, const char *version, const char *outcome, const char *detail);

int         tux_upgrade_version_compare(const char *a, const char *b);
int         tux_upgrade_self_test(void);
const tux_user  *tux_policy_user_by_name(const tux_policy *p, const char *name);
const tux_user  *tux_policy_user_by_uid(const tux_policy *p, uint32_t uid);
const tux_user  *tux_policy_user_at(const tux_policy *p, uint32_t index);
const tux_group *tux_policy_group_by_name(const tux_policy *p, const char *name);
const tux_group *tux_policy_group_by_gid(const tux_policy *p, uint32_t gid);
const tux_group *tux_policy_group_at(const tux_policy *p, uint32_t index);

/* Store the signed envelope exactly as received, after verifying it. */
int tux_policy_store(const char *path, const char *envelope_json, const char *signing_key_b64);

/* ------------------------------------------------------------------ */
/* Offline credential cache                                             */
/* ------------------------------------------------------------------ */

int tux_cache_put(const char *user, const char *password);
/*
 * Same, with an explicit "last online authentication" time.  Split out so the
 * expiry logic can be tested at ages that would otherwise take days to reach;
 * tux_cache_put is this with time(NULL).
 */
int tux_cache_put_at(const char *user, const char *password, long when);
int tux_cache_verify(const char *user, const char *password, int max_age_days);
int tux_cache_purge_missing(const tux_policy *p);
int tux_cache_has_entries(void);

/* ------------------------------------------------------------------ */
/* Home directories                                                     */
/* ------------------------------------------------------------------ */

int tux_home_ensure(const tux_user *u);

/* ------------------------------------------------------------------ */
/* Logging                                                              */
/* ------------------------------------------------------------------ */

void tux_log_init(const char *ident, int foreground);
void tux_log(int priority, const char *fmt, ...);

#endif /* TUX_AGENT_H */
