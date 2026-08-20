/*
 * tuxdom agent -- effective policy.
 *
 * The agent never evaluates access rules.  The server computes the complete set
 * of users and groups that apply to this computer and signs it; this file
 * verifies that signature, parses the result, and answers lookups from it.
 *
 * Two consequences follow, and both are the point of the design.  NSS lookups
 * need no network round trip at all, so they are fast and cannot hang on a
 * slow server.  And offline behavior is correct by construction, because the
 * offline path reads exactly the same document the online path does.
 *
 * The signature is verified over the exact bytes received, before parsing.
 * Verifying before parsing matters: the JSON parser is the largest piece of
 * untrusted-input handling in the agent, and it should only ever see bytes the
 * server actually produced.
 */

#include "tux_agent.h"

#include <jansson.h>
#include <fcntl.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <sys/stat.h>
#include <unistd.h>

struct tux_policy {
    long       version;
    int        offline_days;
    char       organization[128];
    /*  Section 43: the server sends a normalized effective policy, so these are
     *  answers rather than inputs -- the agent never resolves inheritance.
     *  -1 means the server did not send the setting, which is different from
     *  "false": a server that has not been upgraded must not be read as one
     *  that has decided to switch something off. */
    int        ssh_root_login;
    uint32_t     software_count;
    tux_software *software;
    int          has_agent_update;
    tux_agent_update agent_update;
    /*  Kerberos, when the organization runs a realm.  The hosts array is kept
     *  as parsed JSON rather than copied into structs: it is written straight
     *  out to /etc/hosts and nothing here needs to look inside it. */
    char       krb_realm[256];
    char       krb_kdc[256];
    json_t    *krb_hosts;
    json_t    *share_exports;
    json_t    *share_mounts;
    uint32_t   user_count;
    uint32_t   group_count;
    tux_user   *users;
    tux_group  *groups;
};

/* ------------------------------------------------------------------ */

static void copy_str(char *dst, size_t cap, const char *src)
{
    if (src == NULL)
        src = "";
    snprintf(dst, cap, "%s", src);
}

/*
 * Verify an envelope and return the decoded inner policy document.
 * Caller frees the returned buffer.
 */
static char *verify_envelope(const char *envelope_json, const char *signing_key_b64, size_t *out_len)
{
    json_t *root, *jpolicy, *jsig;
    json_error_t err;
    const char *policy_b64, *sig_b64;
    unsigned char *decoded = NULL;
    unsigned char sig[TUX_SIG_LEN];
    size_t decoded_len = 0, sig_len = 0, cap;
    char *result = NULL;

    root = json_loads(envelope_json, 0, &err);
    if (root == NULL)
        return NULL;

    jpolicy = json_object_get(root, "policy");
    jsig    = json_object_get(root, "signature");
    if (!json_is_string(jpolicy) || !json_is_string(jsig))
        goto done;

    policy_b64 = json_string_value(jpolicy);
    sig_b64    = json_string_value(jsig);

    if (tux_b64_decode(sig_b64, sig, sizeof(sig), &sig_len) != 0 || sig_len != TUX_SIG_LEN)
        goto done;

    cap = strlen(policy_b64);          /* decoded is always shorter than encoded */
    decoded = malloc(cap + 1);
    if (decoded == NULL)
        goto done;
    if (tux_b64_decode(policy_b64, decoded, cap, &decoded_len) != 0)
        goto done;
    decoded[decoded_len] = '\0';

    if (tux_ed25519_verify(signing_key_b64, decoded, decoded_len, sig, sig_len) != 0) {
        tux_log(3, "policy signature did not verify; the cached policy was not replaced");
        goto done;
    }

    result = (char *)decoded;
    decoded = NULL;
    if (out_len != NULL)
        *out_len = decoded_len;

done:
    free(decoded);
    json_decref(root);
    return result;
}

/* ------------------------------------------------------------------ */

static tux_policy *parse_policy(const char *doc)
{
    json_t *root, *jusers, *jgroups, *v;
    json_error_t err;
    tux_policy *p = NULL;
    size_t i, j;

    root = json_loads(doc, 0, &err);
    if (root == NULL) {
        tux_log(3, "policy document is not valid JSON at line %d: %s", err.line, err.text);
        return NULL;
    }

    p = calloc(1, sizeof(*p));
    if (p == NULL)
        goto fail;

    v = json_object_get(root, "policyVersion");
    p->version = json_is_integer(v) ? (long)json_integer_value(v) : 0;
    v = json_object_get(root, "offlineCacheDays");
    p->offline_days = json_is_integer(v) ? (int)json_integer_value(v) : 14;
    v = json_object_get(root, "organization");
    copy_str(p->organization, sizeof(p->organization), json_is_string(v) ? json_string_value(v) : "");

    {
        json_t *jk = json_object_get(root, "kerberos");
        if (json_is_object(jk)) {
            json_t *jr = json_object_get(jk, "realm");
            json_t *jd = json_object_get(jk, "kdc");
            json_t *jh = json_object_get(jk, "hosts");
            copy_str(p->krb_realm, sizeof(p->krb_realm), json_is_string(jr) ? json_string_value(jr) : "");
            copy_str(p->krb_kdc,   sizeof(p->krb_kdc),   json_is_string(jd) ? json_string_value(jd) : "");
            if (json_is_array(jh))
                p->krb_hosts = json_incref(jh);
        }
        {
            json_t *se = json_object_get(root, "shareExports");
            json_t *sm = json_object_get(root, "shareMounts");
            if (json_is_array(se))
                p->share_exports = json_incref(se);
            if (json_is_array(sm))
                p->share_mounts = json_incref(sm);
        }
    }

    /*  Section 43: the server sends a resolved effective policy.  A server that
     *  predates computer policies sends no settings block at all, and -1 keeps
     *  that distinct from "the administrator switched this off" -- otherwise
     *  every agent would rewrite sshd's configuration the first time it checked
     *  in to an older server. */
    p->ssh_root_login = -1;
    {
        json_t *js = json_object_get(root, "settings");
        if (json_is_object(js)) {
            json_t *sv = json_object_get(js, "sshRootLogin");
            if (json_is_string(sv))
                p->ssh_root_login = strcmp(json_string_value(sv), "true") == 0 ? 1 : 0;
            else if (json_is_boolean(sv))
                p->ssh_root_login = json_is_true(sv) ? 1 : 0;
        }
    }

    /*  Software.  Both distributions' names for each entry come down; which one
     *  this machine uses is decided where the package manager is known. */
    {
        json_t *jsw = json_object_get(root, "software");
        if (json_is_object(jsw)) {
            static const char *const kinds[2] = { "required", "prohibited" };
            size_t total = 0;
            int    k;

            for (k = 0; k < 2; k++) {
                json_t *arr = json_object_get(jsw, kinds[k]);
                if (json_is_array(arr))
                    total += json_array_size(arr);
            }
            if (total > 0 && total < 4096) {
                p->software = calloc(total, sizeof(tux_software));
                if (p->software == NULL)
                    goto fail;
                for (k = 0; k < 2; k++) {
                    json_t *arr = json_object_get(jsw, kinds[k]);
                    size_t  n, wi;
                    if (!json_is_array(arr))
                        continue;
                    n = json_array_size(arr);
                    for (wi = 0; wi < n; wi++) {
                        json_t      *o = json_array_get(arr, wi);
                        tux_software *w = &p->software[p->software_count];
                        if (!json_is_object(o))
                            continue;
                        copy_str(w->name,   sizeof(w->name),   json_string_value(json_object_get(o, "name")));
                        copy_str(w->fedora, sizeof(w->fedora), json_string_value(json_object_get(o, "fedora")));
                        copy_str(w->debian, sizeof(w->debian), json_string_value(json_object_get(o, "debian")));
                        w->prohibited = (k == 1);
                        if (w->name[0] != '\0')
                            p->software_count++;
                    }
                }
            }
        }
    }

    /*  An offered agent release, if any.  Its SHA-256 is inside this signed
     *  document, which is what makes the download verifiable. */
    {
        json_t *ju = json_object_get(root, "agentUpdate");
        if (json_is_object(ju)) {
            copy_str(p->agent_update.version,  sizeof(p->agent_update.version),
                     json_string_value(json_object_get(ju, "version")));
            copy_str(p->agent_update.sha256,   sizeof(p->agent_update.sha256),
                     json_string_value(json_object_get(ju, "sha256")));
            copy_str(p->agent_update.filename, sizeof(p->agent_update.filename),
                     json_string_value(json_object_get(ju, "filename")));
            copy_str(p->agent_update.mode,     sizeof(p->agent_update.mode),
                     json_string_value(json_object_get(ju, "mode")));
            if (p->agent_update.version[0] != '\0' && p->agent_update.sha256[0] != '\0')
                p->has_agent_update = 1;
        }
    }

    jusers  = json_object_get(root, "users");
    jgroups = json_object_get(root, "groups");
    if (!json_is_array(jusers) || !json_is_array(jgroups))
        goto fail;

    p->user_count  = (uint32_t)json_array_size(jusers);
    p->group_count = (uint32_t)json_array_size(jgroups);

    if (p->user_count > 0) {
        p->users = calloc(p->user_count, sizeof(tux_user));
        if (p->users == NULL)
            goto fail;
    }
    if (p->group_count > 0) {
        p->groups = calloc(p->group_count, sizeof(tux_group));
        if (p->groups == NULL)
            goto fail;
    }

    for (i = 0; i < p->user_count; i++) {
        json_t *ju = json_array_get(jusers, i);
        json_t *jg;
        tux_user *u = &p->users[i];

        copy_str(u->name,  sizeof(u->name),  json_string_value(json_object_get(ju, "name")));
        copy_str(u->gecos, sizeof(u->gecos), json_string_value(json_object_get(ju, "gecos")));
        copy_str(u->home,  sizeof(u->home),  json_string_value(json_object_get(ju, "home")));
        copy_str(u->shell, sizeof(u->shell), json_string_value(json_object_get(ju, "shell")));
        u->uid = (uint32_t)json_integer_value(json_object_get(ju, "uid"));
        u->gid = (uint32_t)json_integer_value(json_object_get(ju, "gid"));
        u->can_login = json_is_true(json_object_get(ju, "canLogin"));
        u->can_sudo  = json_is_true(json_object_get(ju, "canSudo"));
        u->can_ssh   = json_is_true(json_object_get(ju, "canSsh"));

        {
            json_t *jk = json_object_get(ju, "sshKeys");
            u->ssh_key_count = 0;
            if (json_is_array(jk)) {
                size_t nk = json_array_size(jk);
                size_t k;
                if (nk > TUX_MAX_SSH_KEYS)
                    nk = TUX_MAX_SSH_KEYS;
                for (k = 0; k < nk; k++) {
                    const char *line = json_string_value(json_array_get(jk, k));
                    if (line == NULL)
                        continue;
                    copy_str(u->ssh_keys[u->ssh_key_count], TUX_MAX_SSH_KEY, line);
                    u->ssh_key_count++;
                }
            }
        }

        jg = json_object_get(ju, "groups");
        if (json_is_array(jg)) {
            size_t n = json_array_size(jg);
            if (n > TUX_MAX_GROUPS)
                n = TUX_MAX_GROUPS;
            for (j = 0; j < n; j++)
                copy_str(u->group_names[j], TUX_MAX_NAME, json_string_value(json_array_get(jg, j)));
            u->group_count = (uint32_t)n;
        }
    }

    for (i = 0; i < p->group_count; i++) {
        json_t *jgr = json_array_get(jgroups, i);
        json_t *jm;
        tux_group *g = &p->groups[i];

        copy_str(g->name, sizeof(g->name), json_string_value(json_object_get(jgr, "name")));
        g->gid = (uint32_t)json_integer_value(json_object_get(jgr, "gid"));

        jm = json_object_get(jgr, "members");
        if (json_is_array(jm)) {
            size_t n = json_array_size(jm);
            if (n > TUX_MAX_GROUPS)
                n = TUX_MAX_GROUPS;
            for (j = 0; j < n; j++)
                copy_str(g->members[j], TUX_MAX_NAME, json_string_value(json_array_get(jm, j)));
            g->member_count = (uint32_t)n;
        }
    }

    /* Resolve each user's group names to gids now, so initgroups -- which runs
     * on the login path -- is a array walk rather than repeated name lookups. */
    for (i = 0; i < p->user_count; i++) {
        tux_user *u = &p->users[i];
        uint32_t k, resolved = 0;
        for (k = 0; k < u->group_count; k++) {
            const tux_group *g = tux_policy_group_by_name(p, u->group_names[k]);
            if (g != NULL)
                u->groups[resolved++] = g->gid;
        }
        u->group_count = resolved;
    }

    json_decref(root);
    return p;

fail:
    json_decref(root);
    tux_policy_free(p);
    return NULL;
}

/* ------------------------------------------------------------------ */

tux_policy *tux_policy_load(const char *path, const char *signing_key_b64)
{
    FILE *f;
    long size;
    char *envelope, *doc;
    tux_policy *p;

    f = fopen(path, "r");
    if (f == NULL)
        return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    size = ftell(f);
    if (size <= 0 || size > 32L * 1024L * 1024L) {
        fclose(f);
        return NULL;
    }
    rewind(f);

    envelope = malloc((size_t)size + 1);
    if (envelope == NULL) {
        fclose(f);
        return NULL;
    }
    if (fread(envelope, 1, (size_t)size, f) != (size_t)size) {
        free(envelope);
        fclose(f);
        return NULL;
    }
    envelope[size] = '\0';
    fclose(f);

    doc = verify_envelope(envelope, signing_key_b64, NULL);
    free(envelope);
    if (doc == NULL)
        return NULL;

    p = parse_policy(doc);
    free(doc);
    return p;
}

int tux_policy_store(const char *path, const char *envelope_json, const char *signing_key_b64)
{
    char *doc;
    char tmp[TUX_MAX_PATH];
    FILE *f;
    int fd;

    /* Verify before writing.  A policy that would not load is not worth
     * replacing a working one with. */
    doc = verify_envelope(envelope_json, signing_key_b64, NULL);
    if (doc == NULL)
        return -1;
    free(doc);

    snprintf(tmp, sizeof(tmp), "%s.new", path);
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    if (fd < 0)
        return -1;
    f = fdopen(fd, "w");
    if (f == NULL) {
        close(fd);
        return -1;
    }
    if (fputs(envelope_json, f) == EOF) {
        fclose(f);
        unlink(tmp);
        return -1;
    }
    fflush(f);
    fsync(fileno(f));
    fclose(f);

    /* Atomic replace: a crash mid-write leaves the old policy intact rather
     * than a truncated one that would fail to verify and lock out every
     * central user on the machine. */
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

void tux_policy_free(tux_policy *p)
{
    if (p == NULL)
        return;
    free(p->users);
    free(p->groups);
    free(p->software);
    if (p->krb_hosts != NULL)
        json_decref(p->krb_hosts);
    if (p->share_exports != NULL)
        json_decref(p->share_exports);
    if (p->share_mounts != NULL)
        json_decref(p->share_mounts);
    free(p);
}

/*  Kerberos configuration, as the server resolved it.  Accessors rather than
 *  exposed fields, for the same reason the rest of this struct is opaque: the
 *  agent's modules read policy, they never build one. */
const char *tux_policy_kerberos_realm(const tux_policy *p)
{
    return (p == NULL || p->krb_realm[0] == '\0') ? NULL : p->krb_realm;
}

const char *tux_policy_kerberos_kdc(const tux_policy *p)
{
    return (p == NULL || p->krb_kdc[0] == '\0') ? NULL : p->krb_kdc;
}

void *tux_policy_kerberos_hosts(const tux_policy *p)
{
    return p == NULL ? NULL : (void *)p->krb_hosts;
}

void *tux_policy_share_exports(const tux_policy *p)
{
    return p == NULL ? NULL : (void *)p->share_exports;
}

void *tux_policy_share_mounts(const tux_policy *p)
{
    return p == NULL ? NULL : (void *)p->share_mounts;
}

long tux_policy_version(const tux_policy *p)
{
    return p == NULL ? 0 : p->version;
}

long tux_policy_seen_version(void)
{
    FILE *f;
    long v = 0;

    f = fopen(TUX_POLICY_SEEN_FILE, "r");
    if (f == NULL)
        return 0;
    /*  An unreadable or garbage mark reads as 0, which accepts whatever is on
     *  disk.  That is deliberate: this file appearing damaged must not lock a
     *  machine out, because the mark is a tamper *detector*, not the thing
     *  permissions depend on. */
    if (fscanf(f, "%ld", &v) != 1)
        v = 0;
    fclose(f);
    return v < 0 ? 0 : v;
}

int tux_policy_record_version(long v)
{
    FILE *f;
    int fd;

    /*  0600 from the moment it exists, via open() rather than fopen()+chmod:
     *  the window between the two is small and there is no reason to have one. */
    fd = open(TUX_POLICY_SEEN_FILE, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return -1;
    f = fdopen(fd, "w");
    if (f == NULL) {
        close(fd);
        return -1;
    }
    fprintf(f, "%ld\n", v);
    if (fflush(f) != 0 || fsync(fileno(f)) != 0) {
        fclose(f);
        return -1;
    }
    return fclose(f) == 0 ? 0 : -1;
}

/*
 * Whether policy says root may log in over SSH.
 *
 * Returns -1 when the server said nothing, which the caller must treat as "do
 * not touch the setting" rather than "no".  A server that predates computer
 * policies sends no settings at all, and reading that as a decision would have
 * every agent quietly rewrite sshd's configuration the first time it checked in.
 */
int tux_policy_ssh_root_login(const tux_policy *p)
{
    return p == NULL ? -1 : p->ssh_root_login;
}

const tux_agent_update *tux_policy_agent_update(const tux_policy *p)
{
    if (p == NULL || !p->has_agent_update)
        return NULL;
    return &p->agent_update;
}

uint32_t tux_policy_software_count(const tux_policy *p)
{
    return p == NULL ? 0 : p->software_count;
}

const tux_software *tux_policy_software(const tux_policy *p, uint32_t i)
{
    if (p == NULL || i >= p->software_count)
        return NULL;
    return &p->software[i];
}

/*
 * Apply the settings the server resolved for this computer.
 *
 * Section 45 asks for policy application to be transactional where practical:
 * validate, preserve, apply, verify, report.  For a file this means writing a
 * temporary file and renaming it, so an interrupted apply leaves the previous
 * configuration rather than half of the new one -- sshd would refuse to start
 * on a truncated file, and a machine whose ssh server will not start is a
 * machine nobody can reach to fix it.
 *
 * WHAT IS DELIBERATELY NOT DONE HERE
 *
 * Nothing is written when the value already matches, so a check-in that changes
 * nothing does not restart sshd.  Restarting a service every few minutes
 * because policy was re-delivered is how a management agent becomes the reason
 * an administrator disables it.
 *
 * Returns the number of settings actually changed.
 */
int tux_policy_apply_settings(const tux_policy *p)
{
    static const char *const path = "/etc/ssh/sshd_config.d/61-tuxdom-policy.conf";
    char tmp[TUX_MAX_PATH];
    char current[256];
    const char *want;
    FILE *f;
    int root_login;
    int changed = 0;

    if (p == NULL)
        return 0;

    root_login = tux_policy_ssh_root_login(p);
    if (root_login < 0) {
        /*  Nothing manages this any more -- either no policy ever set it, or the
         *  policy that did was deleted.  If we previously wrote the drop-in,
         *  take it away again so the machine goes back to its own configuration.
         *
         *  Without this, deleting a policy would leave every computer it reached
         *  permanently holding the last value it was given, and the only way
         *  back would be to visit each machine.  "Undo" has to actually undo, or
         *  administrators stop trusting the thing that applied it.
         *
         *  Only the file this agent wrote is removed; nothing else in
         *  sshd_config.d is touched. */
        if (access(path, F_OK) == 0) {
            if (unlink(path) == 0) {
                tux_log(LOG_NOTICE, "policy: no longer manages sshRootLogin; removed %s", path);
                if (system("systemctl restart sshd >/dev/null 2>&1 || systemctl restart ssh >/dev/null 2>&1") == -1)
                    tux_log(LOG_WARNING, "policy: could not restart the ssh server");
                return 1;
            }
            tux_log(LOG_WARNING, "policy: cannot remove %s (%s)", path, strerror(errno));
        }
        return 0;
    }

    want = root_login ? "PermitRootLogin yes\n" : "PermitRootLogin no\n";

    /*  Read what is there now.  Comparing before writing is what keeps this
     *  quiet on the ordinary check-in where nothing has changed. */
    current[0] = '\0';
    f = fopen(path, "r");
    if (f != NULL) {
        size_t n = fread(current, 1, sizeof(current) - 1, f);
        current[n] = '\0';
        fclose(f);
    }
    if (strstr(current, want) != NULL)
        return 0;

    snprintf(tmp, sizeof(tmp), "%s.new", path);
    f = fopen(tmp, "w");
    if (f == NULL) {
        tux_log(LOG_WARNING, "policy: cannot write %s (%s); the setting is not applied",
               tmp, strerror(errno));
        return 0;
    }
    fprintf(f, "#  Written by tuxdom from central policy.  Do not edit:\n"
               "#  this file is replaced whenever the policy changes.\n");
    fputs(want, f);
    fflush(f);
    fsync(fileno(f));
    fclose(f);

    if (rename(tmp, path) != 0) {
        tux_log(LOG_WARNING, "policy: cannot replace %s (%s)", path, strerror(errno));
        unlink(tmp);
        return 0;
    }
    changed++;

    /*  A reload is not enough for every sshd setting and the difference is not
     *  worth guessing at, so restart -- but only because something actually
     *  changed.  Existing connections survive a restart; this does not throw
     *  anybody off the machine. */
    if (system("systemctl restart sshd >/dev/null 2>&1 || systemctl restart ssh >/dev/null 2>&1") == -1)
        tux_log(LOG_WARNING, "policy: could not restart the ssh server; the setting takes effect at its next restart");

    tux_log(LOG_NOTICE, "policy: applied sshRootLogin=%s", root_login ? "yes" : "no");
    return changed;
}

int tux_policy_offline_days(const tux_policy *p)
{
    return p == NULL ? 14 : p->offline_days;
}

const tux_user *tux_policy_user_by_name(const tux_policy *p, const char *name)
{
    uint32_t i;
    if (p == NULL || name == NULL)
        return NULL;
    for (i = 0; i < p->user_count; i++) {
        if (strcmp(p->users[i].name, name) == 0)
            return &p->users[i];
    }
    return NULL;
}

const tux_user *tux_policy_user_by_uid(const tux_policy *p, uint32_t uid)
{
    uint32_t i;
    if (p == NULL)
        return NULL;
    for (i = 0; i < p->user_count; i++) {
        if (p->users[i].uid == uid)
            return &p->users[i];
    }
    return NULL;
}

const tux_user *tux_policy_user_at(const tux_policy *p, uint32_t index)
{
    if (p == NULL || index >= p->user_count)
        return NULL;
    return &p->users[index];
}

const tux_group *tux_policy_group_by_name(const tux_policy *p, const char *name)
{
    uint32_t i;
    if (p == NULL || name == NULL)
        return NULL;
    for (i = 0; i < p->group_count; i++) {
        if (strcmp(p->groups[i].name, name) == 0)
            return &p->groups[i];
    }
    return NULL;
}

const tux_group *tux_policy_group_by_gid(const tux_policy *p, uint32_t gid)
{
    uint32_t i;
    if (p == NULL)
        return NULL;
    for (i = 0; i < p->group_count; i++) {
        if (p->groups[i].gid == gid)
            return &p->groups[i];
    }
    return NULL;
}

const tux_group *tux_policy_group_at(const tux_policy *p, uint32_t index)
{
    if (p == NULL || index >= p->group_count)
        return NULL;
    return &p->groups[index];
}
