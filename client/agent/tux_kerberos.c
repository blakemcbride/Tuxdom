/*
 *  Kerberos, configured by the server rather than by a person.
 *
 *  WHY THIS FILE EXISTS.  Kerberos works well and is famous for being painful
 *  to set up.  Almost none of that pain is inherent -- it comes from doing it
 *  by hand: a krb5.conf copied between machines and since drifted, a keytab
 *  someone scp'd two years ago whose key no longer matches, hosts that cannot
 *  resolve each other, and a realm nobody can reconstruct.
 *
 *  Every one of those is an administration problem, and this agent already
 *  administers this machine from a signed document.  So all three pieces of
 *  Kerberos client configuration come from the policy the agent already
 *  fetches, and none of them is ever edited here by anybody:
 *
 *      /etc/krb5.conf    written from the policy's kerberos block
 *      /etc/hosts        a managed block, so names resolve without DNS
 *      /etc/krb5.keytab  fetched once over the machine-authenticated channel
 *
 *  A machine that has never fetched policy has no Kerberos at all, which is
 *  the correct state -- far better than a stale idea of a realm.
 */

#include "tux_agent.h"

#include <jansson.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/*  Our own file inside the include directory the stock krb5.conf already
 *  reads, NOT /etc/krb5.conf itself.
 *
 *  Two reasons, and both matter.  The administrator's file stays theirs -- the
 *  same rule this agent follows for sshd and PAM.  And the agent's unit keeps
 *  ProtectSystem=strict with a narrow ReadWritePaths: one directory can be
 *  opened for this without making the rest of /etc writable, and writing a
 *  temporary file and renaming it (which is what makes the replacement atomic)
 *  needs write permission on the containing DIRECTORY, not just the file. */
#define KRB5_CONF   "/etc/krb5.conf.d/tuxdom.conf"
/*  NOT /etc/krb5.keytab.
 *
 *  Creating a file in /etc needs write permission on that directory, and
 *  granting a management agent the whole of /etc is how it becomes a way to
 *  change anything on the machine.  The keytab therefore lives in the agent's
 *  own state directory, and the krb5 fragment below points Kerberos at it with
 *  default_keytab_name -- so every Kerberos tool finds it without anybody
 *  configuring anything, and the privilege stays where it was. */
#define KEYTAB      "/var/lib/tuxdom/krb5.keytab"
#define HOSTS       "/etc/hosts"

/*  The markers around what this agent owns in /etc/hosts.  Everything outside
 *  them is the administrator's and is never touched -- the same rule the agent
 *  follows for sshd and PAM.  A product that rewrites a whole /etc/hosts will
 *  eventually delete an entry somebody needed and could not explain. */
#define HOSTS_BEGIN "# BEGIN tuxdom -- managed, do not edit"
#define HOSTS_END   "# END tuxdom"

/*  Write a file by writing a temporary one and renaming it.
 *
 *  Not a nicety.  krb5.conf is read by every Kerberos operation on the machine,
 *  and a half-written one during a policy refresh would make authentication
 *  fail for exactly as long as the write took, with no trace afterwards of why. */
static int write_atomic(const char *path, const char *content, mode_t mode)
{
    char tmp[512];
    int fd;
    ssize_t n;
    size_t len = strlen(content);

    if (snprintf(tmp, sizeof(tmp), "%s.sd-tmp", path) >= (int)sizeof(tmp))
        return -1;

    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) {
        tux_log(3, "kerberos: cannot write %s: %s", tmp, strerror(errno));
        return -1;
    }
    n = write(fd, content, len);
    if (n < 0 || (size_t)n != len) {
        close(fd);
        unlink(tmp);
        return -1;
    }
    /*  Durable before the rename, so a power loss cannot leave the new name
     *  pointing at an empty file. */
    if (fsync(fd) != 0) {
        close(fd);
        unlink(tmp);
        return -1;
    }
    close(fd);
    if (chmod(tmp, mode) != 0) {
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, path) != 0) {
        tux_log(3, "kerberos: cannot replace %s: %s", path, strerror(errno));
        unlink(tmp);
        return -1;
    }
    return 0;
}

/*  Replace a file's contents without creating any other file.
 *
 *  Used where the containing directory is deliberately not writable.  Less
 *  robust than temp-and-rename -- an interrupted write leaves a short file
 *  rather than the old one -- and that trade is made knowingly, because the
 *  alternative is a broader privilege that lasts for ever. */
static int write_in_place(const char *path, const char *content, mode_t mode)
{
    int fd;
    size_t len = strlen(content);
    ssize_t n;

    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, mode);
    if (fd < 0) {
        tux_log(3, "kerberos: cannot write %s: %s", path, strerror(errno));
        return -1;
    }
    n = write(fd, content, len);
    if (n < 0 || (size_t)n != len) {
        close(fd);
        return -1;
    }
    if (fsync(fd) != 0) {
        close(fd);
        return -1;
    }
    close(fd);
    return 0;
}

static char *read_all(const char *path, size_t *out_len)
{
    FILE *f = fopen(path, "rb");
    char *buf;
    long sz;

    if (f == NULL)
        return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    sz = ftell(f);
    if (sz < 0 || sz > 8 * 1024 * 1024) {
        fclose(f);
        return NULL;
    }
    rewind(f);
    buf = malloc((size_t)sz + 1);
    if (buf == NULL) {
        fclose(f);
        return NULL;
    }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return NULL;
    }
    buf[sz] = '\0';
    fclose(f);
    if (out_len != NULL)
        *out_len = (size_t)sz;
    return buf;
}

/*  Only letters, digits, dot and hyphen: these strings are written into
 *  /etc/hosts and /etc/krb5.conf, where a newline would let a hostname become
 *  a configuration directive. */
static int safe_name(const char *s)
{
    size_t i;
    if (s == NULL || *s == '\0' || strlen(s) > 253)
        return 0;
    for (i = 0; s[i] != '\0'; i++) {
        if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z')
              || (s[i] >= '0' && s[i] <= '9') || s[i] == '.' || s[i] == '-' || s[i] == '_'))
            return 0;
    }
    return 1;
}

static int safe_address(const char *s)
{
    size_t i;
    if (s == NULL || *s == '\0' || strlen(s) > 45)
        return 0;
    for (i = 0; s[i] != '\0'; i++) {
        if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f')
              || (s[i] >= 'A' && s[i] <= 'F') || s[i] == '.' || s[i] == ':'))
            return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------ */

/*  Make sure /etc/krb5.conf actually reads the directory we write into.
 *
 *  Fedora's stock krb5.conf begins with "includedir /etc/krb5.conf.d/", which
 *  is the entire reason the fragment above works there.  Debian's does not.
 *  On Debian the fragment was written correctly, to the correct path, with the
 *  correct content -- and no Kerberos tool ever read a byte of it.  Nothing
 *  reported an error, because nothing was in error; the file simply was not
 *  part of the configuration.
 *
 *  So one line is added to the top of the administrator's file when it is
 *  missing, and nothing else in it is touched.  That is a smaller intrusion
 *  than owning the whole file, which is what the comment above KRB5_CONF
 *  explains this agent is trying to avoid.
 *
 *  Prepended rather than appended: includedir must sit outside any [section],
 *  and appending would land it inside whatever section happened to be last.
 */
static int ensure_krb5_includedir(void)
{
    static const char *DIRECTIVE = "includedir /etc/krb5.conf.d/";
    char *existing;
    char *out;
    size_t len = 0;
    int rc;

    existing = read_all("/etc/krb5.conf", &len);
    if (existing != NULL && strstr(existing, "includedir /etc/krb5.conf.d") != NULL) {
        free(existing);
        return 0;               /*  already reads it  */
    }

    out = malloc((existing != NULL ? len : 0) + 256);
    if (out == NULL) {
        free(existing);
        return -1;
    }
    sprintf(out, "%s\n#  Added by tuxdom so that %s is read.\n%s",
            DIRECTIVE, KRB5_CONF, existing != NULL ? existing : "");
    /*  In place, not atomically: a rename needs write permission on /etc
     *  itself, and granting a management agent the whole of /etc is how it
     *  becomes a way to change anything on the machine.  ReadWritePaths grants
     *  this one file. */
    rc = write_in_place("/etc/krb5.conf", out, 0644);
    if (rc == 0)
        tux_log(6, "kerberos: added the include directive to /etc/krb5.conf");
    else
        tux_log(3, "kerberos: could not add the include directive to /etc/krb5.conf; "
                  "the realm configuration will not be read on this machine");
    free(existing);
    free(out);
    return rc;
}

static int write_krb5_conf(const char *realm, const char *kdc)
{
    char buf[4096];
    char lower[256];
    size_t i;
    char *existing;
    int changed;

    if (!safe_name(realm) || !safe_name(kdc)) {
        tux_log(3, "kerberos: the realm or KDC name in policy is not usable");
        return -1;
    }

    snprintf(lower, sizeof(lower), "%s", realm);
    for (i = 0; lower[i] != '\0'; i++) {
        if (lower[i] >= 'A' && lower[i] <= 'Z')
            lower[i] = (char)(lower[i] - 'A' + 'a');
    }

    snprintf(buf, sizeof(buf),
        "#  Written by tuxdom.  Local changes will be replaced.\n"
        "#\n"
        "#  This file comes from the organization's signed policy, so every\n"
        "#  machine has the same one and none of them can drift.\n"
        "[libdefaults]\n"
        "    default_realm = %s\n"
        "    dns_lookup_realm = false\n"
        "    dns_lookup_kdc = false\n"
        "    ticket_lifetime = 10h\n"
        "    renew_lifetime = 7d\n"
        "    forwardable = true\n"
        "    rdns = false\n"
        "    default_keytab_name = FILE:" KEYTAB "\n"
        "\n"
        "[realms]\n"
        "    %s = {\n"
        "        kdc = %s\n"
        "        admin_server = %s\n"
        "    }\n"
        "\n"
        "[domain_realm]\n"
        "    .%s = %s\n"
        "    %s = %s\n",
        realm, realm, kdc, kdc, lower, realm, lower, realm);

    /*  Only rewrite when it would differ.  Rewriting an identical file on every
     *  check-in churns the mtime and makes "when did this machine's Kerberos
     *  configuration last change?" unanswerable. */
    existing = read_all(KRB5_CONF, NULL);
    changed = (existing == NULL) || strcmp(existing, buf) != 0;
    free(existing);
    if (!changed)
        return 0;

    /*  In place, like /etc/hosts.  A temp file would be created as plain
     *  etc_t and would need its own SELinux label rule under a different name;
     *  writing the real name lets one named file-transition cover it exactly. */
    if (write_in_place(KRB5_CONF, buf, 0644) != 0)
        return -1;
    tux_log(1, "kerberos: wrote %s for realm %s", KRB5_CONF, realm);
    return 1;
}

/*  Publish the fleet's names in /etc/hosts.
 *
 *  Kerberos resolves host NAMES, and an organization that has not deployed DNS
 *  cannot use it at all -- which is the prerequisite that stops most people
 *  before they start.  The server already knows every machine's name and the
 *  address it last checked in from, so it sends them and this writes them into
 *  a block it owns.  That turns "you must run DNS first" into something the
 *  product does on the administrator's behalf.
 *
 *  It is deliberately a fallback, not a replacement: real DNS, where it exists,
 *  is consulted first on most systems and is always the better answer. */
static int write_hosts_block(json_t *hosts, const char *kdc_name, const char *kdc_addr)
{
    char *existing;
    char *out;
    size_t cap, used = 0;
    size_t i, n;
    const char *begin_at, *end_at;

    n = json_is_array(hosts) ? json_array_size(hosts) : 0;
    if (n == 0)
        return 0;

    existing = read_all(HOSTS, NULL);
    if (existing == NULL)
        existing = strdup("");
    if (existing == NULL)
        return -1;

    cap = strlen(existing) + n * 320 + 512;
    out = malloc(cap);
    if (out == NULL) {
        free(existing);
        return -1;
    }
    out[0] = '\0';

    /*  Everything before our block, then our block, then everything after.
     *  A block that has been removed by hand is simply re-added; one that is
     *  present is replaced in place, so the file keeps its shape. */
    begin_at = strstr(existing, HOSTS_BEGIN);
    if (begin_at != NULL) {
        used = (size_t)(begin_at - existing);
        memcpy(out, existing, used);
        out[used] = '\0';
        end_at = strstr(begin_at, HOSTS_END);
    } else {
        used = strlen(existing);
        memcpy(out, existing, used);
        out[used] = '\0';
        if (used > 0 && out[used - 1] != '\n') {
            strcat(out, "\n");
            used++;
        }
        end_at = NULL;
    }

    strcat(out, HOSTS_BEGIN "\n"
                "#  Names of the computers in this organization, so Kerberos can\n"
                "#  resolve them without DNS.  Managed by tuxdom: edits\n"
                "#  between these markers are replaced at the next check-in.\n");

    for (i = 0; i < n; i++) {
        json_t *h = json_array_get(hosts, i);
        const char *name, *ip;
        char line[400];

        if (!json_is_object(h))
            continue;
        name = json_string_value(json_object_get(h, "name"));
        ip   = json_string_value(json_object_get(h, "ip"));
        if (!safe_name(name) || !safe_address(ip)) {
            tux_log(2, "kerberos: skipping an unusable host entry from policy");
            continue;
        }
        snprintf(line, sizeof(line), "%s\t%s\n", ip, name);
        if (strlen(out) + strlen(line) + 64 >= cap)
            break;
        strcat(out, line);
    }
    /*  The KDC itself.
     *
     *  Every OTHER machine's address is known to the server because it checked
     *  in from it; the SERVER's own address is not something it can observe
     *  that way.  The agent already knows it -- it is talking to it -- so the
     *  name is pinned to the address this machine actually reaches it at.
     *  Deriving it here rather than sending it also means it stays right when
     *  a machine reaches the server by a different route. */
    if (kdc_name != NULL && kdc_addr != NULL
        && safe_name(kdc_name) && safe_address(kdc_addr)) {
        char line[400];
        snprintf(line, sizeof(line), "%s\t%s\n", kdc_addr, kdc_name);
        if (strlen(out) + strlen(line) + 64 < cap)
            strcat(out, line);
    }

    strcat(out, HOSTS_END "\n");

    if (end_at != NULL) {
        const char *rest = end_at + strlen(HOSTS_END);
        if (*rest == '\n')
            rest++;
        if (strlen(out) + strlen(rest) + 2 < cap)
            strcat(out, rest);
    }

    /*  Unchanged files are left alone; /etc/hosts is read constantly and there
     *  is no reason to touch it every check-in. */
    if (strcmp(existing, out) == 0) {
        free(existing);
        free(out);
        return 0;
    }

    /*  In place, not temp-and-rename.  Renaming needs write permission on
     *  /etc, and granting that to a management agent is how it turns into a way
     *  to change anything on the machine -- the agent's own unit says so.  The
     *  whole file is built in memory first and written with a single write(),
     *  so the window in which a reader could see a partial file is one syscall
     *  wide rather than a loop. */
    if (write_in_place(HOSTS, out, 0644) != 0) {
        free(existing);
        free(out);
        return -1;
    }
    tux_log(1, "kerberos: updated the managed block in %s", HOSTS);
    free(existing);
    free(out);
    return 1;
}

/*  Fetch this machine's keytab, once.
 *
 *  Asking rotates the key on the server, invalidating whatever this machine had
 *  before -- so this asks only when there is no keytab, never on a schedule.
 *  An agent that refreshed its keytab on every check-in would break itself
 *  every time the fetch succeeded and the write did not. */
static int fetch_keytab(const tux_config *cfg)
{
    tux_response resp;
    json_t *root, *v;
    json_error_t err;
    const char *b64;
    unsigned char *raw;
    size_t raw_len;
    int rc = -1;

    if (access(KEYTAB, F_OK) == 0)
        return 0;

    memset(&resp, 0, sizeof(resp));
    if (tux_http_signed(cfg, "POST", "/api/v1/kerberos-keytab", "{}", &resp) != 0
        || resp.status != 200 || resp.body == NULL) {
        tux_log(2, "kerberos: could not collect a keytab (http %ld)", resp.status);
        free(resp.body);
        return -1;
    }

    root = json_loads(resp.body, 0, &err);
    free(resp.body);
    if (root == NULL)
        return -1;

    v = json_object_get(root, "configured");
    if (!json_is_true(v)) {
        json_decref(root);
        return 0;                       /* no realm; nothing to install */
    }

    b64 = json_string_value(json_object_get(root, "keytab"));
    if (b64 == NULL || *b64 == '\0') {
        json_decref(root);
        return -1;
    }

    raw_len = 0;
    raw = malloc(strlen(b64) + 4);
    if (raw != NULL && tux_b64_decode(b64, raw, strlen(b64) + 4, &raw_len) == 0 && raw_len > 0) {
        char tmp[512];
        int fd;

        snprintf(tmp, sizeof(tmp), "%s.sd-tmp", KEYTAB);
        /*  0600 from the moment it exists.  A keytab is this machine's
         *  credential: anything that can read it can be this host. */
        fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd < 0)
            tux_log(3, "kerberos: cannot write %s: %s", tmp, strerror(errno));
        if (fd >= 0) {
            if (write(fd, raw, raw_len) == (ssize_t)raw_len && fsync(fd) == 0) {
                close(fd);
                if (rename(tmp, KEYTAB) == 0) {
                    tux_log(1, "kerberos: installed this computer's keytab");
                    rc = 1;
                } else {
                    unlink(tmp);
                }
            } else {
                close(fd);
                unlink(tmp);
            }
        }
    }
    free(raw);
    json_decref(root);
    return rc;
}

/* ------------------------------------------------------------------ */

int tux_kerberos_apply(const tux_policy *p, const tux_config *cfg)
{
    const char *realm = tux_policy_kerberos_realm(p);
    const char *kdc   = tux_policy_kerberos_kdc(p);
    json_t *hosts;
    int changed = 0;

    /*  No realm in policy means the organization does not run Kerberos.  This
     *  does NOT remove an existing krb5.conf: a machine whose server has been
     *  downgraded, or which fetched an older policy, must not have its working
     *  Kerberos configuration deleted underneath it. */
    if (realm == NULL || *realm == '\0')
        return 0;

    if (write_krb5_conf(realm, kdc) > 0)
        changed++;
    /*  After the fragment, so a machine that already had one still gets the
     *  include line it may be missing. */
    ensure_krb5_includedir();

    hosts = (json_t *)tux_policy_kerberos_hosts(p);
    {
        /*  https://host[:port] -> host */
        char addr[256];
        const char *h = strstr(cfg->server_url, "://");
        size_t i = 0;

        addr[0] = '\0';
        if (h != NULL) {
            h += 3;
            while (h[i] != '\0' && h[i] != ':' && h[i] != '/' && i < sizeof(addr) - 1) {
                addr[i] = h[i];
                i++;
            }
            addr[i] = '\0';
        }
        if (write_hosts_block(hosts, kdc, addr[0] ? addr : NULL) > 0)
            changed++;
    }

    if (fetch_keytab(cfg) > 0)
        changed++;

    return changed;
}
