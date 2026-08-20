/*
 * tuxdom -- code shared by the agent daemon and the tuxdom command.
 *
 * Configuration, logging, the offline credential cache, and home-directory
 * creation.  These live here rather than in the daemon because the command-line
 * tool needs the same configuration parsing and the same view of the cache --
 * "tuxdom status" would otherwise have to reimplement both and could
 * drift out of agreement with the daemon about what the machine's state is.
 */

#include "tux_agent.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

static int log_foreground;

/* ------------------------------------------------------------------ */
/* Logging                                                              */
/* ------------------------------------------------------------------ */

void tux_log_init(const char *ident, int foreground)
{
    log_foreground = foreground;
    if (!foreground)
        openlog(ident, LOG_PID, LOG_AUTHPRIV);
}

void tux_log(int priority, const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    if (log_foreground) {
        vfprintf(stderr, fmt, ap);
        fputc('\n', stderr);
    } else {
        vsyslog(priority, fmt, ap);
    }
    va_end(ap);
}

/* ------------------------------------------------------------------ */
/* Configuration                                                        */
/* ------------------------------------------------------------------ */

int tux_config_load(tux_config *cfg)
{
    FILE *f;
    char line[1024];

    memset(cfg, 0, sizeof(*cfg));
    cfg->checkin_seconds = 300;
    cfg->offline_cache_days = 14;

    f = fopen(TUX_CONFIG_FILE, "r");
    if (f == NULL)
        return -1;

    while (fgets(line, sizeof(line), f) != NULL) {
        char *eq, *key, *val;

        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] == '#' || line[0] == '\0')
            continue;
        eq = strchr(line, '=');
        if (eq == NULL)
            continue;
        *eq = '\0';
        key = line;
        val = eq + 1;
        while (*val == ' ' || *val == '\t')
            val++;
        {
            size_t k = strlen(key);
            while (k > 0 && (key[k - 1] == ' ' || key[k - 1] == '\t'))
                key[--k] = '\0';
        }

        if (strcmp(key, "ServerUrl") == 0)
            snprintf(cfg->server_url, sizeof(cfg->server_url), "%s", val);
        else if (strcmp(key, "MachineId") == 0)
            snprintf(cfg->machine_id, sizeof(cfg->machine_id), "%s", val);
        else if (strcmp(key, "PolicySigningKey") == 0)
            snprintf(cfg->policy_signing_key, sizeof(cfg->policy_signing_key), "%s", val);
        else if (strcmp(key, "CheckinSeconds") == 0)
            cfg->checkin_seconds = atoi(val);
        else if (strcmp(key, "OfflineCacheDays") == 0)
            cfg->offline_cache_days = atoi(val);
        else if (strcmp(key, "Insecure") == 0)
            cfg->insecure = (strcmp(val, "true") == 0);
    }
    fclose(f);
    return cfg->server_url[0] != '\0' ? 0 : -1;
}

int tux_config_save(const tux_config *cfg)
{
    FILE *f;
    int fd;
    char tmp[TUX_MAX_PATH];

    snprintf(tmp, sizeof(tmp), "%s.new", TUX_CONFIG_FILE);
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    if (fd < 0)
        return -1;
    f = fdopen(fd, "w");
    if (f == NULL) {
        close(fd);
        return -1;
    }
    fprintf(f, "# tuxdom agent configuration\n");
    fprintf(f, "# Written by \"tuxdom join\".  Do not edit by hand.\n\n");
    fprintf(f, "ServerUrl = %s\n", cfg->server_url);
    fprintf(f, "MachineId = %s\n", cfg->machine_id);
    fprintf(f, "PolicySigningKey = %s\n", cfg->policy_signing_key);
    fprintf(f, "CheckinSeconds = %d\n", cfg->checkin_seconds);
    fprintf(f, "OfflineCacheDays = %d\n", cfg->offline_cache_days);
    if (cfg->insecure)
        fprintf(f, "Insecure = true\n");
    fflush(f);
    fsync(fileno(f));
    fclose(f);
    return rename(tmp, TUX_CONFIG_FILE);
}

/* ------------------------------------------------------------------ */
/* Offline credential cache                                             */
/*                                                                      */
/* One line per user: name:argon2-encoded:last-online-epoch             */
/* Mode 0600.  See IMPLEMENTATION-PLAN.md section 10 -- this protects    */
/* against a non-root local user, not against physical disk theft, and   */
/* the administrator guide has to say so for laptops.                    */
/* ------------------------------------------------------------------ */

/*
 * Rewrite the cache with one user's entry replaced.
 *
 * The whole file is decrypted, edited, and re-encrypted.  At the scale this
 * holds -- the handful of people who have signed in to one computer -- that is
 * simpler and safer than trying to edit ciphertext in place, and it means every
 * write produces a fresh nonce.
 */
int tux_cache_put_at(const char *user, const char *password, long when)
{
    unsigned char *old = NULL;
    size_t old_len = 0;
    char encoded[256];
    char *buf = NULL;
    size_t cap, used = 0;
    int rc = -1;

    if (tux_argon2_hash(password, encoded, sizeof(encoded)) != 0)
        return -1;

    /*  A cache that will not decrypt is treated as empty rather than as a
     *  failure: the machine key may have been replaced by a re-join, and
     *  refusing to write would leave the user unable to build a new entry. */
    if (tux_decrypt_from_file(TUX_CACHE_FILE, &old, &old_len) != 0) {
        old = NULL;
        old_len = 0;
    }

    cap = old_len + strlen(user) + sizeof(encoded) + 64;
    buf = malloc(cap);
    if (buf == NULL)
        goto done;

    /*  snprintf returns what it WOULD have written, not what it did.  Adding
     *  that to "used" unchecked lets used run past cap, after which "cap - used"
     *  underflows to a huge size_t and the next call writes past the end of the
     *  buffer.  cap is sized so this cannot happen, which is exactly why it
     *  would go unnoticed if it ever stopped being true. */
    if (old != NULL) {
        char *line = strtok((char *)old, "\n");
        while (line != NULL) {
            char *colon = strchr(line, ':');
            if (colon != NULL) {
                *colon = '\0';
                if (strcmp(line, user) != 0) {
                    int w;
                    *colon = ':';
                    w = snprintf(buf + used, cap - used, "%s\n", line);
                    if (w < 0 || (size_t)w >= cap - used)
                        goto done;
                    used += (size_t)w;
                }
            }
            line = strtok(NULL, "\n");
        }
    }

    {
        int w = snprintf(buf + used, cap - used, "%s:%s:%ld\n", user, encoded, when);
        if (w < 0 || (size_t)w >= cap - used)
            goto done;
        used += (size_t)w;
    }

    rc = tux_encrypt_to_file(TUX_CACHE_FILE, (const unsigned char *)buf, used);

done:
    memset(encoded, 0, sizeof(encoded));
    if (buf != NULL) {
        memset(buf, 0, cap);
        free(buf);
    }
    if (old != NULL) {
        memset(old, 0, old_len);
        free(old);
    }
    return rc;
}

int tux_cache_put(const char *user, const char *password)
{
    return tux_cache_put_at(user, password, (long)time(NULL));
}

int tux_cache_verify(const char *user, const char *password, int max_age_days)
{
    unsigned char *plain = NULL;
    size_t len = 0;
    char *line;
    int rc = -1;

    if (tux_decrypt_from_file(TUX_CACHE_FILE, &plain, &len) != 0)
        return -1;

    line = strtok((char *)plain, "\n");
    while (line != NULL) {
        char *c1, *c2;
        long when;

        c1 = strchr(line, ':');
        if (c1 == NULL) {
            line = strtok(NULL, "\n");
            continue;
        }
        *c1 = '\0';
        if (strcmp(line, user) != 0) {
            line = strtok(NULL, "\n");
            continue;
        }
        c2 = strrchr(c1 + 1, ':');
        if (c2 == NULL)
            break;
        *c2 = '\0';
        when = atol(c2 + 1);

        /*  Expiry is measured from the last SUCCESSFUL ONLINE authentication,
         *  not from the last offline one -- otherwise a laptop that never
         *  reconnects would renew its own credentials indefinitely. */
        if (max_age_days > 0 && (long)time(NULL) - when > (long)max_age_days * 86400L) {
            tux_log(LOG_NOTICE, "offline cache for %s expired: last online sign-in was more than %d days ago",
                   user, max_age_days);
            break;
        }
        rc = tux_argon2_verify(password, c1 + 1);
        break;
    }

    memset(plain, 0, len);
    free(plain);
    return rc;
}

/*
 * Does this computer hold credentials anyone could actually use offline?
 *
 * The agent reports this at every check-in and the console renders it as a
 * sentence about a machine that may have been lost or stolen -- "users who
 * signed in here can still sign in offline" -- so it has to answer the question
 * asked rather than something cheaper that usually agrees with it.
 *
 * The size of the file is not that answer.  An encrypted file always carries a
 * nonce and a tag whatever the plaintext is, so an emptied cache is still 28
 * bytes on disk, and a cache that no longer decrypts at all -- the machine was
 * re-keyed by a leave and re-join -- is larger still while holding nothing
 * anybody can use.  An emptied cache is exactly what purging the last centrally
 * disabled user leaves behind, which is the case the administrator most needs a
 * true answer for, because it is the one they just acted on.
 *
 * The standard is the verifier's: an entry needs a name, a hash and a
 * timestamp, so a line without two separators is not one anyone can sign in
 * against and is not counted as one.
 */
int tux_cache_has_entries(void)
{
    unsigned char *plain = NULL;
    size_t len = 0;
    char *line;
    int found = 0;

    if (tux_decrypt_from_file(TUX_CACHE_FILE, &plain, &len) != 0)
        return 0;

    line = strtok((char *)plain, "\n");
    while (line != NULL) {
        const char *c1 = strchr(line, ':');
        if (c1 != NULL && strrchr(c1 + 1, ':') != NULL) {
            found = 1;
            break;
        }
        line = strtok(NULL, "\n");
    }

    memset(plain, 0, len);
    free(plain);
    return found;
}

/*
 * Drop cached credentials for anyone no longer in policy.
 *
 * This is what makes a central disable take effect on a laptop: the moment it
 * reconnects and receives a policy without that user, their ability to log in
 * offline goes away too.
 */
int tux_cache_purge_missing(const tux_policy *p)
{
    unsigned char *plain = NULL;
    size_t len = 0;
    char *buf = NULL, *line;
    size_t cap, used = 0;
    int removed = 0;

    if (tux_decrypt_from_file(TUX_CACHE_FILE, &plain, &len) != 0)
        return 0;

    cap = len + 1;
    buf = malloc(cap);
    if (buf == NULL) {
        free(plain);
        return -1;
    }

    line = strtok((char *)plain, "\n");
    while (line != NULL) {
        char *colon = strchr(line, ':');
        if (colon != NULL) {
            *colon = '\0';
            if (tux_policy_user_by_name(p, line) != NULL) {
                int w;
                *colon = ':';
                /*  See tux_cache_put_at: never advance "used" past "cap" on a
                 *  truncated write, or the next subtraction underflows. */
                w = snprintf(buf + used, cap - used, "%s\n", line);
                if (w < 0 || (size_t)w >= cap - used) {
                    memset(plain, 0, len);
                    memset(buf, 0, cap);
                    free(plain);
                    free(buf);
                    return -1;
                }
                used += (size_t)w;
            } else {
                /*  This is what makes a central disable reach a laptop: the
                 *  moment it reconnects and receives a policy without that
                 *  person, their ability to sign in offline goes too. */
                tux_log(LOG_NOTICE, "removed cached credentials for %s, who is no longer authorized here", line);
                removed++;
            }
        }
        line = strtok(NULL, "\n");
    }

    if (removed > 0) {
        if (tux_encrypt_to_file(TUX_CACHE_FILE, (const unsigned char *)buf, used) != 0)
            removed = -1;
    }

    memset(plain, 0, len);
    memset(buf, 0, cap);
    free(plain);
    free(buf);
    return removed;
}

/* ------------------------------------------------------------------ */
/* Home directories                                                     */
/* ------------------------------------------------------------------ */

static int copy_skel(const char *skel, const char *home, uid_t uid, gid_t gid)
{
    /* Deliberately shallow: copy regular files from /etc/skel only.  A
     * recursive copy that followed symlinks or descended into directories an
     * attacker could influence is a classic privilege-escalation shape, and
     * nothing in a stock skel needs it. */
    DIR *d = opendir(skel);
    struct dirent *e;
    char src[TUX_MAX_PATH], dst[TUX_MAX_PATH];

    if (d == NULL)
        return 0;
    while ((e = readdir(d)) != NULL) {
        struct stat st;
        FILE *in, *out;
        char buf[8192];
        size_t n;
        int outfd;

        if (e->d_name[0] == '.' && (e->d_name[1] == '\0' || (e->d_name[1] == '.' && e->d_name[2] == '\0')))
            continue;
        /*  A truncated path is a different file from the one meant.  For src
         *  the lstat below would simply fail, but dst is about to be created:
         *  truncation would silently put a wrongly named file in someone's
         *  home directory.  Skip the entry instead. */
        if (snprintf(src, sizeof(src), "%s/%s", skel, e->d_name) >= (int)sizeof(src))
            continue;
        if (lstat(src, &st) != 0 || !S_ISREG(st.st_mode))
            continue;

        if (snprintf(dst, sizeof(dst), "%s/%s", home, e->d_name) >= (int)sizeof(dst))
            continue;
        in = fopen(src, "r");
        if (in == NULL)
            continue;
        outfd = open(dst, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, st.st_mode & 0777);
        if (outfd < 0) {
            fclose(in);
            continue;
        }
        out = fdopen(outfd, "w");
        if (out == NULL) {
            close(outfd);
            fclose(in);
            continue;
        }
        while ((n = fread(buf, 1, sizeof(buf), in)) > 0)
            fwrite(buf, 1, n, out);
        fclose(in);
        if (fchown(fileno(out), uid, gid) != 0) {
            /* Leaving a root-owned file in the user's home is worse than none. */
            fclose(out);
            unlink(dst);
            continue;
        }
        fclose(out);
    }
    closedir(d);
    return 0;
}

int tux_home_ensure(const tux_user *u)
{
    struct stat st;

    if (u == NULL || u->home[0] != '/')
        return -1;
    if (stat(u->home, &st) == 0)
        return 0;                      /* already there */

    if (mkdir(u->home, 0700) != 0) {
        tux_log(LOG_ERR, "could not create home directory %s for %s: %s",
               u->home, u->name, strerror(errno));
        return -1;
    }
    if (chown(u->home, (uid_t)u->uid, (gid_t)u->gid) != 0) {
        tux_log(LOG_ERR, "could not set ownership of %s: %s", u->home, strerror(errno));
        rmdir(u->home);
        return -1;
    }
    if (chmod(u->home, 0700) != 0)
        tux_log(LOG_WARNING, "could not set mode on %s: %s", u->home, strerror(errno));

    copy_skel("/etc/skel", u->home, (uid_t)u->uid, (gid_t)u->gid);

    /* No restorecon here.  Under SELinux the labels are already correct: the
     * policy module carries file transitions saying a directory this domain
     * creates in /home is user_home_dir_t and its contents are user_home_t --
     * the same labels useradd produces -- so the kernel applies them at
     * creation and there is nothing left to fix up.
     *
     * This used to shell out to "restorecon -R".  That was a workaround for
     * the missing transitions, and it cost more than it bought: system() runs
     * /bin/sh, so a confined daemon needed shell-exec and a transition to
     * setfiles_t -- the privilege to relabel any file on the machine -- to
     * repair labels the kernel was willing to get right by itself.  It was
     * also this daemon's only shell-out, on the path that runs as root at
     * every first login. */

    tux_log(LOG_INFO, "created home directory %s for %s", u->home, u->name);
    return 0;
}

