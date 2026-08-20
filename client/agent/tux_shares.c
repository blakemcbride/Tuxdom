/*
 *  Shared directories: offering one, and mounting one.
 *
 *  TWO LAYERS, because they answer different questions.  The export decides
 *  which MACHINES may reach a directory; the ACLs decide what each PERSON may
 *  do once there.  A network file protocol cannot express "mary may write and
 *  jo may not", and POSIX ACLs cannot express "only these computers" -- so both
 *  exist and neither is a substitute for the other.
 *
 *  With sec=krb5p the ACLs finally apply to an authenticated identity rather
 *  than a uid the client asserted.  That is the whole reason Kerberos was built
 *  first, and it is why this file never offers sec=sys as a fallback: falling
 *  back would silently turn per-user permissions into per-machine trust.
 *
 *  MOUNTS ARE AUTOMOUNTS, NEVER fstab.  A hard NFS mount to a server that is
 *  down blocks every process that touches the path -- including df and shell
 *  completion -- and in fstab it blocks BOOT.  A laptop that leaves the office
 *  would hang.  With an automount the failure is local to whoever touched it.
 *
 *  AND NEVER "soft".  A soft mount turns a server outage into silent write
 *  errors and truncated files.  An unresponsive server should make things wait,
 *  visibly, rather than corrupt data quietly.
 */

#include "tux_agent.h"

#include <jansson.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define EXPORTS_FILE "/etc/exports.d/tuxdom.exports"
#define UNIT_DIR     "/run/systemd/system"

static int safe_word(const char *s)
{
    size_t i;
    if (s == NULL || *s == '\0' || strlen(s) > 255)
        return 0;
    for (i = 0; s[i] != '\0'; i++) {
        if (!((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z')
              || (s[i] >= '0' && s[i] <= '9') || s[i] == '.' || s[i] == '-'
              || s[i] == '_' || s[i] == '/' || s[i] == ':'))
            return 0;
    }
    return 1;
}

/*  systemd names a mount unit after its path: /srv/a -> srv-a.mount. */
static int unit_name(const char *path, char *out, size_t cap, const char *suffix)
{
    size_t i, n = 0;
    if (path[0] != '/')
        return -1;
    for (i = 1; path[i] != '\0' && n + 2 < cap; i++) {
        if (path[i] == '/') {
            if (path[i + 1] == '\0')
                break;
            out[n++] = '-';
        } else {
            out[n++] = path[i];
        }
    }
    out[n] = '\0';
    if (strlen(out) + strlen(suffix) + 1 >= cap)
        return -1;
    strcat(out, suffix);
    return 0;
}

static int run(const char *const argv[])
{
    pid_t pid = fork();
    int st = 0;
    if (pid < 0)
        return -1;
    if (pid == 0) {
        execv(argv[0], (char *const *)argv);
        _exit(127);
    }
    if (waitpid(pid, &st, 0) < 0)
        return -1;
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}


/*  Make rpc-gssd usable, on either side of a krb5p mount.
 *
 *  Both ends need it: the client to obtain a credential, and the SERVER to
 *  verify one.  Doing this only on the importer produced a mount that failed
 *  with "access denied by server" -- which sounds like a permissions problem
 *  with the export and is not.
 *
 *  Two details, both learned the hard way:
 *
 *    * rpc-gssd ships with ConditionPathExists=/etc/krb5.keytab and reads the
 *      machine credential from there.  This agent keeps the keytab in its own
 *      state directory so that writing it needs no privilege over /etc, so the
 *      service is pointed at it with a drop-in under /run -- which the agent
 *      may write, and which is rewritten from policy after every reboot.
 *
 *    * daemon-reload must come BEFORE enable --now.  Enabling first leaves
 *      systemd looking at the old condition, which it evaluates as unmet and
 *      then SKIPS the service -- reporting neither a failure nor a reason.
 */
static void ensure_gssd(void)
{
    FILE *d;
    const char *dr[] = { "/usr/bin/systemctl", "daemon-reload", NULL };
    const char *mp[] = { "/usr/sbin/modprobe", "rpcsec_gss_krb5", NULL };
    const char *en[] = { "/usr/bin/systemctl", "enable", "--now", "rpc-gssd", NULL };

    if (mkdir("/run/systemd/system/rpc-gssd.service.d", 0755) != 0 && errno != EEXIST)
        tux_log(3, "shares: cannot create the rpc-gssd drop-in directory: %s", strerror(errno));

    d = fopen("/run/systemd/system/rpc-gssd.service.d/tuxdom.conf", "w");
    if (d == NULL) {
        tux_log(3, "shares: cannot write the rpc-gssd drop-in: %s", strerror(errno));
    } else {
        fprintf(d,
            "#  Written by tuxdom.\n"
            "[Unit]\n"
            "ConditionPathExists=\n"
            "ConditionPathExists=/var/lib/tuxdom/krb5.keytab\n"
            "[Service]\n"
            "ExecStart=\n"
            "ExecStart=/usr/sbin/rpc.gssd -k /var/lib/tuxdom/krb5.keytab\n");
        fclose(d);
    }

    run(mp);
    run(dr);      /*  before enable: see above  */
    run(en);
}

/* ---------------------------------------------------------------- exporter */

static int apply_acl(const char *path, json_t *acl)
{
    size_t i, n = json_is_array(acl) ? json_array_size(acl) : 0;
    int failed = 0;
    const char *clear[] = { "/usr/bin/setfacl", "-b", "-k", path, NULL };

    /*  Clear first, then apply what policy says.
     *
     *  setfacl -m only ever ADDS or CHANGES an entry; it never removes one.  So
     *  an agent that only ran -m could grant access and could never take it
     *  away: withdrawing somebody's permission centrally left their ACL entry
     *  on the disk for ever, and the console would report the change as applied.
     *  Revocation that does not revoke is the worst possible shape for this
     *  feature.
     *
     *  -b drops the extended entries and -k the defaults, so what remains after
     *  the loop below is exactly what the server decided -- nothing more.  That
     *  also means an entry added on the machine by hand is removed, which is
     *  the intended trade: these directories are administered centrally, and
     *  the alternative is access nobody can withdraw.
     */
    run(clear);

    for (i = 0; i < n; i++) {
        json_t *e = json_array_get(acl, i);
        const char *kind = json_string_value(json_object_get(e, "kind"));
        const char *name = json_string_value(json_object_get(e, "name"));
        const char *perm = json_string_value(json_object_get(e, "perm"));
        char spec[512], dspec[512];
        const char *argv[6];

        if (kind == NULL || perm == NULL)
            continue;
        if (strcmp(kind, "other") == 0) {
            snprintf(spec,  sizeof(spec),  "other::%s", perm);
            snprintf(dspec, sizeof(dspec), "default:other::%s", perm);
        } else {
            if (!safe_word(name))
                continue;
            snprintf(spec,  sizeof(spec),  "%s:%s:%s", kind, name, perm);
            snprintf(dspec, sizeof(dspec), "default:%s:%s:%s", kind, name, perm);
        }

        /*  The entry, and the same entry as a DEFAULT so that files created in
         *  the share inherit it.  Without the default, permissions are correct
         *  on the directory and wrong on everything anybody puts in it. */
        argv[0] = "/usr/bin/setfacl"; argv[1] = "-m"; argv[2] = spec;  argv[3] = path; argv[4] = NULL;
        if (run(argv) != 0) {
            tux_log(3, "shares: setfacl %s on %s failed", spec, path);
            failed++;
        }
        argv[2] = dspec;
        if (run(argv) != 0)
            failed++;
    }
    return failed;
}

static int write_exports(json_t *exports)
{
    char buf[16384];
    size_t used = 0, i, n = json_array_size(exports);
    FILE *f;
    int acl_failures = 0;

    used += (size_t)snprintf(buf + used, sizeof(buf) - used,
        "#  Written by tuxdom.  Local changes will be replaced.\n"
        "#  This file is ours; /etc/exports belongs to the administrator.\n");

    for (i = 0; i < n; i++) {
        json_t *e = json_array_get(exports, i);
        const char *path = json_string_value(json_object_get(e, "path"));
        json_t *clients = json_object_get(e, "clients");
        size_t c, cn = json_is_array(clients) ? json_array_size(clients) : 0;
        struct stat st;

        if (!safe_word(path))
            continue;
        if (stat(path, &st) != 0 || !S_ISDIR(st.st_mode)) {
            tux_log(3, "shares: %s is not a directory; not exported", path);
            continue;
        }

        /*  ACLs FIRST.  An export whose permissions could not be applied is
         *  worse than no export: it would be reachable with whatever
         *  permissions happened to be there. */
        if (apply_acl(path, json_object_get(e, "acl")) != 0) {
            tux_log(3, "shares: could not set permissions on %s; NOT exporting it", path);
            acl_failures++;
            continue;
        }

        if (cn == 0) {
            tux_log(1, "shares: %s is shared but nobody mounts it; exported to nobody", path);
            continue;
        }

        used += (size_t)snprintf(buf + used, sizeof(buf) - used, "%s", path);
        for (c = 0; c < cn && used < sizeof(buf) - 256; c++) {
            const char *ip = json_string_value(json_array_get(clients, c));
            if (!safe_word(ip))
                continue;
            /*  sec=krb5p: authentication, integrity and privacy.  root_squash
             *  so a client's root is not the server's.  Never sec=sys, which
             *  would make the ACLs above advisory. */
            used += (size_t)snprintf(buf + used, sizeof(buf) - used,
                                     " %s(rw,sec=krb5p,root_squash,no_subtree_check)", ip);
        }
        used += (size_t)snprintf(buf + used, sizeof(buf) - used, "\n");
    }

    mkdir("/etc/exports.d", 0755);
    f = fopen(EXPORTS_FILE, "w");
    if (f == NULL) {
        tux_log(3, "shares: cannot write %s: %s", EXPORTS_FILE, strerror(errno));
        return -1;
    }
    fwrite(buf, 1, used, f);
    fclose(f);

    {
        /*  The server side of GSS as well as the NFS server itself. */
        const char *mp[] = { "/usr/sbin/modprobe", "rpcsec_gss_krb5", NULL };
        const char *en[] = { "/usr/bin/systemctl", "enable", "--now", "nfs-server", NULL };
        const char *ex[] = { "/usr/sbin/exportfs", "-ra", NULL };
        run(mp);
        run(en);
        ensure_gssd();      /*  the server must verify credentials, not just the client  */
        run(ex);
    }
    tux_log(1, "shares: exported %zu director%s", n, n == 1 ? "y" : "ies");
    return acl_failures;
}

/* ---------------------------------------------------------------- importer */

static int write_mounts(json_t *mounts)
{
    size_t i, n = json_is_array(mounts) ? json_array_size(mounts) : 0;
    int made = 0;

    for (i = 0; i < n; i++) {
        json_t *m = json_array_get(mounts, i);
        const char *server = json_string_value(json_object_get(m, "server"));
        const char *export = json_string_value(json_object_get(m, "export"));
        const char *at     = json_string_value(json_object_get(m, "at"));
        int ro = json_is_true(json_object_get(m, "readOnly"));
        char mname[256], aname[256], path[512];
        FILE *f;

        if (!safe_word(server) || !safe_word(export) || !safe_word(at))
            continue;
        if (unit_name(at, mname, sizeof(mname), ".mount") != 0)
            continue;
        if (unit_name(at, aname, sizeof(aname), ".automount") != 0)
            continue;

        mkdir(at, 0755);

        snprintf(path, sizeof(path), "%s/%s", UNIT_DIR, mname);
        f = fopen(path, "w");
        if (f == NULL) {
            tux_log(3, "shares: cannot write %s: %s", path, strerror(errno));
            continue;
        }
        fprintf(f,
            "#  Written by tuxdom.\n"
            "[Unit]\n"
            "Description=%s from %s\n"
            "After=network-online.target\n"
            "[Mount]\n"
            "What=%s:%s\n"
            "Where=%s\n"
            "Type=nfs4\n"
            /*  sec=krb5p, _netdev, and NOT soft: see the header. */
            "Options=sec=krb5p,_netdev%s\n",
            export, server, server, export, at, ro ? ",ro" : "");
        fclose(f);

        snprintf(path, sizeof(path), "%s/%s", UNIT_DIR, aname);
        f = fopen(path, "w");
        if (f == NULL)
            continue;
        fprintf(f,
            "#  Written by tuxdom.\n"
            "[Unit]\n"
            "Description=Automount for %s\n"
            "[Automount]\n"
            "Where=%s\n"
            /*  Mounted on first access, so a server that is down costs the
             *  person who touched the path and nobody else. */
            "TimeoutIdleSec=600\n"
            "[Install]\n"
            "WantedBy=multi-user.target\n", at, at);
        fclose(f);

        {
            /*  A krb5p mount needs the GSS client daemon and the kernel's
             *  Kerberos RPC support.  Without them the mount fails with "an
             *  incorrect mount option was specified", which names the option
             *  rather than the missing service and sends people to check their
             *  syntax.  Started here, on a machine that has a mount to make. */
            const char *dr[] = { "/usr/bin/systemctl", "daemon-reload", NULL };
            const char *st[] = { "/usr/bin/systemctl", "start", aname, NULL };
            ensure_gssd();
            run(dr);
            run(st);
        }
        made++;
    }
    if (made > 0)
        tux_log(1, "shares: %d automount(s) configured", made);
    return made;
}

/* ------------------------------------------------------------------------ */

int tux_shares_apply(const tux_policy *p)
{
    json_t *exports = (json_t *)tux_policy_share_exports(p);
    json_t *mounts  = (json_t *)tux_policy_share_mounts(p);
    int changed = 0;

    /*  Called even when there is nothing to export.
     *
     *  A share that has been withdrawn leaves no shareExports in policy, and
     *  returning early here left the old export in place -- so a directory kept
     *  being served after an administrator had stopped sharing it, which is the
     *  most consequential thing this file could get wrong.  Writing an empty
     *  file and re-exporting is what actually withdraws it. */
    if (exports != NULL) {
        if (write_exports(exports) >= 0)
            changed++;
    } else if (access(EXPORTS_FILE, F_OK) == 0) {
        json_t *empty = json_array();
        if (empty != NULL) {
            write_exports(empty);
            json_decref(empty);
            changed++;
        }
    }
    if (mounts != NULL && json_array_size(mounts) > 0) {
        if (write_mounts(mounts) > 0)
            changed++;
    }
    return changed;
}
