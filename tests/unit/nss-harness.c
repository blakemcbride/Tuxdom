/*
 * Exercises the NSS module directly, without installing it.
 *
 * Adding the module to /etc/nsswitch.conf to test it means every process on the
 * machine starts loading it -- which is exactly the risk the module is written
 * to avoid.  dlopen'ing it here calls the same entry points glibc would, in one
 * throwaway process, so a crash or a hang costs nothing.
 *
 * It also deliberately probes the ERANGE path with a too-small buffer.  That is
 * the classic way an NSS module corrupts its caller's heap, and it is not
 * exercised at all by a normal successful lookup.
 *
 *   gcc -o nss-harness nss-harness.c -ldl
 *   ./nss-harness ../../client/build/libnss_tuxdom.so.2 mary
 */

#include <dlfcn.h>
#include <errno.h>
#include <grp.h>
#include <nss.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef enum nss_status (*getpwnam_fn)(const char *, struct passwd *, char *, size_t, int *);
typedef enum nss_status (*getpwuid_fn)(uid_t, struct passwd *, char *, size_t, int *);
typedef enum nss_status (*getgrnam_fn)(const char *, struct group *, char *, size_t, int *);
typedef enum nss_status (*initgroups_fn)(const char *, gid_t, long int *, long int *,
                                         gid_t **, long int, int *);

static const char *status_name(enum nss_status s)
{
    switch (s) {
    case NSS_STATUS_SUCCESS:  return "SUCCESS";
    case NSS_STATUS_NOTFOUND: return "NOTFOUND";
    case NSS_STATUS_UNAVAIL:  return "UNAVAIL";
    case NSS_STATUS_TRYAGAIN: return "TRYAGAIN";
    default:                  return "?";
    }
}

static int failures;

static void check(int ok, const char *what)
{
    printf("  %s  %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok)
        failures++;
}

int main(int argc, char **argv)
{
    void *h;
    getpwnam_fn   pwnam;
    getpwuid_fn   pwuid;
    getgrnam_fn   grnam;
    initgroups_fn initgr;
    struct passwd pw;
    struct group  gr;
    char buf[4096];
    int err = 0;
    enum nss_status st;
    const char *lib  = argc > 1 ? argv[1] : "../../client/build/libnss_tuxdom.so.2";
    const char *user = argc > 2 ? argv[2] : "mary";

    h = dlopen(lib, RTLD_NOW);
    if (h == NULL) {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        return 1;
    }

    pwnam  = (getpwnam_fn)  dlsym(h, "_nss_tuxdom_getpwnam_r");
    pwuid  = (getpwuid_fn)  dlsym(h, "_nss_tuxdom_getpwuid_r");
    grnam  = (getgrnam_fn)  dlsym(h, "_nss_tuxdom_getgrnam_r");
    initgr = (initgroups_fn)dlsym(h, "_nss_tuxdom_initgroups_dyn");
    if (pwnam == NULL || pwuid == NULL || grnam == NULL || initgr == NULL) {
        fprintf(stderr, "the module does not export the expected entry points\n");
        return 1;
    }

    printf("\n== getpwnam_r(\"%s\")\n", user);
    memset(&pw, 0, sizeof(pw));
    st = pwnam(user, &pw, buf, sizeof(buf), &err);
    printf("  status=%s errno=%d\n", status_name(st), err);
    if (st == NSS_STATUS_SUCCESS) {
        printf("  %s:%s:%u:%u:%s:%s:%s\n", pw.pw_name, pw.pw_passwd,
               (unsigned)pw.pw_uid, (unsigned)pw.pw_gid, pw.pw_gecos, pw.pw_dir, pw.pw_shell);
        check(strcmp(pw.pw_name, user) == 0, "name matches");
        check(pw.pw_uid >= 1879048192u, "uid is inside the central range");
        check(pw.pw_dir[0] == '/', "home directory is absolute");
    } else {
        check(0, "lookup succeeded");
    }

    printf("\n== getpwuid_r(%u)\n", (unsigned)pw.pw_uid);
    {
        struct passwd pw2;
        memset(&pw2, 0, sizeof(pw2));
        st = pwuid(pw.pw_uid, &pw2, buf, sizeof(buf), &err);
        check(st == NSS_STATUS_SUCCESS && strcmp(pw2.pw_name, user) == 0,
              "uid lookup returns the same user");
    }

    printf("\n== ERANGE handling (the heap-corruption path)\n");
    {
        char tiny[8];
        struct passwd pw3;
        memset(&pw3, 0, sizeof(pw3));
        err = 0;
        st = pwnam(user, &pw3, tiny, sizeof(tiny), &err);
        printf("  status=%s errno=%d\n", status_name(st), err);
        check(st == NSS_STATUS_TRYAGAIN && err == ERANGE,
              "too-small buffer returns TRYAGAIN/ERANGE instead of overflowing");
    }

    printf("\n== unknown user\n");
    {
        struct passwd pw4;
        memset(&pw4, 0, sizeof(pw4));
        err = 0;
        st = pwnam("definitely-not-a-user", &pw4, buf, sizeof(buf), &err);
        check(st == NSS_STATUS_NOTFOUND, "unknown user returns NOTFOUND");
    }

    printf("\n== getgrnam_r(\"tuxdom-sudo\")\n");
    memset(&gr, 0, sizeof(gr));
    st = grnam("tuxdom-sudo", &gr, buf, sizeof(buf), &err);
    printf("  status=%s\n", status_name(st));
    if (st == NSS_STATUS_SUCCESS) {
        int n = 0;
        while (gr.gr_mem != NULL && gr.gr_mem[n] != NULL)
            n++;
        printf("  gid=%u members=%d\n", (unsigned)gr.gr_gid, n);
        check(1, "the synthetic sudo group resolves");
    } else {
        check(0, "the synthetic sudo group resolves");
    }

    printf("\n== initgroups_dyn(\"%s\")\n", user);
    {
        gid_t  storage[64];
        gid_t *groups = storage;
        long   start = 0, size = 64;
        long   i;

        memset(storage, 0, sizeof(storage));
        st = initgr(user, 100000, &start, &size, &groups, 64, &err);
        printf("  status=%s count=%ld:", status_name(st), start);
        for (i = 0; i < start; i++)
            printf(" %u", (unsigned)groups[i]);
        printf("\n");
        check(st == NSS_STATUS_SUCCESS && start > 0, "supplementary groups returned");
    }

    dlclose(h);

    printf("\n%s (%d failures)\n\n", failures == 0 ? "ALL PASS" : "FAILURES", failures);
    return failures == 0 ? 0 : 1;
}
