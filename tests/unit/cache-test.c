/*
 * Offline credential cache.
 *
 * Runs against a throwaway /var/lib/tuxdom, so it needs root but touches
 * nothing a real installation owns beyond that directory -- which it refuses to
 * run against if a real machine key is already there.
 *
 * Expiry is the part that cannot be tested any other way: waiting out a
 * fourteen-day window is not a test. tux_cache_put_at exists so the age can be
 * set explicitly, which is why it is a real API rather than a test hook.
 *
 *   gcc -o cache-test cache-test.c ../../client/agent/tux_util.c \
 *       ../../client/agent/tux_crypto.c ../../client/agent/tux_policy.c \
 *       ../../client/common/tux_proto.c -I../../client/agent \
 *       -lcrypto -largon2 -ljansson -lcurl
 */

#include "tux_agent.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int failures;

static void check(int ok, const char *what)
{
    printf("  %s  %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok)
        failures++;
}

/* Does the raw file contain this string anywhere? */
static int file_contains(const char *path, const char *needle)
{
    FILE *f = fopen(path, "rb");
    static char buf[1024 * 1024];
    size_t n;
    int found = 0;
    size_t nlen = strlen(needle);
    size_t i;

    if (f == NULL)
        return 0;
    n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    if (n < nlen)
        return 0;
    for (i = 0; i + nlen <= n; i++) {
        if (memcmp(buf + i, needle, nlen) == 0) {
            found = 1;
            break;
        }
    }
    return found;
}

int main(void)
{
    struct stat st;
    char pub[128];
    long now = (long)time(NULL);

    if (geteuid() != 0) {
        fprintf(stderr, "cache-test must run as root (it writes %s)\n", TUX_LIB_DIR);
        return 77;
    }

    /* Refuse to clobber a real installation. */
    if (stat(TUX_CONFIG_FILE, &st) == 0) {
        fprintf(stderr, "This computer is joined to an organization (%s exists).\n"
                        "Refusing to run: this test destroys %s.\n",
                TUX_CONFIG_FILE, TUX_LIB_DIR);
        return 77;
    }

    tux_log_init("cache-test", 1);

    if (mkdir(TUX_LIB_DIR, 0700) != 0 && errno != EEXIST) {
        perror("mkdir");
        return 1;
    }
    unlink(TUX_CACHE_FILE);
    unlink(TUX_MACHINE_KEY_FILE);

    printf("\n== key material\n");
    check(tux_key_generate(TUX_MACHINE_KEY_FILE, pub, sizeof(pub)) == 0,
          "machine key generated");
    {
        unsigned char k1[32], k2[32];
        check(tux_cache_key(k1) == 0, "cache key derives from the machine key");
        check(tux_cache_key(k2) == 0 && memcmp(k1, k2, 32) == 0,
              "derivation is deterministic");
    }

    printf("\n== storing and verifying\n");
    check(tux_cache_put("mary", "correct-password") == 0, "credential cached");
    check(stat(TUX_CACHE_FILE, &st) == 0, "cache file created");
    check((st.st_mode & 0777) == 0600, "cache file is 0600");

    check(tux_cache_verify("mary", "correct-password", 14) == 0,
          "correct password accepted");
    check(tux_cache_verify("mary", "wrong-password", 14) != 0,
          "wrong password refused");
    check(tux_cache_verify("nobody", "correct-password", 14) != 0,
          "user with no cached credential refused");

    printf("\n== encrypted at rest\n");
    /* The username and the Argon2id verifier must not be legible in the file.
     * A 0600 plaintext file would pass every functional test above. */
    check(!file_contains(TUX_CACHE_FILE, "mary"),
          "username does not appear in the file");
    check(!file_contains(TUX_CACHE_FILE, "$argon2id$"),
          "verifier does not appear in the file");

    printf("\n== tamper detection\n");
    {
        /* Flip a byte in the ciphertext.  AES-GCM must reject it rather than
         * hand decrypted garbage to the credential parser. */
        FILE *f = fopen(TUX_CACHE_FILE, "r+b");
        int c;
        check(f != NULL, "cache opened for tampering");
        if (f != NULL) {
            fseek(f, 40, SEEK_SET);       /* past nonce and tag, into ciphertext */
            c = fgetc(f);
            fseek(f, 40, SEEK_SET);
            fputc(c ^ 0xff, f);
            fclose(f);
        }
        check(tux_cache_verify("mary", "correct-password", 14) != 0,
              "tampered cache is rejected, not silently accepted");
    }

    printf("\n== expiry\n");
    unlink(TUX_CACHE_FILE);
    check(tux_cache_put_at("mary", "correct-password", now - 3L * 86400L) == 0,
          "credential cached with a 3-day-old online sign-in");
    check(tux_cache_verify("mary", "correct-password", 14) == 0,
          "accepted inside a 14-day window");
    check(tux_cache_verify("mary", "correct-password", 2) != 0,
          "refused once past a 2-day window");
    check(tux_cache_verify("mary", "correct-password", 0) == 0,
          "zero days means no expiry, not instant expiry");

    printf("\n== a stale entry does not renew itself\n");
    /* Verifying offline must not update the timestamp: a laptop that never
     * reconnects would otherwise extend its own credentials forever. */
    check(tux_cache_verify("mary", "correct-password", 14) == 0, "verified again");
    check(tux_cache_verify("mary", "correct-password", 2) != 0,
          "still expired against the 2-day window after a successful check");

    printf("\n== multiple users\n");
    unlink(TUX_CACHE_FILE);
    check(tux_cache_put("mary", "mary-pw") == 0, "first user cached");
    check(tux_cache_put("bob", "bob-pw") == 0, "second user cached");
    check(tux_cache_verify("mary", "mary-pw", 14) == 0, "first user still verifies");
    check(tux_cache_verify("bob", "bob-pw", 14) == 0, "second user verifies");
    check(tux_cache_verify("mary", "bob-pw", 14) != 0, "passwords are not interchangeable");

    printf("\n== re-caching replaces rather than duplicates\n");
    check(tux_cache_put("mary", "new-password") == 0, "password updated");
    check(tux_cache_verify("mary", "new-password", 14) == 0, "new password verifies");
    check(tux_cache_verify("mary", "mary-pw", 14) != 0, "old password no longer verifies");
    check(tux_cache_verify("bob", "bob-pw", 14) == 0, "other users unaffected");

    printf("\n== does this computer actually hold credentials\n");
    /*  The agent reports this at every check-in and the console turns it into a
     *  sentence about a machine that might be stolen: "users who signed in here
     *  can still sign in offline".  So it has to mean what it says.
     *
     *  An encrypted file is never zero bytes -- it carries a 12-byte nonce and a
     *  16-byte tag whatever the plaintext is -- so asking the filesystem how big
     *  the cache is answers a different question from the one being asked. */
    unlink(TUX_CACHE_FILE);
    check(tux_cache_has_entries() == 0, "no cache file: reports no credentials");

    check(tux_cache_put("mary", "mary-pw") == 0, "one user cached");
    check(tux_cache_has_entries() == 1, "reports credentials");

    /*  Exactly what tux_cache_purge_missing leaves behind when the last cached
     *  user is disabled centrally -- the case the administrator most needs a
     *  true answer for, because it is the one they just acted on. */
    check(tux_encrypt_to_file(TUX_CACHE_FILE, (const unsigned char *)"", 0) == 0,
          "cache emptied, as a purge of the last user leaves it");
    check(tux_cache_has_entries() == 0,
          "an emptied cache reports NO credentials");

    /*  A cache that will not decrypt holds nothing anyone can use, so it must
     *  not be reported as holding credentials either. */
    {
        FILE *g = fopen(TUX_CACHE_FILE, "wb");
        if (g != NULL) {
            fwrite("not a cache at all, just bytes", 1, 30, g);
            fclose(g);
        }
    }
    check(tux_cache_has_entries() == 0, "an unreadable cache reports no credentials");

    unlink(TUX_CACHE_FILE);

    printf("\n== a corrupted entry\n");
    /*  docs/failure-matrix.md, "The offline cache is corrupted", claims three
     *  things.  phase6 drives only the third (online sign-in still works), and
     *  the first two are what the row is actually about:
     *
     *    - malformed lines are skipped,
     *    - a user with no parsable entry cannot authenticate offline,
     *    - online authentication is unaffected and rewrites the entry.
     *
     *  A cache is authenticated, so a corrupt one normally fails to decrypt as
     *  a whole -- that case is already covered above.  This is the other one:
     *  a *validly encrypted* cache whose contents are damaged, which is what a
     *  partial write or a bug in this file would produce. */
    unlink(TUX_CACHE_FILE);
    check(tux_cache_put("bob", "bob-pw") == 0, "a good entry exists");
    {
        unsigned char *plain = NULL;
        size_t plen = 0;
        char rebuilt[4096];
        int n;

        check(tux_decrypt_from_file(TUX_CACHE_FILE, &plain, &plen) == 0, "cache reads back");
        /*  bob's real line, plus one entry with no hash/timestamp separator and
         *  one line with no separator at all. */
        n = snprintf(rebuilt, sizeof(rebuilt),
                     "mary:this-entry-has-no-second-separator\n"
                     "%.*s"
                     "a-line-with-no-separator-at-all\n",
                     (int)plen, (const char *)plain);
        free(plain);
        check(n > 0 && (size_t)n < sizeof(rebuilt), "damaged cache built");
        check(tux_encrypt_to_file(TUX_CACHE_FILE, (const unsigned char *)rebuilt, (size_t)n) == 0,
              "damaged cache written, still validly encrypted");
    }

    check(tux_cache_verify("mary", "mary-pw", 14) != 0,
          "a user whose entry is unparsable cannot authenticate offline");
    check(tux_cache_verify("mary", "this-entry-has-no-second-separator", 14) != 0,
          "and the damaged text itself is not accepted as her password");
    check(tux_cache_verify("bob", "bob-pw", 14) == 0,
          "malformed lines are skipped -- another user still verifies");
    check(tux_cache_has_entries() == 1, "the cache still reports the entry that is usable");

    /*  The recovery the row promises: one online sign-in repairs her entry. */
    check(tux_cache_put("mary", "mary-pw") == 0, "an online sign-in rewrites her entry");
    check(tux_cache_verify("mary", "mary-pw", 14) == 0, "she can authenticate offline again");
    check(tux_cache_verify("bob", "bob-pw", 14) == 0, "and bob was not disturbed by the repair");

    printf("\n== a new machine key makes the cache unreadable\n");
    /* "tuxdom leave" deletes machine.key.  That must be enough on its
     * own to render any leftover cache useless. */
    check(tux_key_generate(TUX_MACHINE_KEY_FILE, pub, sizeof(pub)) == 0, "machine re-keyed");
    check(tux_cache_verify("bob", "bob-pw", 14) != 0,
          "cache from the previous identity cannot be read");

    unlink(TUX_CACHE_FILE);
    unlink(TUX_MACHINE_KEY_FILE);

    printf("\n%s (%d failures)\n\n", failures == 0 ? "ALL PASS" : "FAILURES", failures);
    return failures == 0 ? 0 : 1;
}
