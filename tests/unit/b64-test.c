/*
 * Regression test for tux_b64_decode.
 *
 * The original implementation decoded straight into the caller's buffer.
 * EVP_DecodeBlock always writes a whole number of 3-byte groups, so a
 * 44-character encoding of a 32-byte Ed25519 key writes 33 bytes -- one past
 * the end of the exact-sized buffer every caller uses for a key. The symptom
 * was not a crash but a silent failure: the over-strict capacity guard rejected
 * the decode, tux_key_sign returned -1, and the agent's check-in failed with
 * "http 0" and no explanation.
 *
 * 32 and 64 bytes are tested explicitly because they are the two sizes that
 * actually occur -- an Ed25519 key and an Ed25519 signature -- and both encode
 * to lengths whose 3-byte rounding overshoots the real value.
 *
 *   gcc -o b64-test b64-test.c ../../client/agent/tux_crypto.c \
 *       -I../../client/agent -lcrypto -largon2
 */

#include "tux_agent.h"

#include <stdio.h>
#include <string.h>

static int failures;

static void check(int ok, const char *what)
{
    printf("  %s  %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok)
        failures++;
}

/* Round-trip n bytes through encode/decode using an EXACTLY n-sized output
 * buffer, with canaries on either side to catch a one-byte overshoot. */
static void round_trip(size_t n, const char *label)
{
    struct {
        unsigned char guard_before[16];
        unsigned char buf[128];
        unsigned char guard_after[16];
    } frame;
    unsigned char original[128];
    char encoded[256];
    size_t decoded_len = 0;
    size_t i;
    int ok;

    memset(&frame, 0xAA, sizeof(frame));
    for (i = 0; i < n; i++)
        original[i] = (unsigned char)(i * 7 + 3);

    if (tux_b64_encode(original, n, encoded, sizeof(encoded)) != 0) {
        check(0, label);
        return;
    }

    /* Decode with cap == n exactly, the way every real caller does. */
    ok = tux_b64_decode(encoded, frame.buf, n, &decoded_len) == 0;
    ok = ok && decoded_len == n;
    ok = ok && memcmp(frame.buf, original, n) == 0;

    /* Nothing may have been written past the caller's stated capacity. */
    for (i = n; i < sizeof(frame.buf); i++) {
        if (frame.buf[i] != 0xAA) {
            printf("        wrote %zu bytes past the %zu-byte capacity\n", i - n + 1, n);
            ok = 0;
            break;
        }
    }
    for (i = 0; i < sizeof(frame.guard_after); i++) {
        if (frame.guard_after[i] != 0xAA) {
            printf("        overran the buffer entirely\n");
            ok = 0;
            break;
        }
    }
    check(ok, label);
}

int main(void)
{
    printf("\n== exact-capacity round trips (the bug was here)\n");
    round_trip(32, "32 bytes -- Ed25519 key, encodes to 44 chars with 1 pad");
    round_trip(64, "64 bytes -- Ed25519 signature, encodes to 88 chars with 0 pad");
    round_trip(16, "16 bytes -- nonce/salt, encodes to 24 chars with 2 pad");
    round_trip(1,  "1 byte   -- maximum padding");
    round_trip(3,  "3 bytes  -- no padding");
    round_trip(48, "48 bytes -- no padding, larger");

    printf("\n== rejects input that does not fit\n");
    {
        unsigned char small[8];
        size_t len = 0;
        /* 44 chars decodes to 32 bytes; an 8-byte buffer must be refused,
         * not partially filled. */
        check(tux_b64_decode("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", small, sizeof(small), &len) != 0,
              "too-small capacity is refused");
    }

    printf("\n== rejects malformed input\n");
    {
        unsigned char out[64];
        size_t len = 0;
        check(tux_b64_decode("abc",  out, sizeof(out), &len) != 0, "length not a multiple of 4");
        check(tux_b64_decode("",     out, sizeof(out), &len) != 0, "empty string");
        check(tux_b64_decode("!!!!", out, sizeof(out), &len) != 0, "invalid characters");
    }

    printf("\n%s (%d failures)\n\n", failures == 0 ? "ALL PASS" : "FAILURES", failures);
    return failures == 0 ? 0 : 1;
}
