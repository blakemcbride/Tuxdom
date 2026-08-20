/*
 * tuxdom agent -- cryptography.
 *
 * Every primitive here comes from OpenSSL or libargon2.  Nothing is
 * implemented from scratch; the product plan is explicit that the innovation
 * belongs in simple administration, not in cryptography.
 */

#include "tux_agent.h"

#include <argon2.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/core_names.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int tux_b64_encode(const unsigned char *in, size_t n, char *out, size_t cap)
{
    int len;

    if (cap < ((n + 2) / 3) * 4 + 1)
        return -1;
    len = EVP_EncodeBlock((unsigned char *)out, in, (int)n);
    if (len < 0)
        return -1;
    out[len] = '\0';
    return 0;
}

int tux_b64_decode(const char *in, unsigned char *out, size_t cap, size_t *out_len)
{
    size_t inlen = strlen(in);
    size_t raw_cap, pad = 0, actual;
    unsigned char *scratch;
    int len;

    if (in == NULL || inlen == 0 || inlen % 4 != 0)
        return -1;

    /*
     * EVP_DecodeBlock always writes a whole number of 3-byte groups -- it does
     * not stop early for padding.  Decoding a 44-character string therefore
     * writes 33 bytes, even though the value is 32 bytes long.  Decoding
     * straight into a caller buffer sized for the real length overflows it by
     * one to two bytes, which for a 32-byte key buffer on the stack is exactly
     * the kind of one-byte overflow that is easy to miss and unpleasant to
     * debug.  Decode into scratch space sized for what OpenSSL will actually
     * write, then copy out only the real bytes.
     */
    raw_cap = (inlen / 4) * 3;
    scratch = malloc(raw_cap);
    if (scratch == NULL)
        return -1;

    len = EVP_DecodeBlock(scratch, (const unsigned char *)in, (int)inlen);
    if (len < 0 || (size_t)len != raw_cap) {
        free(scratch);
        return -1;
    }

    if (inlen >= 1 && in[inlen - 1] == '=')
        pad++;
    if (inlen >= 2 && in[inlen - 2] == '=')
        pad++;
    actual = raw_cap - pad;

    if (actual > cap) {
        free(scratch);
        return -1;
    }
    memcpy(out, scratch, actual);
    free(scratch);

    if (out_len != NULL)
        *out_len = actual;
    return 0;
}

int tux_sha256_hex(const unsigned char *in, size_t n, char *out, size_t cap)
{
    unsigned char digest[SHA256_DIGEST_LENGTH];
    size_t i;

    if (cap < SHA256_DIGEST_LENGTH * 2 + 1)
        return -1;
    if (EVP_Digest(in, n, digest, NULL, EVP_sha256(), NULL) != 1)
        return -1;
    for (i = 0; i < SHA256_DIGEST_LENGTH; i++)
        sprintf(out + i * 2, "%02x", digest[i]);
    out[SHA256_DIGEST_LENGTH * 2] = '\0';
    return 0;
}

int tux_random_bytes(unsigned char *out, size_t n)
{
    return RAND_bytes(out, (int)n) == 1 ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* Ed25519                                                              */
/* ------------------------------------------------------------------ */

int tux_key_generate(const char *path, char *pub_b64, size_t cap)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    unsigned char raw_priv[TUX_ED25519_RAW], raw_pub[TUX_ED25519_RAW];
    size_t priv_len = sizeof(raw_priv), pub_len = sizeof(raw_pub);
    char priv_b64[128];
    FILE *f = NULL;
    int fd, rc = -1;

    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    if (ctx == NULL || EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_keygen(ctx, &pkey) <= 0)
        goto done;
    if (EVP_PKEY_get_raw_private_key(pkey, raw_priv, &priv_len) != 1)
        goto done;
    if (EVP_PKEY_get_raw_public_key(pkey, raw_pub, &pub_len) != 1)
        goto done;
    if (tux_b64_encode(raw_priv, priv_len, priv_b64, sizeof(priv_b64)) != 0)
        goto done;
    if (tux_b64_encode(raw_pub, pub_len, pub_b64, cap) != 0)
        goto done;

    /* Created 0600 from the outset rather than chmod'd afterward: between
     * creat() and chmod() the key would be world-readable, and this is the
     * secret that lets a machine speak as itself. */
    fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, S_IRUSR | S_IWUSR);
    if (fd < 0)
        goto done;
    f = fdopen(fd, "w");
    if (f == NULL) {
        close(fd);
        goto done;
    }
    fprintf(f, "%s\n", priv_b64);
    fclose(f);
    rc = 0;

done:
    memset(raw_priv, 0, sizeof(raw_priv));
    memset(priv_b64, 0, sizeof(priv_b64));
    if (pkey != NULL)
        EVP_PKEY_free(pkey);
    if (ctx != NULL)
        EVP_PKEY_CTX_free(ctx);
    return rc;
}

static EVP_PKEY *load_private(const char *path)
{
    FILE *f;
    char line[256];
    unsigned char raw[TUX_ED25519_RAW];
    size_t raw_len = 0;
    EVP_PKEY *pkey = NULL;

    f = fopen(path, "r");
    if (f == NULL)
        return NULL;
    if (fgets(line, sizeof(line), f) == NULL) {
        fclose(f);
        return NULL;
    }
    fclose(f);
    line[strcspn(line, "\r\n")] = '\0';

    if (tux_b64_decode(line, raw, sizeof(raw), &raw_len) != 0 || raw_len != TUX_ED25519_RAW) {
        memset(line, 0, sizeof(line));
        return NULL;
    }
    pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, raw, raw_len);
    memset(raw, 0, sizeof(raw));
    memset(line, 0, sizeof(line));
    return pkey;
}

int tux_key_sign(const char *path, const unsigned char *msg, size_t n,
                unsigned char *sig, size_t cap)
{
    EVP_PKEY *pkey;
    EVP_MD_CTX *ctx = NULL;
    size_t siglen = cap;
    int rc = -1;

    if (cap < TUX_SIG_LEN)
        return -1;
    pkey = load_private(path);
    if (pkey == NULL)
        return -1;

    ctx = EVP_MD_CTX_new();
    if (ctx == NULL)
        goto done;
    /* Ed25519 is a one-shot signature: no separate digest step. */
    if (EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey) != 1)
        goto done;
    if (EVP_DigestSign(ctx, sig, &siglen, msg, n) != 1)
        goto done;
    rc = (int)siglen;

done:
    if (ctx != NULL)
        EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return rc;
}

int tux_ed25519_verify(const char *pub_b64, const unsigned char *msg, size_t n,
                      const unsigned char *sig, size_t sig_len)
{
    unsigned char raw[TUX_ED25519_RAW];
    size_t raw_len = 0;
    EVP_PKEY *pkey;
    EVP_MD_CTX *ctx;
    int rc = -1;

    if (pub_b64 == NULL || sig_len != TUX_SIG_LEN)
        return -1;
    if (tux_b64_decode(pub_b64, raw, sizeof(raw), &raw_len) != 0 || raw_len != TUX_ED25519_RAW)
        return -1;

    pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, raw, raw_len);
    if (pkey == NULL)
        return -1;
    ctx = EVP_MD_CTX_new();
    if (ctx == NULL) {
        EVP_PKEY_free(pkey);
        return -1;
    }
    if (EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pkey) == 1
        && EVP_DigestVerify(ctx, sig, sig_len, msg, n) == 1)
        rc = 0;

    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return rc;
}

int tux_hmac_sha256_b64(const char *key, const char *msg, char *out, size_t cap)
{
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int mac_len = 0;

    if (HMAC(EVP_sha256(), key, (int)strlen(key),
             (const unsigned char *)msg, strlen(msg), mac, &mac_len) == NULL)
        return -1;
    return tux_b64_encode(mac, mac_len, out, cap);
}

/* ------------------------------------------------------------------ */
/* Argon2id -- the offline cache verifier                               */
/*                                                                      */
/* This is the agent's own hash, computed locally the one moment it      */
/* legitimately holds the plaintext (during a successful online login).  */
/* The server's hash is never transmitted to a client.                   */
/* ------------------------------------------------------------------ */

#define TUX_ARGON2_T_COST     3
#define TUX_ARGON2_M_COST     65536      /* 64 MiB */
#define TUX_ARGON2_PARALLEL   4
#define TUX_ARGON2_SALT_LEN   16
#define TUX_ARGON2_HASH_LEN   32

int tux_argon2_hash(const char *password, char *encoded, size_t cap)
{
    unsigned char salt[TUX_ARGON2_SALT_LEN];

    if (tux_random_bytes(salt, sizeof(salt)) != 0)
        return -1;
    if (argon2id_hash_encoded(TUX_ARGON2_T_COST, TUX_ARGON2_M_COST, TUX_ARGON2_PARALLEL,
                              password, strlen(password),
                              salt, sizeof(salt),
                              TUX_ARGON2_HASH_LEN, encoded, cap) != ARGON2_OK)
        return -1;
    return 0;
}

int tux_argon2_verify(const char *password, const char *encoded)
{
    return argon2id_verify(encoded, password, strlen(password)) == ARGON2_OK ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* Offline-cache encryption                                             */
/*                                                                      */
/* AES-256-GCM.  Authenticated, so a truncated or tampered cache file    */
/* fails to decrypt rather than yielding plausible garbage that the      */
/* verifier would then treat as a credential record.                     */
/*                                                                      */
/* File layout:  nonce(12) | tag(16) | ciphertext                        */
/* ------------------------------------------------------------------ */

#define TUX_GCM_NONCE 12
#define TUX_GCM_TAG   16

int tux_cache_key(unsigned char *out32)
{
    EVP_PKEY *pkey;
    unsigned char seed[TUX_ED25519_RAW];
    size_t seed_len = sizeof(seed);
    EVP_KDF *kdf = NULL;
    EVP_KDF_CTX *kctx = NULL;
    OSSL_PARAM params[5];
    int rc = -1;
    int i = 0;

    /*  The machine key is the one secret this computer has.  Deriving from it,
     *  rather than generating a second key file beside the cache, means there
     *  is nothing extra to protect and nothing extra to forget to delete. */
    pkey = load_private(TUX_MACHINE_KEY_FILE);
    if (pkey == NULL)
        return -1;
    if (EVP_PKEY_get_raw_private_key(pkey, seed, &seed_len) != 1 || seed_len != TUX_ED25519_RAW) {
        EVP_PKEY_free(pkey);
        return -1;
    }
    EVP_PKEY_free(pkey);

    kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (kdf == NULL)
        goto done;
    kctx = EVP_KDF_CTX_new(kdf);
    if (kctx == NULL)
        goto done;

    /*  A distinct label keeps this key separate from the signing use of the
     *  same secret.  Reusing one secret directly for two primitives is the
     *  mistake this avoids. */
    params[i++] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA256", 0);
    params[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, seed, seed_len);
    params[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
                        (void *)"tuxdom-cache-v1", 22);
    params[i++] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
                        (void *)"cache-encryption", 16);
    params[i]   = OSSL_PARAM_construct_end();

    if (EVP_KDF_derive(kctx, out32, 32, params) == 1)
        rc = 0;

done:
    memset(seed, 0, sizeof(seed));
    if (kctx != NULL)
        EVP_KDF_CTX_free(kctx);
    if (kdf != NULL)
        EVP_KDF_free(kdf);
    return rc;
}

int tux_encrypt_to_file(const char *path, const unsigned char *plain, size_t n)
{
    unsigned char key[32], nonce[TUX_GCM_NONCE], tag[TUX_GCM_TAG];
    unsigned char *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    char tmp[TUX_MAX_PATH];
    FILE *f = NULL;
    int fd, len = 0, total = 0, rc = -1;

    if (tux_cache_key(key) != 0)
        return -1;
    if (tux_random_bytes(nonce, sizeof(nonce)) != 0)
        goto done;

    cipher = malloc(n + 16);
    if (cipher == NULL)
        goto done;

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
        goto done;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1)
        goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, TUX_GCM_NONCE, NULL) != 1)
        goto done;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) != 1)
        goto done;
    if (n > 0 && EVP_EncryptUpdate(ctx, cipher, &len, plain, (int)n) != 1)
        goto done;
    total = len;
    if (EVP_EncryptFinal_ex(ctx, cipher + total, &len) != 1)
        goto done;
    total += len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TUX_GCM_TAG, tag) != 1)
        goto done;

    snprintf(tmp, sizeof(tmp), "%s.new", path);
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, S_IRUSR | S_IWUSR);
    if (fd < 0)
        goto done;
    f = fdopen(fd, "w");
    if (f == NULL) {
        close(fd);
        goto done;
    }
    if (fwrite(nonce, 1, sizeof(nonce), f) != sizeof(nonce)
        || fwrite(tag, 1, sizeof(tag), f) != sizeof(tag)
        || (total > 0 && fwrite(cipher, 1, (size_t)total, f) != (size_t)total)) {
        fclose(f);
        unlink(tmp);
        goto done;
    }
    fflush(f);
    fsync(fileno(f));
    fclose(f);

    /*  Atomic replace: a crash mid-write leaves the previous cache intact
     *  rather than a truncated one that would fail its authentication tag and
     *  strand every offline user on this machine. */
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        goto done;
    }
    rc = 0;

done:
    memset(key, 0, sizeof(key));
    free(cipher);
    if (ctx != NULL)
        EVP_CIPHER_CTX_free(ctx);
    return rc;
}

int tux_decrypt_from_file(const char *path, unsigned char **plain, size_t *n)
{
    unsigned char key[32], nonce[TUX_GCM_NONCE], tag[TUX_GCM_TAG];
    unsigned char *cipher = NULL, *out = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    FILE *f = NULL;
    long size;
    size_t clen;
    int len = 0, total = 0, rc = -1;

    *plain = NULL;
    *n = 0;

    f = fopen(path, "r");
    if (f == NULL)
        return -1;
    if (fseek(f, 0, SEEK_END) != 0)
        goto done;
    size = ftell(f);
    if (size < (long)(TUX_GCM_NONCE + TUX_GCM_TAG) || size > 64L * 1024L * 1024L)
        goto done;
    rewind(f);

    if (fread(nonce, 1, sizeof(nonce), f) != sizeof(nonce))
        goto done;
    if (fread(tag, 1, sizeof(tag), f) != sizeof(tag))
        goto done;

    clen = (size_t)size - TUX_GCM_NONCE - TUX_GCM_TAG;
    cipher = malloc(clen == 0 ? 1 : clen);
    out = malloc(clen + 1);
    if (cipher == NULL || out == NULL)
        goto done;
    if (clen > 0 && fread(cipher, 1, clen, f) != clen)
        goto done;

    if (tux_cache_key(key) != 0)
        goto done;

    ctx = EVP_CIPHER_CTX_new();
    if (ctx == NULL)
        goto done;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1)
        goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, TUX_GCM_NONCE, NULL) != 1)
        goto done;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) != 1)
        goto done;
    if (clen > 0 && EVP_DecryptUpdate(ctx, out, &len, cipher, (int)clen) != 1)
        goto done;
    total = len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TUX_GCM_TAG, tag) != 1)
        goto done;
    /*  Tag check.  A tampered or truncated file fails here, which is the whole
     *  reason for using an authenticated cipher: the alternative is decrypting
     *  attacker-chosen bytes into the credential parser. */
    if (EVP_DecryptFinal_ex(ctx, out + total, &len) != 1)
        goto done;
    total += len;

    out[total] = '\0';
    *plain = out;
    *n = (size_t)total;
    out = NULL;
    rc = 0;

done:
    memset(key, 0, sizeof(key));
    free(cipher);
    free(out);
    if (ctx != NULL)
        EVP_CIPHER_CTX_free(ctx);
    if (f != NULL)
        fclose(f);
    return rc;
}
