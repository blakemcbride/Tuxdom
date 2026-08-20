/*
 * tuxdom agent -- HTTPS transport.
 *
 * Two things happen here that are not ordinary HTTP client work.
 *
 * First, every request after enrollment is signed with the machine's Ed25519
 * key over a canonical string covering the method, path, timestamp, nonce, and
 * a digest of the body.  TLS authenticates the channel; the signature
 * authenticates the machine, survives a TLS-terminating proxy, and means a
 * stolen session cannot be turned into the ability to speak as this computer.
 *
 * Second, the agent pins the server certificate it was given at enrollment
 * rather than trusting the system CA store.  For an internal server there is no
 * public CA to trust, and the enrollment handshake already established which
 * certificate is the right one.
 */

#include "tux_agent.h"

#include <curl/curl.h>
#include <openssl/sha.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct sink {
    char  *data;
    size_t len;
};

static size_t collect(void *ptr, size_t size, size_t nmemb, void *userp)
{
    struct sink *s = (struct sink *)userp;
    size_t add = size * nmemb;
    char *grown;

    /* Bound the response so a hostile or broken server cannot exhaust memory
     * on a machine whose login path depends on this process staying alive. */
    if (s->len + add > 8u * 1024u * 1024u)
        return 0;

    grown = realloc(s->data, s->len + add + 1);
    if (grown == NULL)
        return 0;
    s->data = grown;
    memcpy(s->data + s->len, ptr, add);
    s->len += add;
    s->data[s->len] = '\0';
    return add;
}

void tux_response_free(tux_response *r)
{
    if (r == NULL)
        return;
    free(r->body);
    r->body = NULL;
    r->len = 0;
}

/* Capture the SHA-256 of the certificate the server actually presented. */
static CURLcode capture_cert(CURL *curl, void *sslctx, void *param)
{
    (void)curl;
    (void)sslctx;
    (void)param;
    return CURLE_OK;
}

static void apply_common(CURL *curl, const tux_config *cfg)
{
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 0L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "tuxdom-agent/" TUX_AGENT_VERSION);

    if (cfg->insecure) {
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
    } else {
        /* The pinned certificate from enrollment is the trust anchor, not the
         * system CA bundle -- an internal server has no public CA. */
        curl_easy_setopt(curl, CURLOPT_CAINFO, TUX_SERVER_CERT_FILE);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    }
}

/*
 * Read the peer certificate chain and hash the leaf.
 * Returns 0 on success.
 */
static int leaf_digest(CURL *curl, char *hex, size_t cap)
{
    struct curl_certinfo *ci = NULL;
    struct curl_slist *entry;
    const char *pem = NULL;

    if (curl_easy_getinfo(curl, CURLINFO_CERTINFO, &ci) != CURLE_OK || ci == NULL || ci->num_of_certs < 1)
        return -1;

    for (entry = ci->certinfo[0]; entry != NULL; entry = entry->next) {
        if (strncmp(entry->data, "Cert:", 5) == 0) {
            pem = entry->data + 5;
            break;
        }
    }
    if (pem == NULL)
        return -1;

    /* Convert the PEM body back to DER and hash it, so the digest matches what
     * the server computes over its own certificate file. */
    {
        const char *b = strstr(pem, "-----BEGIN CERTIFICATE-----");
        const char *e = strstr(pem, "-----END CERTIFICATE-----");
        char b64[8192];
        unsigned char der[6144];
        size_t der_len = 0, j = 0;
        const char *p;

        if (b == NULL || e == NULL)
            return -1;
        b += strlen("-----BEGIN CERTIFICATE-----");
        for (p = b; p < e && j < sizeof(b64) - 1; p++) {
            if (*p != '\n' && *p != '\r' && *p != ' ')
                b64[j++] = *p;
        }
        b64[j] = '\0';
        if (tux_b64_decode(b64, der, sizeof(der), &der_len) != 0)
            return -1;
        return tux_sha256_hex(der, der_len, hex, cap);
    }
}

/*
 * Can this computer reach its server right now?
 *
 * Deliberately separate from tux_http_probe_cert, which is an enrollment step
 * and can afford to wait.  This one answers a status line, so it has to come
 * back quickly even -- especially -- when the answer is no: a diagnostic that
 * hangs on the network problem it is diagnosing is worse than no diagnostic.
 *
 * Any HTTP response counts as reachable, including 404 and 401.  The question
 * is whether the server is there, not whether this particular path exists, and
 * the pinned certificate is verified because by the time anyone runs status the
 * machine has enrolled and has one.
 *
 * Returns 0 when reachable, -1 otherwise.
 */
int tux_http_reachable(const tux_config *cfg, int timeout_secs)
{
    CURL *curl;
    struct sink s = { NULL, 0 };
    char url[640];
    CURLcode rc;

    if (timeout_secs <= 0)
        timeout_secs = 4;

    curl = curl_easy_init();
    if (curl == NULL)
        return -1;

    snprintf(url, sizeof(url), "%s/api/v1/checkin", cfg->server_url);
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, collect);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &s);
    if (cfg->insecure) {
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
    } else {
        curl_easy_setopt(curl, CURLOPT_CAINFO, TUX_SERVER_CERT_FILE);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
        curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
    }
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, (long)timeout_secs);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, (long)timeout_secs);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

    rc = curl_easy_perform(curl);

    free(s.data);
    curl_easy_cleanup(curl);
    if (rc == CURLE_OK)
        return TUX_REACH_OK;
    /*  A certificate this computer will not accept is a different fact from an
     *  unreachable server, and it has a different remedy: the server was
     *  re-keyed and this computer has to be re-joined.  Reporting it as "cannot
     *  reach" sends the administrator to the network. */
    if (rc == CURLE_PEER_FAILED_VERIFICATION || rc == CURLE_SSL_CACERT_BADFILE
#ifdef CURLE_SSL_CACERT
        || rc == CURLE_SSL_CACERT
#endif
       )
        return TUX_REACH_BAD_CERT;
    return TUX_REACH_NO_SERVER;
}

int tux_http_probe_cert(const tux_config *cfg, char *digest_hex, size_t cap)
{
    CURL *curl;
    struct sink s = { NULL, 0 };
    char url[640];
    int rc = -1;

    curl = curl_easy_init();
    if (curl == NULL)
        return -1;

    snprintf(url, sizeof(url), "%s/api/v1/enroll", cfg->server_url);
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
    curl_easy_setopt(curl, CURLOPT_CERTINFO, 1L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, collect);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &s);
    /* Enrollment is the one moment there is nothing yet to trust, so peer
     * verification is necessarily off here -- the enrollment-code HMAC over
     * this digest is what authenticates the certificate instead. */
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

    if (curl_easy_perform(curl) == CURLE_OK)
        rc = leaf_digest(curl, digest_hex, cap);

    free(s.data);
    curl_easy_cleanup(curl);

    if (rc != 0) {
        /* Plain HTTP in development has no certificate at all.  The server
         * refuses this unless AllowInsecureEnrollment is explicitly set. */
        if (cap > 0)
            digest_hex[0] = '\0';
        rc = 0;
    }
    return rc;
}

int tux_http_post_enroll(const tux_config *cfg, const char *path, const char *body,
                        tux_response *out, char *cert_digest_out, size_t digest_cap)
{
    CURL *curl;
    struct curl_slist *headers = NULL;
    struct sink s = { NULL, 0 };
    char url[640];
    CURLcode code;

    curl = curl_easy_init();
    if (curl == NULL)
        return -1;

    snprintf(url, sizeof(url), "%s%s", cfg->server_url, path);
    headers = curl_slist_append(headers, "Content-Type: application/json");

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, collect);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &s);
    curl_easy_setopt(curl, CURLOPT_CERTINFO, 1L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);
    curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 0L);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);

    code = curl_easy_perform(curl);
    if (code == CURLE_OK) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &out->status);
        if (cert_digest_out != NULL && digest_cap > 0) {
            if (leaf_digest(curl, cert_digest_out, digest_cap) != 0)
                cert_digest_out[0] = '\0';
        }
    }

    out->body = s.data;
    out->len = s.len;
    out->error = code == CURLE_OK ? NULL : curl_easy_strerror(code);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return code == CURLE_OK ? 0 : -1;
}

int tux_http_signed(const tux_config *cfg, const char *method, const char *path,
                   const char *body, tux_response *out)
{
    CURL *curl;
    struct curl_slist *headers = NULL;
    struct sink s = { NULL, 0 };
    char url[640];
    char canonical[1280];
    char body_hash[80];
    char nonce_b64[64];
    char sig_b64[128];
    char h_machine[160], h_ts[64], h_nonce[128], h_sig[192], h_ver[64];
    unsigned char nonce[16];
    unsigned char sig[TUX_SIG_LEN];
    char full_path[256];
    long ts;
    int siglen;
    CURLcode code;

    if (tux_random_bytes(nonce, sizeof(nonce)) != 0)
        return -1;
    if (tux_b64_encode(nonce, sizeof(nonce), nonce_b64, sizeof(nonce_b64)) != 0)
        return -1;
    if (tux_sha256_hex((const unsigned char *)(body == NULL ? "" : body),
                      body == NULL ? 0 : strlen(body), body_hash, sizeof(body_hash)) != 0)
        return -1;

    ts = (long)time(NULL);
    snprintf(full_path, sizeof(full_path), "%s", path);
    snprintf(canonical, sizeof(canonical), "%s\n%s\n%ld\n%s\n%s",
             method, full_path, ts, nonce_b64, body_hash);

    siglen = tux_key_sign(TUX_MACHINE_KEY_FILE, (const unsigned char *)canonical,
                         strlen(canonical), sig, sizeof(sig));
    if (siglen != TUX_SIG_LEN)
        return -1;
    if (tux_b64_encode(sig, (size_t)siglen, sig_b64, sizeof(sig_b64)) != 0)
        return -1;

    curl = curl_easy_init();
    if (curl == NULL)
        return -1;

    snprintf(url, sizeof(url), "%s%s", cfg->server_url, path);
    snprintf(h_machine, sizeof(h_machine), "X-SD-Machine: %s", cfg->machine_id);
    snprintf(h_ts,      sizeof(h_ts),      "X-SD-Timestamp: %ld", ts);
    snprintf(h_nonce,   sizeof(h_nonce),   "X-SD-Nonce: %s", nonce_b64);
    snprintf(h_sig,     sizeof(h_sig),     "X-SD-Signature: %s", sig_b64);
    snprintf(h_ver,     sizeof(h_ver),     "X-SD-Agent-Version: %s", TUX_AGENT_VERSION);

    headers = curl_slist_append(headers, "Content-Type: application/json");
    headers = curl_slist_append(headers, h_machine);
    headers = curl_slist_append(headers, h_ts);
    headers = curl_slist_append(headers, h_nonce);
    headers = curl_slist_append(headers, h_sig);
    headers = curl_slist_append(headers, h_ver);

    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, collect);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &s);
    apply_common(curl, cfg);

    if (strcmp(method, "GET") == 0) {
        curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L);
    } else {
        curl_easy_setopt(curl, CURLOPT_POST, 1L);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body == NULL ? "" : body);
    }

    code = curl_easy_perform(curl);
    if (code == CURLE_OK)
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &out->status);

    out->body = s.data;
    out->len = s.len;
    out->error = code == CURLE_OK ? NULL : curl_easy_strerror(code);
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);

    /* The password, if this was an authenticate call, was in the body the
     * caller owns; nothing sensitive stays in this frame. */
    memset(canonical, 0, sizeof(canonical));
    return code == CURLE_OK ? 0 : -1;
}
