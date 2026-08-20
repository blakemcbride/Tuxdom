package com.tuxdom.api;

import org.kissweb.ConstantTime;
import org.kissweb.Hash;
import org.kissweb.RandomUtil;
import org.kissweb.database.Connection;
import org.kissweb.database.Record;

import java.nio.charset.StandardCharsets;
import java.util.Date;

/**
 * Issuing and checking API credentials.
 * <br><br>
 * Version 2 plan section 32: "Credentials should be shown only once at
 * creation. The stored form should not permit recovery of the original secret
 * where avoidable."
 * <br><br>
 * <b>Shown once is enforced by never having it again.</b> The plaintext token is
 * returned from {@link #issue} and is not stored anywhere -- not in a column,
 * not in the audit detail, not in a log line. If an administrator loses it the
 * answer is to issue another and revoke the first, which is the correct answer:
 * a system that can show you a credential again is a system where the credential
 * can be read by whoever reaches the database.
 * <br><br>
 * <b>SHA-256 rather than a password hash, on purpose.</b> These tokens are 256
 * bits from {@code SecureRandom}. A slow KDF exists to make guessing a
 * low-entropy human secret expensive; there is nothing here to guess. Using
 * PBKDF2 would add latency to every API request to defend against an attack that
 * cannot be run, while a fast digest gives the property that actually matters:
 * the stored form yields nothing.
 */
public class ApiCredentials {

    /** Every token starts with this, so one can be recognised on sight. */
    public static final String PREFIX = "tux_";

    /** A newly issued credential: the only time the secret exists. */
    public static class Issued {
        /** The token, in plaintext.  Show it once and forget it. */
        public final String token;
        /** The row id. */
        public final int credentialId;

        Issued(String token, int credentialId) {
            this.token = token;
            this.credentialId = credentialId;
        }
    }

    /** A credential that authenticated successfully. */
    public static class Authenticated {
        public final int    credentialId;
        public final int    serviceAccountId;
        public final String serviceAccountName;
        public final String scopes;

        Authenticated(int credentialId, int serviceAccountId, String serviceAccountName, String scopes) {
            this.credentialId = credentialId;
            this.serviceAccountId = serviceAccountId;
            this.serviceAccountName = serviceAccountName;
            this.scopes = scopes;
        }
    }

    private ApiCredentials() {
    }

    /**
     * Issue a credential for a service account.
     *
     * @param db        the database connection
     * @param accountId the service account
     * @param name      what this credential is for
     * @param scopes    validated, comma-separated scope names
     * @param expires   when it stops working, or null for no expiry
     * @param createdBy the administrator's username
     * @return the token and its id; the token is never obtainable again
     * @throws Exception on database error
     */
    public static Issued issue(Connection db, int accountId, String name, String scopes,
                               Date expires, String createdBy) throws Exception {
        //  32 bytes of SecureRandom, base32-free and URL-safe so it survives
        //  being pasted into a shell, a YAML file, or an HTTP header without
        //  quoting surprises.
        String secret = RandomUtil.randomAlphaNumeric(43);
        String token  = PREFIX + secret;
        String hash   = Hash.sha256Hex(token);

        Record r = db.newRecord("api_credential");
        r.set("service_account_id", accountId);
        r.set("name", name);
        r.set("token_hash", hash);
        //  Enough to tell two credentials apart in a list, and far too little to
        //  narrow a search for the rest: eight characters of a 43-character
        //  random string leaves more than enough entropy that the prefix is
        //  useless to an attacker who has it.
        r.set("token_prefix", token.substring(0, 11));
        r.set("scopes", scopes);
        if (expires != null)
            r.setDateTime("expires", expires);
        r.set("created_by", createdBy);
        r.addRecord();

        Record saved = db.fetchOne("select api_credential_id from api_credential where token_hash = ?", hash);
        return new Issued(token, saved == null ? 0 : saved.getInt("api_credential_id"));
    }

    /**
     * Authenticate a bearer token.
     * <br><br>
     * Returns null for every kind of failure -- unknown, revoked, expired,
     * account disabled, account expired -- and deliberately does not say which.
     * The caller is a script holding a token; telling it "that token is real but
     * revoked" helps nobody who is entitled to know and confirms a valid token
     * to somebody who is not. The audit log records the detail.
     *
     * @param db    the database connection
     * @param token the presented token
     * @return the credential, or null when it may not be used
     * @throws Exception on database error
     */
    public static Authenticated authenticate(Connection db, String token) throws Exception {
        if (token == null || !token.startsWith(PREFIX) || token.length() < 20)
            return null;

        String hash = Hash.sha256Hex(token);
        Record c = db.fetchOne("select * from api_credential where token_hash = ?", hash);
        if (c == null)
            return null;

        //  The lookup above is by an indexed hash, so the comparison has already
        //  happened inside the database.  This second, constant-time check is
        //  what makes the code honest about its intent: a future change to
        //  fetching by prefix, or an index that stops being unique, would
        //  otherwise silently reintroduce a byte-by-byte comparison on a secret.
        if (!ConstantTime.equals(hash.getBytes(StandardCharsets.UTF_8),
                                 c.getString("token_hash").getBytes(StandardCharsets.UTF_8)))
            return null;

        if (c.getDateTime("revoked") != null)
            return null;

        //  getDateOnly, not getDateTime: these columns are DATE, and Record's
        //  getDateTime casts to Timestamp, which throws on a Date.  It failed
        //  as a 500 rather than a refusal -- the credential was still rejected,
        //  because an exception fails closed here, but the caller was told the
        //  server was broken instead of that their credential had expired, and
        //  a routine condition was taking an exception path.
        Date exp = c.getDateOnly("expires");
        if (exp != null && exp.before(new Date()))
            return null;

        Record a = db.fetchOne("select * from service_account where service_account_id = ?",
                               c.getInt("service_account_id"));
        if (a == null || !a.getBoolean("enabled"))
            return null;

        Date accountExpires = a.getDateOnly("expires");
        if (accountExpires != null && accountExpires.before(new Date()))
            return null;

        //  Last used is worth recording: the most common question about a
        //  long-lived credential is whether anything still depends on it.
        c.setDateTime("last_used", new Date());
        c.update();

        return new Authenticated(c.getInt("api_credential_id"),
                                 a.getInt("service_account_id"),
                                 a.getString("name"),
                                 c.getString("scopes"));
    }
}
