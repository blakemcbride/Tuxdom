package com.tuxdom.auth;

import com.tuxdom.Config;
import com.tuxdom.Settings;
import org.kissweb.Hash;
import org.kissweb.database.Connection;
import org.kissweb.database.Record;

import java.nio.charset.StandardCharsets;

/**
 * Authenticates a request from an enrolled machine.
 * <br><br>
 * Each request carries an Ed25519 signature over a canonical string built from
 * the method, path, timestamp, nonce, and a digest of the body:
 * <pre>
 *     METHOD \n PATH \n TIMESTAMP \n NONCE \n SHA256(body in hex)
 * </pre>
 * Signing the body digest rather than the body keeps the signed string small
 * and fixed-length while still binding the signature to the exact bytes sent.
 * Including the method and path stops a signature captured from one endpoint
 * being replayed against another.
 * <br><br>
 * TLS already protects this traffic.  The signature layer exists because TLS
 * authenticates the <i>channel</i>, not the machine: it survives a terminating
 * reverse proxy, and it means a stolen TLS session cannot be turned into the
 * ability to speak as a machine without also stealing that machine's private
 * key.  See IMPLEMENTATION-PLAN.md section 5.2.
 */
public class MachineAuth {

    /** Outcome of an authentication attempt. */
    public static class Result {
        public final boolean ok;
        public final String  failure;      // administrator-readable, null on success
        public final Integer computerId;
        public final String  machineId;
        public final boolean computerEnabled;

        private Result(boolean ok, String failure, Integer computerId, String machineId, boolean enabled) {
            this.ok              = ok;
            this.failure         = failure;
            this.computerId      = computerId;
            this.machineId       = machineId;
            this.computerEnabled = enabled;
        }

        static Result fail(String why) {
            return new Result(false, why, null, null, false);
        }

        static Result pass(Integer computerId, String machineId, boolean enabled) {
            return new Result(true, null, computerId, machineId, enabled);
        }
    }

    private static NonceCache nonceCache;

    private MachineAuth() {
    }

    private static synchronized NonceCache nonces(long skewSeconds) {
        if (nonceCache == null)
            nonceCache = new NonceCache(skewSeconds);
        return nonceCache;
    }

    /**
     * The accepted clock skew, in seconds.
     *
     * @return the configured skew, defaulting to 60
     */
    public static long skewSeconds() {
        return Config.getLong(Config.AGENT_CLOCK_SKEW, 60);
    }

    /**
     * Build the canonical string that a machine signs.
     *
     * @param method    the HTTP method
     * @param path      the request path, including the servlet prefix
     * @param timestamp the unix-seconds timestamp the machine sent
     * @param nonce     the nonce the machine sent
     * @param body      the exact request body bytes
     * @return the canonical string
     */
    public static String canonicalString(String method, String path, String timestamp, String nonce, byte[] body) {
        return method + "\n" + path + "\n" + timestamp + "\n" + nonce + "\n"
               + Hash.sha256Hex(body == null ? new byte[0] : body);
    }

    /**
     * Verify a signed agent request.
     * <br><br>
     * A disabled computer authenticates successfully but is reported through
     * {@link Result#computerEnabled}.  The distinction matters: the endpoint
     * needs to tell a revoked machine that it has been revoked, which it can
     * only do if the request is first recognized as genuinely coming from that
     * machine.
     *
     * @param db        the database connection
     * @param method    the HTTP method
     * @param path      the request path
     * @param machineId the value of the X-SD-Machine header
     * @param timestamp the value of the X-SD-Timestamp header
     * @param nonce     the value of the X-SD-Nonce header
     * @param signature the value of the X-SD-Signature header
     * @param body      the exact request body bytes
     * @return the outcome
     * @throws Exception on database error
     */
    public static Result verify(Connection db, String method, String path, String machineId,
                                String timestamp, String nonce, String signature, byte[] body) throws Exception {

        if (machineId == null || timestamp == null || nonce == null || signature == null)
            return Result.fail("The request was not signed.");
        if (nonce.length() < 16 || nonce.length() > 64)
            return Result.fail("The request nonce is malformed.");

        long ts;
        try {
            ts = Long.parseLong(timestamp.trim());
        } catch (NumberFormatException e) {
            return Result.fail("The request timestamp is malformed.");
        }

        long skew = skewSeconds();
        long now  = System.currentTimeMillis() / 1000L;
        if (Math.abs(now - ts) > skew) {
            return Result.fail("The computer's clock is off by " + Math.abs(now - ts)
                               + " seconds, which is more than the " + skew
                               + " seconds allowed.  Enable time synchronization on that computer.");
        }

        Record comp = db.fetchOne("select computer_id, machine_id, enabled from computer where machine_id = ?", machineId);
        if (comp == null)
            return Result.fail("This computer is not enrolled.");
        Integer computerId = comp.getInt("computer_id");

        Record cred = db.fetchOne("select public_key from machine_credential"
                                  + " where computer_id = ? and revoked is null"
                                  + " order by machine_credential_id desc", computerId);
        if (cred == null)
            return Result.fail("This computer has no active credential.");

        String canonical = canonicalString(method, path, timestamp, nonce, body);
        if (!Ed25519.verify(cred.getString("public_key"), canonical.getBytes(StandardCharsets.UTF_8), signature))
            return Result.fail("The request signature is not valid.");

        //  Only now, after the signature proves the request is genuine, is the
        //  nonce recorded.  Recording before verification would let anyone flood
        //  the cache with forged requests.
        if (!nonces(skew).offer(machineId, nonce))
            return Result.fail("This request has already been seen.");

        Boolean enabled = comp.getBoolean("enabled");
        return Result.pass(computerId, machineId, enabled != null && enabled);
    }

    /**
     * Record that a machine has just been heard from.
     *
     * @param db         the database connection
     * @param computerId the computer
     * @param ip         the source address, or null
     * @throws Exception on database error
     */
    public static void touch(Connection db, Integer computerId, String ip) throws Exception {
        Record rec = db.fetchOne("select * from computer where computer_id = ?", computerId);
        if (rec == null)
            return;
        rec.setDateTime("last_checkin", new java.util.Date());
        if (ip != null)
            rec.set("last_ip", ip);
        rec.update();
    }

    /**
     * The current global policy version.
     *
     * @param db the database connection
     * @return the version
     * @throws Exception on database error
     */
    public static long policyVersion(Connection db) throws Exception {
        return Settings.getLong(db, Settings.POLICY_VERSION, 1);
    }
}
