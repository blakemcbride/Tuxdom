package com.tuxdom.auth;

import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;

/**
 * Slows down repeated failures.
 * <br><br>
 * <b>Scoped per (computer, username), not per username.</b> That distinction is
 * the whole design. A global per-username lockout hands anyone who can reach the
 * API a denial-of-service against a colleague: fail their password five times
 * and they cannot sign in anywhere. Scoping to the computer means an attacker
 * can only lock an account out of the machine they are already sitting at, which
 * is a much smaller prize and one they could achieve by other means anyway.
 * <br><br>
 * <b>Backoff, not a hard lock.</b> The delay grows with consecutive failures and
 * expires on its own, so a legitimate user who mistypes their password three
 * times waits seconds rather than needing an administrator. Only a sustained
 * attack reaches the long delays.
 * <br><br>
 * <b>Only password paths are limited.</b> Check-in, policy fetch and audit
 * upload are authenticated by an Ed25519 signature, not a guessable secret, and
 * rate limiting them would let a bad actor cut a machine off from its policy --
 * turning a nuisance into an outage. Enrollment is limited separately, by source
 * address, because it is the one endpoint reachable without a machine identity.
 * <br><br>
 * State is in memory and deliberately so: a database write per failed password
 * would put a disk round trip in the authentication path, and losing the counters
 * on restart costs at most one window of protection.
 */
public class RateLimiter {

    /** Failures before any delay applies.  Ordinary typos should cost nothing. */
    private static final int FREE_ATTEMPTS = 3;

    /** Delay after the free attempts, doubling per failure, in seconds. */
    private static final int BASE_DELAY_SECONDS = 2;

    /** Ceiling on the backoff.  Beyond this it is an attack, not a typo. */
    private static final int MAX_DELAY_SECONDS = 300;

    /** Forget a key entirely after this long with no failures. */
    private static final long IDLE_FORGET_MS = 3600_000L;

    /** Bound on distinct tracked keys, so a flood cannot exhaust memory. */
    private static final int MAX_KEYS = 100000;

    private static class Entry {
        int  failures;
        long lastFailureMs;
        long blockedUntilMs;
    }

    private final Map<String, Entry> entries = new HashMap<>();
    private long lastSweep = System.currentTimeMillis();

    /** Outcome of a check. */
    public static class Decision {
        public final boolean allowed;
        public final long    retryAfterSeconds;

        Decision(boolean allowed, long retryAfterSeconds) {
            this.allowed = allowed;
            this.retryAfterSeconds = retryAfterSeconds;
        }
    }

    /**
     * May this key attempt now?
     *
     * @param key the scope being limited
     * @return the decision, carrying how long to wait when refused
     */
    public synchronized Decision check(String key) {
        long now = System.currentTimeMillis();
        sweep(now);

        Entry e = entries.get(key);
        if (e == null || e.blockedUntilMs <= now)
            return new Decision(true, 0);
        return new Decision(false, (e.blockedUntilMs - now + 999) / 1000);
    }

    /**
     * Record a failure and extend the backoff.
     *
     * @param key the scope being limited
     * @return the number of consecutive failures now recorded
     */
    public synchronized int recordFailure(String key) {
        long now = System.currentTimeMillis();
        sweep(now);

        Entry e = entries.get(key);
        if (e == null) {
            if (entries.size() >= MAX_KEYS)
                evictOldest(now);
            e = new Entry();
            entries.put(key, e);
        }
        e.failures++;
        e.lastFailureMs = now;

        if (e.failures > FREE_ATTEMPTS) {
            //  Double per failure past the free allowance: 2s, 4s, 8s, ...
            int over = e.failures - FREE_ATTEMPTS;
            long delay = BASE_DELAY_SECONDS;
            for (int i = 1; i < over && delay < MAX_DELAY_SECONDS; i++)
                delay *= 2;
            if (delay > MAX_DELAY_SECONDS)
                delay = MAX_DELAY_SECONDS;
            e.blockedUntilMs = now + delay * 1000L;
        }
        return e.failures;
    }

    /**
     * Clear the counter after a success.
     * <br><br>
     * Someone who eventually remembers their password should not carry a
     * penalty into their next session.
     *
     * @param key the scope being limited
     */
    public synchronized void recordSuccess(String key) {
        entries.remove(key);
    }

    /**
     * The number of consecutive failures recorded, for audit detail.
     *
     * @param key the scope being limited
     * @return the failure count, or zero
     */
    public synchronized int failureCount(String key) {
        Entry e = entries.get(key);
        return e == null ? 0 : e.failures;
    }

    private void sweep(long now) {
        if (now - lastSweep < 60_000L)
            return;
        lastSweep = now;
        Iterator<Map.Entry<String, Entry>> it = entries.entrySet().iterator();
        while (it.hasNext()) {
            Entry e = it.next().getValue();
            if (now - e.lastFailureMs > IDLE_FORGET_MS && e.blockedUntilMs <= now)
                it.remove();
        }
    }

    private void evictOldest(long now) {
        long cutoff = now - (IDLE_FORGET_MS / 2);
        Iterator<Map.Entry<String, Entry>> it = entries.entrySet().iterator();
        while (it.hasNext()) {
            if (it.next().getValue().lastFailureMs < cutoff)
                it.remove();
        }
        if (entries.size() >= MAX_KEYS)
            entries.clear();
    }

    /**
     * The scope key for a password attempt.
     *
     * @param machineId the computer the attempt came from, or null
     * @param username  the account being attempted
     * @return the key
     */
    public static String authKey(String machineId, String username) {
        return "auth:" + (machineId == null ? "?" : machineId) + ":"
             + (username == null ? "?" : username.toLowerCase());
    }

    /**
     * The scope key for an enrollment attempt.
     *
     * @param sourceIp the originating address
     * @return the key
     */
    public static String enrollKey(String sourceIp) {
        return "enroll:" + (sourceIp == null ? "?" : sourceIp);
    }

    /**
     * The scope key for an administration console sign-in.
     * <br><br>
     * Scoped by source address as well as account, for the same reason as
     * above: one person failing repeatedly must not lock an administrator out
     * of their own console from elsewhere.
     *
     * @param sourceIp the originating address
     * @param username the account being attempted
     * @return the key
     */
    public static String consoleKey(String sourceIp, String username) {
        return "console:" + (sourceIp == null ? "?" : sourceIp) + ":"
             + (username == null ? "?" : username.toLowerCase());
    }
}
