package com.tuxdom.auth;

import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;

/**
 * Remembers the nonces of recently accepted agent requests so a captured
 * request cannot be replayed.
 * <br><br>
 * Only nonces inside the accepted clock-skew window need to be remembered: a
 * request whose timestamp has aged out is already rejected on that basis, so
 * its nonce can be forgotten.  That bounds the cache by request rate rather
 * than by uptime, and keeps this entirely in memory -- deliberately, because a
 * database write on every agent request would put a disk round trip in the
 * authentication hot path to defend against an attack that TLS already makes
 * difficult.
 * <br><br>
 * Losing the cache on restart is acceptable: a replay must still fall inside
 * the skew window, and the window is shorter than any realistic restart.
 */
public class NonceCache {

    private final Map<String, Long> seen = new HashMap<>();
    private final long windowMs;
    private long lastSweep;

    /** Refuse to grow without bound even under a flood of forged requests. */
    private static final int MAX_ENTRIES = 200000;

    /**
     * @param windowSeconds how long a nonce must be remembered, normally the
     *                      same value as the accepted clock skew
     */
    public NonceCache(long windowSeconds) {
        this.windowMs  = windowSeconds * 1000L;
        this.lastSweep = System.currentTimeMillis();
    }

    /**
     * Record a nonce and report whether it is new.
     *
     * @param machineId the machine presenting the nonce
     * @param nonce     the nonce, base64
     * @return true when this nonce has not been seen inside the window
     */
    public synchronized boolean offer(String machineId, String nonce) {
        long now = System.currentTimeMillis();
        sweep(now);

        String key = machineId + "|" + nonce;
        if (seen.containsKey(key))
            return false;

        //  Under a flood, drop the oldest half rather than either growing without
        //  bound or refusing service.  Evicting can only ever cause a replay to be
        //  accepted that TLS and the timestamp window already had to get past.
        if (seen.size() >= MAX_ENTRIES)
            evictOldest(now);

        seen.put(key, now);
        return true;
    }

    private void sweep(long now) {
        if (now - lastSweep < windowMs)
            return;
        lastSweep = now;
        Iterator<Map.Entry<String, Long>> it = seen.entrySet().iterator();
        while (it.hasNext()) {
            if (now - it.next().getValue() > windowMs)
                it.remove();
        }
    }

    private void evictOldest(long now) {
        long cutoff = now - (windowMs / 2);
        Iterator<Map.Entry<String, Long>> it = seen.entrySet().iterator();
        while (it.hasNext()) {
            if (it.next().getValue() < cutoff)
                it.remove();
        }
        //  Still full means the flood is entirely inside the recent half; clear it.
        if (seen.size() >= MAX_ENTRIES)
            seen.clear();
    }

    /**
     * The number of nonces currently remembered.  Exposed for diagnostics.
     *
     * @return the entry count
     */
    public synchronized int size() {
        return seen.size();
    }
}
