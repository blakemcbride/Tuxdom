package com.tuxdom.auth;

import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The challenges this server has issued for passkey operations, and not yet
 * seen used.
 * <br><br>
 * A passkey signature proves that the authenticator holding the private key
 * signed <i>this challenge</i>. That is only worth anything if the server can
 * say the challenge was one it issued, recently, and has not accepted before --
 * otherwise a signature captured once is a signature that works forever.
 * <br><br>
 * <b>In memory, deliberately.</b> These live for a minute or two and mean
 * nothing after a restart: a browser mid-registration when the server restarts
 * is told to try again, which is correct. Putting them in the database would
 * add a table that has to be swept, for state whose whole lifetime is shorter
 * than the sweep interval.
 * <br><br>
 * Single-use is enforced by {@link #consume} removing the entry, so the same
 * challenge cannot be presented twice even within its lifetime.
 */
public class PasskeyChallenge {

    /** How long a challenge may be answered. */
    public static final long TTL_MS = 5 * 60 * 1000L;

    /**
     * How many outstanding challenges are tracked.
     * <br><br>
     * Bounded because {@code beginLogin} is reachable without a session: without
     * a ceiling, anybody could ask for challenges until the server ran out of
     * memory, using the anti-replay mechanism as the attack.
     */
    private static final int MAX_OUTSTANDING = 20_000;

    private static final Map<String, PasskeyChallenge> OUTSTANDING = new ConcurrentHashMap<>();

    /** The user this challenge was issued to, or 0 when signing in. */
    public final int userId;

    /** "create" or "get" -- a registration challenge must not answer a sign-in. */
    public final String purpose;

    private final long expires;

    private PasskeyChallenge(int userId, String purpose) {
        this.userId = userId;
        this.purpose = purpose;
        this.expires = System.currentTimeMillis() + TTL_MS;
    }

    /**
     * Record a challenge this server has just issued.
     *
     * @param challenge the challenge value
     * @param userId    the user it belongs to, or 0 for a sign-in
     * @param purpose   "create" or "get"
     */
    public static void issue(String challenge, int userId, String purpose) {
        sweep();
        if (OUTSTANDING.size() >= MAX_OUTSTANDING) {
            //  Refusing to grow is the safe direction: the worst case is that a
            //  sign-in has to be retried, rather than the server failing.
            return;
        }
        OUTSTANDING.put(challenge, new PasskeyChallenge(userId, purpose));
    }

    /**
     * Take a challenge, if it is outstanding and unexpired.
     *
     * @param challenge the value presented
     * @return the record, or null when it is unknown, expired, or already used
     */
    public static PasskeyChallenge consume(String challenge) {
        if (challenge == null || challenge.isEmpty())
            return null;
        PasskeyChallenge c = OUTSTANDING.remove(challenge);
        if (c == null)
            return null;
        if (System.currentTimeMillis() > c.expires)
            return null;
        return c;
    }

    private static void sweep() {
        long now = System.currentTimeMillis();
        Iterator<Map.Entry<String, PasskeyChallenge>> it = OUTSTANDING.entrySet().iterator();
        while (it.hasNext()) {
            if (now > it.next().getValue().expires)
                it.remove();
        }
    }
}
