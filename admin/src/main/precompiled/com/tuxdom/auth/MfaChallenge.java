package com.tuxdom.auth;

import org.kissweb.RandomUtil;

import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The state between "your password was right" and "and here is your code".
 * <br><br>
 * A console sign-in that needs a second factor is two requests, and something
 * has to remember the first one. That something is deliberately <b>not</b> a
 * session: a session is what the user is trying to obtain, and issuing one
 * before the second factor is presented would make the factor decorative.
 * <br><br>
 * So this is a separate, short-lived, single-use token that means only "this
 * connection proved this account's password a moment ago". It is in memory,
 * which is the right place: a server restart should invalidate a half-finished
 * sign-in rather than let it be completed afterwards, and there is nothing here
 * worth surviving a restart.
 * <br><br>
 * Held state includes the password, because Kiss's session cache takes it when
 * the session is finally created. It lives for at most {@link #TTL_MS} and is
 * discarded the moment it is used or fails.
 */
public class MfaChallenge {

    /** How long a half-finished sign-in stays completable. */
    public static final long TTL_MS = 5 * 60 * 1000L;

    /** Attempts allowed against one challenge before it is destroyed. */
    public static final int MAX_ATTEMPTS = 5;

    private static final Map<String, MfaChallenge> OUTSTANDING = new ConcurrentHashMap<>();

    public final int userId;
    public final String username;
    public final String password;
    public final String displayName;
    private final long expiresAt;
    private int attempts;

    private MfaChallenge(int userId, String username, String password, String displayName) {
        this.userId = userId;
        this.username = username;
        this.password = password;
        this.displayName = displayName;
        this.expiresAt = System.currentTimeMillis() + TTL_MS;
    }

    /**
     * Record a proven password and return the token that completes it.
     *
     * @param userId      the user
     * @param username    their login name
     * @param password    the password they proved, for the session that follows
     * @param displayName their display name
     * @return an opaque single-use token
     */
    public static String issue(int userId, String username, String password, String displayName) {
        sweep();
        String token = RandomUtil.randomAlphaNumeric(43);   // ~256 bits
        OUTSTANDING.put(token, new MfaChallenge(userId, username, password, displayName));
        return token;
    }

    /**
     * Look up an outstanding challenge without consuming it.
     * <br><br>
     * Counts the attempt, and destroys the challenge once too many have been
     * made -- otherwise a token plus an unbounded number of guesses is six
     * digits away from a session.
     *
     * @param token the token
     * @return the challenge, or null when unknown, expired, or exhausted
     */
    public static MfaChallenge attempt(String token) {
        sweep();
        if (token == null)
            return null;
        MfaChallenge c = OUTSTANDING.get(token);
        if (c == null)
            return null;
        if (System.currentTimeMillis() > c.expiresAt) {
            OUTSTANDING.remove(token);
            return null;
        }
        if (++c.attempts > MAX_ATTEMPTS) {
            OUTSTANDING.remove(token);
            return null;
        }
        return c;
    }

    /**
     * Destroy a challenge, whether it succeeded or not.
     *
     * @param token the token
     */
    public static void consume(String token) {
        if (token != null)
            OUTSTANDING.remove(token);
    }

    /** Drop anything that has expired.  Cheap, and keeps the map from growing. */
    private static void sweep() {
        long now = System.currentTimeMillis();
        for (Iterator<Map.Entry<String, MfaChallenge>> it = OUTSTANDING.entrySet().iterator(); it.hasNext(); ) {
            if (now > it.next().getValue().expiresAt)
                it.remove();
        }
    }
}
