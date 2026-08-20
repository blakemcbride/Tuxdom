package com.tuxdom.auth;

/**
 * One rate limiter for the whole server, and the keys everything uses.
 * <br><br>
 * <b>Why shared rather than one per servlet.</b> {@link RateLimiter} bounds how
 * many distinct keys it tracks so that a flood cannot exhaust memory. That bound
 * is per instance, so three servlets with three limiters is three times the
 * memory ceiling and three separate places to tune. More importantly it makes
 * the answer to "how much guessing does this server allow" depend on which door
 * the guessing arrives at, which is not a property anybody wants to reason
 * about.
 * <br><br>
 * <b>Keys are scoped, not global.</b> Each key names the thing being protected
 * -- this address guessing this username, this client id guessing this secret --
 * so one person mistyping their password never slows anybody else down. A
 * limiter keyed only by address would let one busy office share a budget; keyed
 * only by username it would let an attacker lock a real administrator out by
 * guessing badly on purpose, which turns a protection into a denial of service.
 * <br><br>
 * Both halves are in the key precisely so that neither of those is possible.
 */
public class Limits {

    private static final RateLimiter SHARED = new RateLimiter();

    private Limits() {
    }

    /**
     * The server's rate limiter.
     *
     * @return the shared instance
     */
    public static RateLimiter shared() {
        return SHARED;
    }

    /**
     * Guessing a password at the single sign-on login form.
     *
     * @param sourceIp the caller's address
     * @param username the username being tried
     * @return the key
     */
    public static String ssoLoginKey(String sourceIp, String username) {
        return "sso:" + safe(sourceIp) + ":" + safe(username);
    }

    /**
     * Guessing an application's client secret at the token endpoint.
     *
     * @param sourceIp the caller's address
     * @param clientId the client id being used
     * @return the key
     */
    public static String oidcClientKey(String sourceIp, String clientId) {
        return "oidc-client:" + safe(sourceIp) + ":" + safe(clientId);
    }

    /**
     * Guessing an API bearer token.
     * <br><br>
     * Keyed by address alone, because a bearer token has no username half to
     * scope it by -- and unlike a password, every failed attempt here is
     * somebody presenting a credential that does not exist. There is no
     * legitimate caller who does that repeatedly.
     *
     * @param sourceIp the caller's address
     * @return the key
     */
    public static String apiTokenKey(String sourceIp) {
        return "api:" + safe(sourceIp);
    }

    /**
     * Trim and bound a key component.
     * <br><br>
     * A username arrives from the network and becomes part of a map key, so its
     * length is bounded here: without that, a caller could push arbitrarily long
     * strings into the limiter's own memory, using the defence as the attack.
     */
    private static String safe(String s) {
        if (s == null)
            return "-";
        String t = s.trim();
        if (t.isEmpty())
            return "-";
        return t.length() > 64 ? t.substring(0, 64) : t;
    }
}
