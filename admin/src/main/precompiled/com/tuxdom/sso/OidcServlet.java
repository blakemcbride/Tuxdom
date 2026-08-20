package com.tuxdom.sso;

import com.tuxdom.audit.Audit;
import com.tuxdom.auth.Limits;
import com.tuxdom.auth.MfaChallenge;
import com.tuxdom.auth.MfaService;
import com.tuxdom.auth.PasswordCredential;
import com.tuxdom.auth.RateLimiter;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.kissweb.ConstantTime;
import org.kissweb.Hash;
import org.kissweb.RandomUtil;
import org.kissweb.database.Connection;
import org.kissweb.database.Record;
import org.kissweb.json.JSONArray;
import org.kissweb.json.JSONObject;
import org.kissweb.restServer.MainServlet;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Date;
import java.util.List;

/**
 * OpenID Connect, as a provider.
 * <br><br>
 * Version 2 plan section 6: "Version 2 should allow internal and third-party web
 * applications to use the central identity system… The first supported standard
 * should be OpenID Connect. Do not begin with SAML."
 * <br><br>
 * Authorization code flow with PKCE, and nothing else. No implicit flow, no
 * hybrid flow, no password grant:
 * <ul>
 *   <li>the implicit flow puts tokens in a URL, where they land in browser
 *       history and server logs;</li>
 *   <li>the password grant asks every application to handle the user's actual
 *       password, which is the one thing single sign-on exists to stop.</li>
 * </ul>
 * Supporting them "for compatibility" would mean the weakest option is always
 * available to whoever reads the metadata document first.
 * <br><br>
 * <b>PKCE is required, not offered.</b> RFC 9700 requires it for all clients,
 * including confidential ones, and a code that can be replayed without proof of
 * possession is the whole reason authorization codes get stolen.
 */
@WebServlet(urlPatterns = {"/oidc/*", "/.well-known/openid-configuration"}, asyncSupported = false)
public class OidcServlet extends HttpServlet {

    private static final Logger logger = LogManager.getLogger(OidcServlet.class);

    /** How long an authorization code may be exchanged for a token. */
    private static final long CODE_SECONDS = 60;

    /** How long an id_token is valid. */
    private static final long TOKEN_SECONDS = 3600;

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        route(req, resp);
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        route(req, resp);
    }

    private void route(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String servletPath = req.getServletPath();
        String path = req.getPathInfo();
        if ("/.well-known/openid-configuration".equals(servletPath))
            path = "/discovery";
        if (path == null)
            path = "/";

        Connection db = null;
        boolean success = false;
        try {
            db = MainServlet.openNewConnection();
            sweepExpired(db);
            switch (path) {
                case "/discovery":
                    discovery(req, resp);
                    break;
                case "/jwks":
                    sendJson(resp, 200, OidcKeys.jwks(db));
                    break;
                case "/authorize":
                    authorize(req, resp, db);
                    break;
                case "/token":
                    token(req, resp, db);
                    break;
                case "/userinfo":
                    userinfo(req, resp, db);
                    break;
                default:
                    sendJson(resp, 404, err("invalid_request", "No such endpoint."));
                    break;
            }
            success = true;
        } catch (Exception e) {
            logger.error("OIDC error", e);
            sendJson(resp, 500, err("server_error", "The request could not be completed."));
        } finally {
            try {
                if (db != null)
                    MainServlet.closeConnection(db, success);
            } catch (Exception ignored) {
                //  The pool will discard it.
            }
        }
    }

    /* ------------------------------------------------------------------ */

    /** When the expired-row sweep last ran. */
    private static volatile long lastSweepMs = 0;

    /**
     * Delete authorization codes and access tokens that have expired.
     * <br><br>
     * Nothing removed these before: a code lives sixty seconds and was deleted
     * when used, but one that was never exchanged stayed forever, and an access
     * token was removed only if somebody presented it after it expired. The
     * table therefore grew without bound, and every row in it was a credential
     * whose only protection was a timestamp check somewhere else.
     * <br><br>
     * Expiry that depends on the reader checking is expiry that one missing
     * check away from not existing. Deleting the row is the version that cannot
     * be forgotten.
     * <br><br>
     * At most once a minute, so this costs nothing on a busy server.
     */
    private static void sweepExpired(Connection db) throws Exception {
        long now = System.currentTimeMillis();
        if (now - lastSweepMs < 60_000L)
            return;
        lastSweepMs = now;
        db.execute("delete from oidc_code where expires < ?", new java.sql.Timestamp(now));
    }

    /**
     * RFC 8414 / OIDC discovery.  An application points its library here and
     * everything else is found automatically.
     */
    private void discovery(HttpServletRequest req, HttpServletResponse resp) throws Exception {
        String issuer = issuer(req);
        JSONObject d = new JSONObject();
        d.put("issuer", issuer);
        d.put("authorization_endpoint", issuer + "/oidc/authorize");
        d.put("token_endpoint", issuer + "/oidc/token");
        d.put("userinfo_endpoint", issuer + "/oidc/userinfo");
        d.put("jwks_uri", issuer + "/oidc/jwks");
        d.put("response_types_supported", arr("code"));
        d.put("grant_types_supported", arr("authorization_code"));
        d.put("subject_types_supported", arr("public"));
        d.put("id_token_signing_alg_values_supported", arr("RS256"));
        d.put("scopes_supported", arr("openid", "profile", "email", "groups"));
        d.put("token_endpoint_auth_methods_supported", arr("client_secret_post", "client_secret_basic"));
        //  Advertised as required, so a library configures it without being told.
        d.put("code_challenge_methods_supported", arr("S256"));
        d.put("claims_supported", arr("sub", "iss", "aud", "exp", "iat", "nonce",
                                      "preferred_username", "name", "email", "groups"));
        sendJson(resp, 200, d);
    }

    /**
     * The authorization endpoint.
     * <br><br>
     * The user arrives here from an application, authenticates with their
     * central credentials, and is sent back with a code.
     */
    private void authorize(HttpServletRequest req, HttpServletResponse resp, Connection db) throws Exception {
        String clientId     = req.getParameter("client_id");
        String redirectUri  = req.getParameter("redirect_uri");
        String responseType = req.getParameter("response_type");
        String scope        = req.getParameter("scope");
        String state        = req.getParameter("state");
        String nonce        = req.getParameter("nonce");
        String challenge    = req.getParameter("code_challenge");
        String challengeAlg = req.getParameter("code_challenge_method");

        Record app = clientId == null ? null
                   : db.fetchOne("select * from application where client_id = ?", clientId);

        //  An unknown client or an unregistered redirect URI must NOT be
        //  redirected to.  This is the one class of error that has to be shown
        //  on this server's own page: bouncing the browser to an unverified URI
        //  with an error attached is itself the open-redirect being guarded
        //  against.
        if (app == null) {
            sendJson(resp, 400, err("invalid_client", "Unknown application."));
            return;
        }
        if (!redirectRegistered(app, redirectUri)) {
            sendJson(resp, 400, err("invalid_request",
                     "That redirect address is not registered for this application."));
            return;
        }
        if (!"code".equals(responseType)) {
            redirectError(resp, redirectUri, "unsupported_response_type",
                          "This server supports the authorization code flow only.", state);
            return;
        }
        if (challenge == null || challenge.trim().isEmpty() || !"S256".equals(challengeAlg)) {
            redirectError(resp, redirectUri, "invalid_request",
                          "PKCE with S256 is required.", state);
            return;
        }
        if (!app.getBoolean("enabled")) {
            redirectError(resp, redirectUri, "access_denied",
                          "This application is disabled.", state);
            return;
        }

        //  Credentials arrive by POST from the login form this endpoint serves
        //  on GET.  Keeping the form here rather than in the console means an
        //  application never sees a password, which is the point of the whole
        //  exercise.
        //
        //  POST only, and the check is on the METHOD, not on where the parameter
        //  was found.  getParameter merges the query string with the form body,
        //  so before this line a plain GET carrying ?username=...&password=...
        //  completed a sign-in -- no form, no JavaScript, no POST.  An attacker
        //  could put their own credentials in an <img src> or a link and have
        //  any browser that loaded it silently authenticated AS THEM at the
        //  relying party.  That is login CSRF in its most convenient form, and
        //  the damage runs the opposite way to ordinary session theft: the
        //  victim stays and works inside the application under the attacker's
        //  identity, so every document they upload and every number they type
        //  lands in an account the attacker can open later at leisure.
        boolean isPost = "POST".equalsIgnoreCase(req.getMethod());
        String username       = isPost ? req.getParameter("username") : null;
        String password       = isPost ? req.getParameter("password") : null;
        String challengeToken = isPost ? req.getParameter("mfa_challenge") : null;
        String mfaCode        = isPost ? req.getParameter("mfa_code") : null;

        //  Two stages, and the second does NOT carry the password again.  The
        //  challenge token stands for "this browser proved this password a
        //  moment ago", held server-side, so the code form has no hidden field
        //  anybody could read a password out of.
        boolean secondStage = challengeToken != null && !challengeToken.trim().isEmpty();

        if (!secondStage && (username == null || password == null)) {
            sendLoginForm(resp, req, app, "");
            return;
        }

        //  A POST is not proof the person meant to send it.  An attacker's page
        //  can auto-submit a cross-site form to this endpoint and get exactly
        //  the sign-in the GET above used to give away, so the form and the
        //  browser must agree on a secret this server issued: the hidden field
        //  is compared against a cookie set when the form was served.
        //
        //  Cross-site, both halves fail independently -- SameSite=Strict means
        //  the cookie is not sent at all, and the attacker cannot read it to
        //  fill in the field even if it were.
        //
        //  Checked for BOTH stages.  A second stage exempted "because the
        //  password was already proved" would be a forgeable finish line: the
        //  attacker would only need the victim to have started a sign-in.
        if (!csrfValid(req)) {
            //  Not "your session expired".  This request did not come from a
            //  form this server handed out, and saying so plainly is what tells
            //  an administrator reading the log the difference between somebody
            //  who left a tab open and somebody being attacked.
            Audit.log(db, Audit.CONSOLE_LOGIN_FAIL, Audit.ACTOR_USER,
                      username == null ? "?" : username,
                      "APPLICATION", app.getString("name"), null,
                      clientIp(req), Audit.RESULT_DENIED,
                      "Single sign-on POST arrived without a valid form token; rejected.");
            sendLoginForm(resp, req, app,
                          "That sign-in form was not accepted.  Please try again from"
                        + " the application you are signing in to.");
            return;
        }

        int userId;
        String limitKey = null;

        if (secondStage) {
            MfaChallenge ch = MfaChallenge.attempt(challengeToken);
            if (ch == null) {
                //  Unknown, expired, or out of attempts.  All three say the same
                //  thing, for the same reason the console gives: distinguishing
                //  them tells somebody holding a stolen token which it is.
                sendLoginForm(resp, req, app,
                              "That sign-in has expired.  Please enter your password again.");
                return;
            }
            if (!MfaService.verifySecondFactor(db, ch.userId, mfaCode, ch.username, clientIp(req))) {
                //  Not consumed, so they can try again -- MfaChallenge counts
                //  the attempts itself and stops after five.
                sendLoginForm(resp, req, app, "That code is not correct.", challengeToken);
                return;
            }
            MfaChallenge.consume(challengeToken);
            userId   = ch.userId;
            username = ch.username;
        } else {
            //  Slow down password guessing here too.  This form is reachable by
            //  anyone who knows a client id, so it is a login page on the open
            //  internet in many deployments -- more exposed than the console,
            //  not less.
            limitKey = Limits.ssoLoginKey(clientIp(req), username);
            RateLimiter.Decision decision = Limits.shared().check(limitKey);
            if (!decision.allowed) {
                sendLoginForm(resp, req, app, "Too many attempts.  Please wait "
                                            + decision.retryAfterSeconds + " seconds.");
                return;
            }

            //  NOT ConsoleAuth: that requires an administrator, which is right
            //  for the console and wrong here.  Signing in to an application
            //  needs an enabled account with access to that application -- most
            //  of the people who use the accounting system are not
            //  administrators of the identity server.  The password check itself
            //  is the same code.
            userId = authenticateForSso(db, username, password);
            if (userId < 0) {
                Limits.shared().recordFailure(limitKey);
                Audit.log(db, Audit.CONSOLE_LOGIN_FAIL, Audit.ACTOR_USER, username,
                          "APPLICATION", app.getString("name"), null,
                          clientIp(req), Audit.RESULT_FAILURE, "Single sign-on password rejected.");
                sendLoginForm(resp, req, app, "That username and password did not match.");
                return;
            }

            //  A second factor, if this account or this policy calls for one.
            //
            //  There was none here at all.  An account with an authenticator
            //  enrolled -- one whose owner believes it is protected, and which
            //  the console refuses to let past on a password alone precisely so
            //  that no door is weaker than the others -- could be signed in
            //  through this endpoint with the password by itself and handed a
            //  token for an application.  That is the bypass Login.groovy's
            //  comment describes, sitting open on the door most likely to face
            //  the open internet.
            //
            //  Section 4 also makes "remote application login" its own policy
            //  choice, which could not mean anything until this path could ask.
            if (MfaService.requiredFor(db, userId, isAdmin(db, userId), true)) {
                if (!MfaService.isEnrolled(db, userId)) {
                    //  Policy wants a factor this account has not got.  Refused
                    //  rather than waved through: unlike the console -- where
                    //  refusing would lock out the administrator who has to go
                    //  and change the policy -- nobody administers anything from
                    //  here, so there is no such trap, and letting it through
                    //  would make the policy advisory.
                    Audit.log(db, Audit.CONSOLE_LOGIN_FAIL, Audit.ACTOR_USER, username,
                              "APPLICATION", app.getString("name"), null,
                              clientIp(req), Audit.RESULT_DENIED,
                              "Single sign-on refused: policy requires a second factor and none is enrolled.");
                    sendLoginForm(resp, req, app,
                                  "Your organization requires a second factor to sign in to"
                                + " applications.  Set one up in your account portal first.");
                    return;
                }
                String issued = MfaChallenge.issue(userId, username, password,
                                                   displayNameOf(db, userId));
                sendLoginForm(resp, req, app, "", issued);
                return;
            }
        }


        if (!ApplicationAccess.allowed(db, app.getInt("application_id"), userId)) {
            //  Checked here, before any code exists.  A user refused at this
            //  point is told plainly; one refused later lands inside an
            //  application that half works.
            Audit.log(db, Audit.CONSOLE_LOGIN_FAIL, Audit.ACTOR_USER, username,
                      "APPLICATION", app.getString("name"), null,
                      clientIp(req), Audit.RESULT_DENIED, "Not permitted to use this application.");
            sendLoginForm(resp, req, app,
                          "Your account does not have access to " + app.getString("name") + ".");
            return;
        }

        //  Null when the sign-in finished at the second stage: the limiter was
        //  already cleared when the password was accepted.
        if (limitKey != null)
            Limits.shared().recordSuccess(limitKey);

        String code = RandomUtil.randomAlphaNumeric(48);
        Record c = db.newRecord("oidc_code");
        //  The HASH of the code, never the code.  A row in this table is a
        //  bearer credential: anyone who can read it -- from a backup, a replica,
        //  or a query run for some other purpose -- can complete somebody else's
        //  sign-in.  API credentials were hashed from the start and these were
        //  not, which is the wrong way round: the newer code was the weaker.
        c.set("code", Hash.sha256Hex(code));
        c.set("application_id", app.getInt("application_id"));
        c.set("user_id", userId);
        c.set("redirect_uri", redirectUri);
        c.set("code_challenge", challenge.trim());
        c.set("scope", scope == null ? "openid" : scope);
        if (nonce != null)
            c.set("nonce", nonce);
        c.setDateTime("expires", new Date(System.currentTimeMillis() + CODE_SECONDS * 1000L));
        c.addRecord();

        Audit.log(db, Audit.CONSOLE_LOGIN, Audit.ACTOR_USER, username,
                  "APPLICATION", app.getString("name"), null,
                  clientIp(req), Audit.RESULT_SUCCESS, "Signed in through single sign-on.");

        StringBuilder to = new StringBuilder(redirectUri);
        to.append(redirectUri.contains("?") ? "&" : "?");
        to.append("code=").append(urlEncode(code));
        if (state != null)
            to.append("&state=").append(urlEncode(state));
        resp.sendRedirect(to.toString());
    }

    /**
     * The token endpoint: exchange a code for an id_token and access token.
     */
    private void token(HttpServletRequest req, HttpServletResponse resp, Connection db) throws Exception {
        String grantType   = req.getParameter("grant_type");
        String code        = req.getParameter("code");
        String redirectUri = req.getParameter("redirect_uri");
        String verifier    = req.getParameter("code_verifier");

        if (!"authorization_code".equals(grantType)) {
            sendJson(resp, 400, err("unsupported_grant_type",
                     "This server issues tokens for authorization codes only."));
            return;
        }

        String clientId     = req.getParameter("client_id");
        String clientSecret = req.getParameter("client_secret");
        String basic = req.getHeader("Authorization");
        if (basic != null && basic.regionMatches(true, 0, "Basic ", 0, 6)) {
            String decoded = new String(Base64.getDecoder().decode(basic.substring(6).trim()),
                                        StandardCharsets.UTF_8);
            int colon = decoded.indexOf(':');
            if (colon > 0) {
                clientId = urlDecode(decoded.substring(0, colon));
                clientSecret = urlDecode(decoded.substring(colon + 1));
            }
        }

        String clientLimit = Limits.oidcClientKey(clientIp(req), clientId);
        RateLimiter.Decision clientDecision = Limits.shared().check(clientLimit);
        if (!clientDecision.allowed) {
            resp.setHeader("Retry-After", String.valueOf(clientDecision.retryAfterSeconds));
            sendJson(resp, 429, err("slow_down", "Too many attempts.  Wait "
                                  + clientDecision.retryAfterSeconds + " seconds."));
            return;
        }

        Record app = clientId == null ? null
                   : db.fetchOne("select * from application where client_id = ?", clientId);
        if (app == null || clientSecret == null
            || !ConstantTime.equals(Hash.sha256Hex(clientSecret).getBytes(StandardCharsets.UTF_8),
                                    app.getString("client_secret_hash").getBytes(StandardCharsets.UTF_8))) {
            Limits.shared().recordFailure(clientLimit);
            sendJson(resp, 401, err("invalid_client", "The application could not be authenticated."));
            return;
        }
        Limits.shared().recordSuccess(clientLimit);

        String codeHash = code == null ? null : Hash.sha256Hex(code);
        Record c = codeHash == null ? null
                 : db.fetchOne("select * from oidc_code where code = ?", codeHash);
        if (c == null) {
            sendJson(resp, 400, err("invalid_grant", "That code is not valid."));
            return;
        }

        //  Delete FIRST, then check.  A code is single use, and deleting it
        //  before validating means a replay finds nothing even if validation
        //  below rejects this attempt -- the alternative leaves a usable code
        //  in the table every time an exchange fails.
        db.execute("delete from oidc_code where code = ?", codeHash);

        if (c.getInt("application_id") != app.getInt("application_id")
            || !c.getString("redirect_uri").equals(redirectUri)) {
            sendJson(resp, 400, err("invalid_grant", "That code is not valid."));
            return;
        }
        Date expires = c.getDateTime("expires");
        if (expires == null || expires.before(new Date())) {
            sendJson(resp, 400, err("invalid_grant", "That code has expired."));
            return;
        }

        //  PKCE: the client must prove it is the one that started the flow.
        if (verifier == null || !ConstantTime.equals(
                s256(verifier).getBytes(StandardCharsets.UTF_8),
                c.getString("code_challenge").getBytes(StandardCharsets.UTF_8))) {
            sendJson(resp, 400, err("invalid_grant", "The PKCE verifier does not match."));
            return;
        }

        int userId = c.getInt("user_id");
        Record u = db.fetchOne("select * from sd_user where user_id = ?", userId);
        if (u == null || !u.getBoolean("enabled")) {
            sendJson(resp, 400, err("invalid_grant", "That account is no longer active."));
            return;
        }
        //  Access is re-checked here as well as at the authorization endpoint.
        //  A code lives for a minute, and an administrator revoking access
        //  within that minute should mean the application never gets a token.
        if (!ApplicationAccess.allowed(db, app.getInt("application_id"), userId)) {
            sendJson(resp, 400, err("access_denied", "That account may no longer use this application."));
            return;
        }

        long now = System.currentTimeMillis() / 1000L;
        JSONObject claims = new JSONObject();
        claims.put("iss", issuer(req));
        claims.put("sub", String.valueOf(userId));
        claims.put("aud", app.getString("client_id"));
        claims.put("iat", now);
        claims.put("exp", now + TOKEN_SECONDS);
        if (c.getString("nonce") != null)
            claims.put("nonce", c.getString("nonce"));

        String scope = c.getString("scope") == null ? "" : c.getString("scope");
        claims.put("preferred_username", u.getString("username"));
        if (scope.contains("profile"))
            claims.put("name", u.getString("display_name") == null ? "" : u.getString("display_name"));
        if (scope.contains("email") && u.getString("email") != null)
            claims.put("email", u.getString("email"));
        if (scope.contains("groups")) {
            JSONArray g = new JSONArray();
            for (String name : ApplicationAccess.groupNames(db, userId))
                g.put(name);
            claims.put("groups", g);
        }

        String idToken = Jwt.signRs256(claims, OidcKeys.current(db));

        //  The access token is an opaque handle to the same session, usable
        //  only at /userinfo.  It is deliberately not a JWT: this server has no
        //  resource API for applications to call with it, and issuing a
        //  self-contained token that cannot be revoked, for an audience that
        //  does not exist, is a liability with no use.
        String accessToken = RandomUtil.randomAlphaNumeric(48);
        Record at = db.newRecord("oidc_code");
        at.set("code", Hash.sha256Hex("at_" + accessToken));
        at.set("application_id", app.getInt("application_id"));
        at.set("user_id", userId);
        at.set("redirect_uri", "");
        at.set("code_challenge", "");
        at.set("scope", scope);
        at.setDateTime("expires", new Date(System.currentTimeMillis() + TOKEN_SECONDS * 1000L));
        at.addRecord();

        JSONObject out = new JSONObject();
        out.put("access_token", accessToken);
        out.put("token_type", "Bearer");
        out.put("expires_in", TOKEN_SECONDS);
        out.put("id_token", idToken);
        out.put("scope", scope);
        sendJson(resp, 200, out);
    }

    /**
     * The userinfo endpoint.
     */
    private void userinfo(HttpServletRequest req, HttpServletResponse resp, Connection db) throws Exception {
        String header = req.getHeader("Authorization");
        if (header == null || !header.regionMatches(true, 0, "Bearer ", 0, 7)) {
            sendJson(resp, 401, err("invalid_token", "A bearer token is required."));
            return;
        }
        String token = header.substring(7).trim();
        Record t = db.fetchOne("select * from oidc_code where code = ?",
                               Hash.sha256Hex("at_" + token));
        if (t == null) {
            sendJson(resp, 401, err("invalid_token", "That token is not valid."));
            return;
        }
        Date expires = t.getDateTime("expires");
        if (expires == null || expires.before(new Date())) {
            db.execute("delete from oidc_code where code = ?", Hash.sha256Hex("at_" + token));
            sendJson(resp, 401, err("invalid_token", "That token has expired."));
            return;
        }

        int userId = t.getInt("user_id");
        Record u = db.fetchOne("select * from sd_user where user_id = ?", userId);
        if (u == null || !u.getBoolean("enabled")) {
            sendJson(resp, 401, err("invalid_token", "That account is no longer active."));
            return;
        }

        String scope = t.getString("scope") == null ? "" : t.getString("scope");
        JSONObject out = new JSONObject();
        out.put("sub", String.valueOf(userId));
        out.put("preferred_username", u.getString("username"));
        if (scope.contains("profile"))
            out.put("name", u.getString("display_name") == null ? "" : u.getString("display_name"));
        if (scope.contains("email") && u.getString("email") != null)
            out.put("email", u.getString("email"));
        if (scope.contains("groups")) {
            JSONArray g = new JSONArray();
            for (String name : ApplicationAccess.groupNames(db, userId))
                g.put(name);
            out.put("groups", g);
        }
        sendJson(resp, 200, out);
    }

    /* ------------------------------------------------------------------ */

    /**
     * Check a password for single sign-on.
     *
     * Any enabled account, administrator or not.  Returns the user id, or -1.
     */
    /** Whether this account is an administrator, for the MFA policy question. */
    private static boolean isAdmin(Connection db, int userId) throws Exception {
        Record r = db.fetchOne("select is_admin from sd_user where user_id = ?", userId);
        return r != null && Boolean.TRUE.equals(r.getBoolean("is_admin"));
    }

    /** Display name, for the challenge record. */
    private static String displayNameOf(Connection db, int userId) throws Exception {
        Record r = db.fetchOne("select display_name from sd_user where user_id = ?", userId);
        return r == null ? "" : r.getString("display_name");
    }

    private static int authenticateForSso(Connection db, String username, String password) throws Exception {
        Record rec = db.fetchOne("select u.user_id, u.enabled, c.hash"
                               + "  from sd_user u"
                               + "  left join credential c on c.user_id = u.user_id"
                               + " where u.username = ?", username);
        if (rec == null || !Boolean.TRUE.equals(rec.getBoolean("enabled")))
            return -1;
        String hash = rec.getString("hash");
        if (hash == null || !PasswordCredential.verify(password, hash))
            return -1;
        return rec.getInt("user_id");
    }

    /**
     * Whether a redirect URI is one this application registered.
     * <br><br>
     * Exact string match against the registered list. No prefix matching, no
     * wildcards, no "same host is close enough": every one of those has been the
     * mechanism of a real authorization-code theft, because an application that
     * can be talked into redirecting somewhere else hands the code to whoever
     * chose the destination.
     */
    private static boolean redirectRegistered(Record app, String uri) throws Exception {
        if (uri == null || uri.isEmpty())
            return false;
        String registered = app.getString("redirect_uris");
        if (registered == null)
            return false;
        for (String line : registered.split("\\r?\\n")) {
            if (line.trim().equals(uri))
                return true;
        }
        return false;
    }

    private static String s256(String verifier) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] d = md.digest(verifier.getBytes(StandardCharsets.US_ASCII));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(d);
    }

    private static String issuer(HttpServletRequest req) {
        String scheme = req.getScheme();
        String host = req.getServerName();
        int port = req.getServerPort();
        boolean standard = ("https".equals(scheme) && port == 443)
                        || ("http".equals(scheme) && port == 80);
        return scheme + "://" + host + (standard ? "" : ":" + port);
    }

    /** Name of the cookie holding the login form's anti-forgery token. */
    private static final String CSRF_COOKIE = "tux_oidc_csrf";

    /**
     * The token this browser's login form must carry, issuing one if needed.
     * <br><br>
     * Deliberately per-browser rather than per-form: a fresh token on every
     * render would invalidate the form in any other tab the person has open on
     * the same sign-in, which is a real thing people do and not worth breaking
     * to defend against an attacker who, by construction, cannot read either
     * copy.
     */
    private static String csrfToken(HttpServletRequest req, HttpServletResponse resp) {
        String existing = cookieValue(req, CSRF_COOKIE);
        if (existing != null && !existing.isEmpty())
            return existing;

        String token = RandomUtil.randomAlphaNumeric(32);
        jakarta.servlet.http.Cookie c = new jakarta.servlet.http.Cookie(CSRF_COOKIE, token);
        c.setHttpOnly(true);          //  script on any page must not be able to read it
        c.setSecure(req.isSecure());  //  not marked Secure on plain http, or it is simply dropped
        c.setPath("/oidc");
        //  Strict, not Lax: Lax sends the cookie on a cross-site top-level POST
        //  in some browsers, which is exactly the request being defended
        //  against.  Nothing legitimate needs it cross-site -- the form that
        //  reads it is served by this endpoint and posts back to it.
        c.setAttribute("SameSite", "Strict");
        resp.addCookie(c);
        return token;
    }

    /**
     * Does this POST carry a form token matching the one this browser was given?
     */
    private static boolean csrfValid(HttpServletRequest req) {
        String fromCookie = cookieValue(req, CSRF_COOKIE);
        String fromForm   = req.getParameter("csrf");
        if (fromCookie == null || fromCookie.isEmpty() || fromForm == null || fromForm.isEmpty())
            return false;
        //  Constant time, because this compares a secret against a value the
        //  caller chose, which is the shape that leaks a byte at a time.
        return ConstantTime.equals(fromCookie.getBytes(StandardCharsets.UTF_8),
                                   fromForm.getBytes(StandardCharsets.UTF_8));
    }

    private static String cookieValue(HttpServletRequest req, String name) {
        jakarta.servlet.http.Cookie[] cookies = req.getCookies();
        if (cookies == null)
            return null;
        for (jakarta.servlet.http.Cookie c : cookies) {
            if (name.equals(c.getName()))
                return c.getValue();
        }
        return null;
    }

    private void sendLoginForm(HttpServletResponse resp, HttpServletRequest req,
                               Record app, String message) throws Exception {
        sendLoginForm(resp, req, app, message, null);
    }

    /**
     * The login form, either asking for a password or asking for a code.
     *
     * @param challenge when non-null, ask for the second factor instead of the
     *                  password, and carry this token back with the answer
     */
    private void sendLoginForm(HttpServletResponse resp, HttpServletRequest req,
                               Record app, String message, String challenge) throws Exception {
        //  A minimal, self-contained page.  It posts back to this same endpoint
        //  with every parameter it arrived with, so the flow's state lives in
        //  the form rather than in a server-side session -- one less thing to
        //  expire, and no session fixation surface.
        StringBuilder hidden = new StringBuilder();
        for (String p : new String[] {"client_id", "redirect_uri", "response_type", "scope",
                                      "state", "nonce", "code_challenge", "code_challenge_method"}) {
            String v = req.getParameter(p);
            if (v != null)
                hidden.append("<input type=\"hidden\" name=\"").append(escape(p))
                      .append("\" value=\"").append(escape(v)).append("\">");
        }
        //  The other half of the double submit.  Set before the body is written,
        //  because a cookie added after the response is committed is dropped
        //  silently and would leave every sign-in failing the check it just
        //  passed.
        hidden.append("<input type=\"hidden\" name=\"csrf\" value=\"")
              .append(escape(csrfToken(req, resp))).append("\">");
        //  The challenge stands in for the password on the second stage, so the
        //  password itself is never put into the page.
        if (challenge != null) {
            hidden.append("<input type=\"hidden\" name=\"mfa_challenge\" value=\"")
                  .append(escape(challenge)).append("\">");
        }
        String html =
            "<!doctype html><html><head><meta charset=\"utf-8\">"
          + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
          + "<title>Sign in</title><style>"
          + "body{font-family:system-ui,sans-serif;background:#f5f5f7;display:flex;"
          + "align-items:center;justify-content:center;height:100vh;margin:0}"
          + "form{background:#fff;padding:2rem;border-radius:12px;box-shadow:0 2px 16px rgba(0,0,0,.1);"
          + "width:min(380px,90vw)}h1{font-size:1.1rem;margin:0 0 .25rem}"
          + "p.sub{color:#666;margin:0 0 1.25rem;font-size:.9rem}"
          + "label{display:block;font-size:.85rem;margin:.75rem 0 .25rem}"
          + "input[type=text],input[type=password]{width:100%;padding:.6rem;border:1px solid #ccc;"
          + "border-radius:6px;box-sizing:border-box}"
          + "button{margin-top:1.25rem;width:100%;padding:.65rem;border:0;border-radius:6px;"
          + "background:#2b6cb0;color:#fff;font-size:1rem;cursor:pointer}"
          + ".err{background:#fdecea;color:#8b1a10;padding:.6rem;border-radius:6px;font-size:.85rem}"
          + "</style></head><body><form method=\"post\" autocomplete=\"on\">"
          + "<h1>Sign in to " + escape(app.getString("name")) + "</h1>"
          + "<p class=\"sub\">Use your organization account.</p>"
          + (message == null || message.isEmpty() ? ""
             : "<div class=\"err\">" + escape(message) + "</div>")
          + hidden
          + (challenge != null
             //  inputmode/autocomplete so a phone offers the number pad and the
             //  code the authenticator just put on the clipboard.
             ? "<p class=\"sub\">Enter the six-digit code from your authenticator.</p>"
               + "<label for=\"mfa_code\">Code</label>"
               + "<input id=\"mfa_code\" name=\"mfa_code\" type=\"text\" inputmode=\"numeric\""
               + " autocomplete=\"one-time-code\" pattern=\"[0-9A-Za-z-]*\" autofocus required>"
             : "<label for=\"username\">Username</label>"
               + "<input id=\"username\" name=\"username\" type=\"text\" autocomplete=\"username\" autofocus required>"
               + "<label for=\"password\">Password</label>"
               + "<input id=\"password\" name=\"password\" type=\"password\" autocomplete=\"current-password\" required>")
          + "<button type=\"submit\">Sign in</button>"
          + "</form></body></html>";

        resp.setStatus(200);
        resp.setContentType("text/html;charset=UTF-8");
        byte[] out = html.getBytes(StandardCharsets.UTF_8);
        resp.setContentLength(out.length);
        resp.getOutputStream().write(out);
    }

    private void redirectError(HttpServletResponse resp, String redirectUri, String code,
                               String description, String state) throws IOException {
        StringBuilder to = new StringBuilder(redirectUri);
        to.append(redirectUri.contains("?") ? "&" : "?");
        to.append("error=").append(urlEncode(code));
        to.append("&error_description=").append(urlEncode(description));
        if (state != null)
            to.append("&state=").append(urlEncode(state));
        resp.sendRedirect(to.toString());
    }

    private static JSONObject err(String code, String description) {
        JSONObject o = new JSONObject();
        o.put("error", code);
        o.put("error_description", description);
        return o;
    }

    private static JSONArray arr(String... values) {
        JSONArray a = new JSONArray();
        for (String v : values)
            a.put(v);
        return a;
    }

    private void sendJson(HttpServletResponse resp, int status, JSONObject body) throws IOException {
        resp.setStatus(status);
        resp.setContentType("application/json");
        resp.setCharacterEncoding("UTF-8");
        //  Tokens and metadata must never be cached by an intermediary.
        resp.setHeader("Cache-Control", "no-store");
        resp.setHeader("Pragma", "no-cache");
        byte[] out = body.toString().getBytes(StandardCharsets.UTF_8);
        resp.setContentLength(out.length);
        resp.getOutputStream().write(out);
    }

    private static String escape(String s) {
        if (s == null)
            return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }

    private static String urlEncode(String s) {
        try {
            return java.net.URLEncoder.encode(s, "UTF-8");
        } catch (Exception e) {
            return "";
        }
    }

    private static String urlDecode(String s) {
        try {
            return java.net.URLDecoder.decode(s, "UTF-8");
        } catch (Exception e) {
            return s;
        }
    }

    private static String clientIp(HttpServletRequest req) {
        String f = req.getHeader("X-Forwarded-For");
        if (f != null && !f.trim().isEmpty())
            return f.split(",")[0].trim();
        return req.getRemoteAddr();
    }
}
