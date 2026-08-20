package com.tuxdom.api;

import com.tuxdom.auth.Limits;
import com.tuxdom.auth.RateLimiter;
import com.tuxdom.policy.Compliance;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.kissweb.database.Connection;
import org.kissweb.database.Record;
import org.kissweb.json.JSONArray;
import org.kissweb.json.JSONObject;
import org.kissweb.restServer.MainServlet;
import jakarta.servlet.http.HttpServlet;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * The read-only API that scoped credentials reach.
 * <br><br>
 * Version 2 plan section 32. Separate from the console's JSON-RPC endpoint and
 * separate from the agent's, because the three have genuinely different callers
 * and different authentication, and a single endpoint that accepts a session
 * UUID, a machine signature, or a bearer token would be three security models
 * sharing one dispatch table.
 * <br><br>
 * <b>Every route here reads.</b> Nothing in this servlet writes anything except
 * the audit log and a credential's last-used timestamp. See {@link ApiScopes}
 * for why that restraint is deliberate rather than temporary.
 */
@WebServlet(urlPatterns = "/api/public/*", asyncSupported = false)
public class PublicApiServlet extends HttpServlet {

    private static final Logger logger = LogManager.getLogger(PublicApiServlet.class);

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        handle(req, resp);
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        handle(req, resp);
    }

    private void handle(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String path = req.getPathInfo();
        if (path == null)
            path = "/";

        Connection db = null;
        boolean success = false;
        try {
            db = MainServlet.openNewConnection();

            //  Bound token guessing.  A bearer token is 43 random characters,
            //  so guessing one is not a realistic attack -- but an endpoint that
            //  will evaluate credentials as fast as they arrive is also a free
            //  way to make this server do work, and the cost of bounding it is
            //  one map lookup.
            String limitKey = Limits.apiTokenKey(clientIp(req));
            RateLimiter.Decision decision = Limits.shared().check(limitKey);
            if (!decision.allowed) {
                resp.setHeader("Retry-After", String.valueOf(decision.retryAfterSeconds));
                send(resp, 429, error("Too many attempts.  Wait "
                                    + decision.retryAfterSeconds + " seconds."));
                return;
            }

            ApiCredentials.Authenticated cred = authenticate(req, db);
            if (cred == null) {
                Limits.shared().recordFailure(limitKey);
                //  401 with a plain sentence.  Not "invalid token" versus
                //  "expired token": the caller holding a token learns nothing
                //  useful from the difference, and an attacker learns whether a
                //  token is real.
                send(resp, 401, error("This request needs a valid API credential."));
                return;
            }
            Limits.shared().recordSuccess(limitKey);

            switch (path) {
                case "/inventory":
                    inventory(resp, db, cred);
                    break;
                case "/computers":
                    computers(resp, db, cred);
                    break;
                case "/users":
                    users(resp, db, cred);
                    break;
                case "/audit":
                    audit(req, resp, db, cred);
                    break;
                case "/whoami":
                    whoami(resp, cred);
                    break;
                default:
                    send(resp, 404, error("No such endpoint."));
                    break;
            }
            success = true;
        } catch (Exception e) {
            logger.error("public API error", e);
            send(resp, 500, error("The request could not be completed."));
        } finally {
            try {
                if (db != null)
                    MainServlet.closeConnection(db, success);
            } catch (Exception ignored) {
                //  Closing failed; the pool will discard the connection.
            }
        }
    }

    private static String clientIp(HttpServletRequest req) {
        String f = req.getHeader("X-Forwarded-For");
        if (f != null && !f.trim().isEmpty())
            return f.split(",")[0].trim();
        return req.getRemoteAddr();
    }

    private ApiCredentials.Authenticated authenticate(HttpServletRequest req, Connection db) throws Exception {
        String header = req.getHeader("Authorization");
        if (header == null || !header.regionMatches(true, 0, "Bearer ", 0, 7))
            return null;
        return ApiCredentials.authenticate(db, header.substring(7).trim());
    }

    private boolean require(HttpServletResponse resp, ApiCredentials.Authenticated cred,
                            String scope) throws IOException {
        if (ApiScopes.grants(cred.scopes, scope))
            return true;
        //  403, not 404: the credential is real, the endpoint exists, and the
        //  honest answer is that this credential was not given this permission.
        send(resp, 403, error("This credential does not have the \"" + scope + "\" permission."));
        return false;
    }

    /* ------------------------------------------------------------------ */

    private void inventory(HttpServletResponse resp, Connection db,
                           ApiCredentials.Authenticated cred) throws Exception {
        if (!require(resp, cred, "inventory:read"))
            return;

        JSONArray arr = new JSONArray();
        for (Record c : db.fetchAll("select * from computer order by hostname")) {
            Compliance.Status st = Compliance.forComputer(db, c);
            JSONObject o = new JSONObject();
            o.put("hostname", c.getString("hostname"));
            o.put("osName", c.getString("os_name") == null ? "" : c.getString("os_name"));
            o.put("osVersion", c.getString("os_version") == null ? "" : c.getString("os_version"));
            o.put("kernelVersion", c.getString("kernel_version") == null ? "" : c.getString("kernel_version"));
            o.put("architecture", c.getString("architecture") == null ? "" : c.getString("architecture"));
            o.put("cpuModel", c.getString("cpu_model") == null ? "" : c.getString("cpu_model"));
            o.put("cpuCount", c.getInt("cpu_count") == null ? 0 : c.getInt("cpu_count"));
            o.put("agentVersion", c.getString("agent_version") == null ? "" : c.getString("agent_version"));
            o.put("primaryIp", c.getString("primary_ip") == null ? "" : c.getString("primary_ip"));
            Long mem = c.getLong("memory_bytes");
            Long tot = c.getLong("storage_bytes");
            Long fre = c.getLong("storage_free_bytes");
            o.put("memoryBytes", mem == null ? 0 : mem);
            o.put("storageBytes", tot == null ? 0 : tot);
            o.put("storageFreeBytes", fre == null ? 0 : fre);
            o.put("reachability", st.reachability);
            o.put("compliance", st.compliance);
            JSONArray f = new JSONArray();
            for (Compliance.Finding finding : st.findings)
                f.put(finding.sentence);
            o.put("findings", f);
            arr.put(o);
        }
        JSONObject out = new JSONObject();
        out.put("computers", arr);
        send(resp, 200, out);
    }

    private void computers(HttpServletResponse resp, Connection db,
                           ApiCredentials.Authenticated cred) throws Exception {
        if (!require(resp, cred, "computers:read"))
            return;
        JSONArray arr = new JSONArray();
        for (Record c : db.fetchAll("select hostname, enabled, last_checkin from computer order by hostname")) {
            JSONObject o = new JSONObject();
            o.put("hostname", c.getString("hostname"));
            o.put("enabled", c.getBoolean("enabled"));
            o.put("lastCheckin", c.getDateTime("last_checkin") == null ? "" : c.getDateTime("last_checkin").toString());
            arr.put(o);
        }
        JSONObject out = new JSONObject();
        out.put("computers", arr);
        send(resp, 200, out);
    }

    private void users(HttpServletResponse resp, Connection db,
                       ApiCredentials.Authenticated cred) throws Exception {
        if (!require(resp, cred, "users:read"))
            return;
        JSONArray arr = new JSONArray();
        //  Named columns, never "select *".  A future column holding a secret
        //  would otherwise be published by this endpoint the day it is added,
        //  silently, to every credential that already has users:read.
        for (Record u : db.fetchAll("select username, display_name, email, enabled"
                                  + " from sd_user order by username")) {
            JSONObject o = new JSONObject();
            o.put("username", u.getString("username"));
            o.put("fullName", u.getString("display_name") == null ? "" : u.getString("display_name"));
            o.put("email", u.getString("email") == null ? "" : u.getString("email"));
            o.put("enabled", u.getBoolean("enabled"));
            arr.put(o);
        }
        JSONObject out = new JSONObject();
        out.put("users", arr);
        send(resp, 200, out);
    }

    private void audit(HttpServletRequest req, HttpServletResponse resp, Connection db,
                       ApiCredentials.Authenticated cred) throws Exception {
        if (!require(resp, cred, "audit:read"))
            return;
        int limit = 200;
        String l = req.getParameter("limit");
        if (l != null) {
            try {
                limit = Math.max(1, Math.min(1000, Integer.parseInt(l.trim())));
            } catch (NumberFormatException e) {
                limit = 200;
            }
        }
        JSONArray arr = new JSONArray();
        //  The limit is applied by fetching and stopping, rather than by
        //  building SQL: the vendor-specific limit clause differs across the
        //  databases this framework supports, and an endpoint is not the place
        //  to re-learn that.
        int seen = 0;
        for (Record a : db.fetchAll("select event_type, actor_type, actor_id, target_type,"
                                  + " target_id, result, detail, event_time from audit_event"
                                  + " order by audit_event_id desc")) {
            if (seen++ >= limit)
                break;
            JSONObject o = new JSONObject();
            o.put("eventType", a.getString("event_type"));
            o.put("actorType", a.getString("actor_type"));
            o.put("actor", a.getString("actor_id") == null ? "" : a.getString("actor_id"));
            o.put("targetType", a.getString("target_type") == null ? "" : a.getString("target_type"));
            o.put("target", a.getString("target_id") == null ? "" : a.getString("target_id"));
            o.put("result", a.getString("result") == null ? "" : a.getString("result"));
            o.put("detail", a.getString("detail") == null ? "" : a.getString("detail"));
            o.put("when", a.getDateTime("event_time") == null ? "" : a.getDateTime("event_time").toString());
            arr.put(o);
        }
        JSONObject out = new JSONObject();
        out.put("events", arr);
        send(resp, 200, out);
    }

    private void whoami(HttpServletResponse resp, ApiCredentials.Authenticated cred) throws Exception {
        JSONObject out = new JSONObject();
        out.put("serviceAccount", cred.serviceAccountName);
        JSONArray sc = new JSONArray();
        for (String s : cred.scopes.split(",")) {
            if (!s.trim().isEmpty())
                sc.put(s.trim());
        }
        out.put("scopes", sc);
        send(resp, 200, out);
    }

    /* ------------------------------------------------------------------ */

    private static JSONObject error(String message) {
        JSONObject o = new JSONObject();
        o.put("ok", false);
        o.put("error", message);
        return o;
    }

    private void send(HttpServletResponse resp, int status, JSONObject body) throws IOException {
        resp.setStatus(status);
        resp.setContentType("application/json");
        resp.setCharacterEncoding("UTF-8");
        byte[] out = body.toString().getBytes(StandardCharsets.UTF_8);
        resp.setContentLength(out.length);
        resp.getOutputStream().write(out);
    }
}
