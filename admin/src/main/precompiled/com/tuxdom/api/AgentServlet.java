package com.tuxdom.api;

import com.tuxdom.ServerIdentity;
import com.tuxdom.Settings;
import com.tuxdom.audit.Audit;
import com.tuxdom.auth.Ed25519;
import com.tuxdom.auth.MachineAuth;
import com.tuxdom.auth.PasswordCredential;
import com.tuxdom.auth.RateLimiter;
import com.tuxdom.enroll.Enrollment;
import com.tuxdom.policy.AccessRules;
import com.tuxdom.policy.PolicyBuilder;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.kissweb.json.JSONObject;
import org.kissweb.database.Connection;
import org.kissweb.database.Record;
import org.kissweb.restServer.MainServlet;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * The machine-facing API.
 * <br><br>
 * This is deliberately not a Kiss JSON-RPC service.  Kiss's console transport
 * authenticates a human with an in-memory session UUID, which is the right
 * model for a browser and the wrong one for a machine: it does not survive a
 * server restart, it carries no request signature, and it is per-person rather
 * than per-computer.  Agents therefore get their own servlet, their own
 * authentication, and their own explicit version in the path.  What the two
 * share is the service layer beneath, not the transport.
 * <br><br>
 * Every endpoint except {@code /enroll} requires an Ed25519 signature over the
 * request; see {@link MachineAuth}.  Enrollment is authenticated by the
 * enrollment code instead, because the machine has no identity yet.
 * <br><br>
 * See IMPLEMENTATION-PLAN.md sections 5 and 6.
 */
@WebServlet(urlPatterns = "/api/v1/*", asyncSupported = false)
public class AgentServlet extends HttpServlet {

    private static final Logger logger = LogManager.getLogger(AgentServlet.class);

    /** Largest request body accepted, to bound memory on an unauthenticated path. */
    private static final int MAX_BODY = 1024 * 1024;

    /*
     * The server/agent compatibility statement product plan section 21 asks to
     * be made explicit.
     *
     * MIN_AGENT is the oldest agent this server will answer at all; anything
     * older is refused with a message naming the version, rather than being
     * allowed to half-work.  CURRENT_AGENT is what ships with this server, and
     * is what the console compares against when it says a computer is behind.
     *
     * Agents deliberately do NOT all have to be upgraded together: an agent
     * between MIN and CURRENT is fully supported, because a fleet is upgraded
     * over days and a server that demanded lockstep would make every upgrade an
     * outage.  Raising MIN_AGENT is therefore a breaking change and belongs in
     * a release note, not in a patch.
     */
    public static final String MIN_AGENT_VERSION = "0.1.0";
    public static final String CURRENT_AGENT_VERSION = "0.1.0";

    /**
     * Is this exception the database being unavailable rather than a defect
     * here?
     *
     * Walks the cause chain, because the failure arrives wrapped: Kiss wraps
     * JDBC, JDBC wraps the driver, and the driver's own message is several
     * levels down. A SQLException anywhere in the chain means the database
     * could not answer, which is the caller's cue to retry rather than to give
     * up on its request.
     *
     * @param e the exception caught
     * @return true when the cause is the database
     */
    private static boolean isDatabaseFailure(Throwable e) {
        for (Throwable t = e; t != null; t = t.getCause()) {
            if (t instanceof java.sql.SQLException)
                return true;
            String n = t.getClass().getName();
            if (n.startsWith("com.mchange.v2.resourcepool") || n.startsWith("com.mchange.v2.c3p0"))
                return true;
            String m = t.getMessage();
            if (m != null && (m.contains("Connections could not be acquired")
                              || m.contains("Connection refused")))
                return true;
            if (t.getCause() == t)
                break;
        }
        return false;
    }

    /**
     * Compare two dotted version strings.
     *
     * @param a first version
     * @param b second version
     * @return negative if a &lt; b, zero if equal, positive if a &gt; b
     */
    public static int compareAgentVersions(String a, String b) {
        return compareVersions(a, b);
    }

    /*
     * Shared across every request, so it must be static.  See RateLimiter for
     * why the scoping is per (computer, username) rather than per username, and
     * why signature-authenticated endpoints are deliberately not limited.
     */
    private static final RateLimiter rateLimiter = new RateLimiter();

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) {
        handle(req, resp, "POST");
    }

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) {
        handle(req, resp, "GET");
    }

    private void handle(HttpServletRequest req, HttpServletResponse resp, String method) {
        String path = req.getPathInfo();
        if (path == null)
            path = "";

        Connection db = null;
        boolean success = false;
        try {
            byte[] body = readBody(req);
            if (body == null) {
                send(resp, 413, error("The request is too large."));
                return;
            }

            //  Obtaining the connection is deliberately its own try block.
            //  A database that is merely absent returns null here, but one that
            //  has *stopped* throws -- and letting that reach the catch below
            //  turned "the database is down" into a 500.  That is the wrong
            //  answer twice over: it tells the agent its request was malformed,
            //  so it has no reason to retry, and it contradicts what
            //  docs/failure-matrix.md promises.  Any failure to get a
            //  connection is the same situation and gets the same 503.
            try {
                db = MainServlet.openNewConnection();
            } catch (Exception e) {
                logger.error("database unavailable handling " + path + ": " + e.getMessage());
                db = null;
            }
            if (db == null) {
                //  503, not 500: this is "try again", not "your request was wrong".
                //  An agent that gets this keeps serving its cached policy.
                send(resp, 503, error("The server's database is unavailable."));
                return;
            }

            switch (path) {
                case "/enroll":
                    enroll(req, resp, db, body);
                    break;
                case "/checkin":
                    checkin(req, resp, db, body, method);
                    break;
                case "/policy":
                    policy(req, resp, db, body, method);
                    break;
                case "/agent-package":
                    agentPackage(req, resp, db, body, method);
                    break;
                case "/agent-rollback-package":
                    agentRollbackPackage(req, resp, db, body, method);
                    break;
                case "/upgrade-report":
                    upgradeReport(req, resp, db, body, method);
                    break;
                case "/kerberos-keytab":
                    kerberosKeytab(req, resp, db, body, method);
                    break;
                case "/authenticate":
                    authenticate(req, resp, db, body, method);
                    break;
                case "/authorize":
                    authorize(req, resp, db, body, method);
                    break;
                case "/audit":
                    audit(req, resp, db, body, method);
                    break;
                case "/leave":
                    leave(req, resp, db, body, method);
                    break;
                default:
                    send(resp, 404, error("No such endpoint: " + path));
                    break;
            }
            success = true;
        } catch (Exception e) {
            //  A database that stops while the server is running does not fail
            //  at the point the connection is obtained -- the pool hands out a
            //  connection it already had, and the failure surfaces on the first
            //  query.  So the distinction has to be made here as well: any
            //  database failure is "try again", and only a genuine defect in
            //  this code is "your request was wrong".
            if (isDatabaseFailure(e)) {
                logger.error("database unavailable handling " + path + ": " + e.getMessage());
                send(resp, 503, error("The server's database is unavailable."));
            } else {
                logger.error("unhandled error on " + path, e);
                send(resp, 500, error("The server encountered an internal error handling this request."));
            }
        } finally {
            if (db != null)
                MainServlet.closeConnection(db, success);
        }
    }

    // -----------------------------------------------------------------------
    //  Enrollment
    // -----------------------------------------------------------------------

    /**
     * Join a computer to the organization.
     * <br><br>
     * Authenticated by the enrollment code rather than a machine signature,
     * because the machine has no identity until this call succeeds.  Both sides
     * prove knowledge of the code, and both proofs are bound to the TLS
     * certificate actually in use so that terminating the connection in the
     * middle breaks the exchange.
     */
    private void enroll(HttpServletRequest req, HttpServletResponse resp, Connection db, byte[] body) throws Exception {
        JSONObject in = parse(body);
        String ip = clientIp(req);

        String typedCode  = in.getString("enrollmentCode", null);
        String certDigest = in.getString("certDigest", null);
        String clientNonce = in.getString("clientNonce", null);
        String machinePub = in.getString("machinePublicKey", null);
        String clientTag  = in.getString("clientTag", null);
        String hostname   = in.getString("hostname", null);

        if (typedCode == null || clientNonce == null || machinePub == null || clientTag == null || hostname == null) {
            send(resp, 400, error("The enrollment request is incomplete."));
            return;
        }

        //  Enrollment is the only endpoint reachable without a machine identity,
        //  so it is limited by source address.  A code is ~59 bits and expires
        //  in fifteen minutes, but nothing else stops an attacker simply trying.
        String enrollLimit = RateLimiter.enrollKey(ip);
        RateLimiter.Decision enrollDecision = rateLimiter.check(enrollLimit);
        if (!enrollDecision.allowed) {
            Audit.log(db, Audit.ENROLL_FAILED, Audit.ACTOR_MACHINE, hostname, null, null, null,
                      ip, Audit.RESULT_DENIED,
                      "throttled after " + rateLimiter.failureCount(enrollLimit) + " failed attempts");
            send(resp, 429, error("Too many enrollment attempts.  Try again in "
                                  + enrollDecision.retryAfterSeconds + " seconds."));
            return;
        }

        //  Verify the certificate binding BEFORE touching the code, so a man in
        //  the middle learns nothing about whether the code was valid.
        String certProblem = ServerIdentity.checkClientReportedDigest(certDigest);
        if (certProblem != null) {
            Audit.log(db, Audit.ENROLL_FAILED, Audit.ACTOR_MACHINE, hostname, null, null, null,
                      ip, Audit.RESULT_DENIED, certProblem);
            send(resp, 403, error(certProblem));
            return;
        }

        byte[] rawPub;
        try {
            rawPub = Base64.getDecoder().decode(machinePub);
        } catch (Exception e) {
            send(resp, 400, error("The machine public key is not valid base64."));
            return;
        }
        if (rawPub.length != Ed25519.RAW_KEY_LEN) {
            send(resp, 400, error("The machine public key must be a raw 32-byte Ed25519 key."));
            return;
        }

        Record codeRec = Enrollment.findUsable(db, typedCode);
        if (codeRec == null) {
            Audit.log(db, Audit.ENROLL_FAILED, Audit.ACTOR_MACHINE, hostname, null, null, null,
                      ip, Audit.RESULT_DENIED, "Enrollment code not recognized, already used, or expired.");
            rateLimiter.recordFailure(enrollLimit);
            send(resp, 403, error("That enrollment code is not valid.  Codes are single-use and expire after "
                                  + (Enrollment.ttlSeconds() / 60) + " minutes."));
            return;
        }

        String canonical = Enrollment.normalize(typedCode);
        String effectiveDigest = certDigest == null ? "" : certDigest.trim();
        String expectedTag = Enrollment.clientTag(canonical, effectiveDigest, clientNonce, machinePub);
        if (!Enrollment.tagsMatch(expectedTag, clientTag)) {
            rateLimiter.recordFailure(enrollLimit);
            Audit.log(db, Audit.ENROLL_FAILED, Audit.ACTOR_MACHINE, hostname, null, null, null,
                      ip, Audit.RESULT_DENIED, "Enrollment proof did not verify.");
            send(resp, 403, error("The enrollment request could not be verified."));
            return;
        }

        String machineId = Enrollment.newMachineId();

        Record comp = db.newRecord("computer");
        comp.set("machine_id",     machineId);
        comp.set("hostname",       hostname);
        comp.set("display_name",   in.getString("displayName", hostname));
        comp.set("os_name",        in.getString("osName", null));
        comp.set("os_version",     in.getString("osVersion", null));
        comp.set("kernel_version", in.getString("kernelVersion", null));
        comp.set("agent_version",  in.getString("agentVersion", null));
        comp.set("last_ip",        ip);
        comp.addRecord();

        Record saved = db.fetchOne("select computer_id from computer where machine_id = ?", machineId);
        Integer computerId = saved.getInt("computer_id");

        Record cred = db.newRecord("machine_credential");
        cred.set("computer_id", computerId);
        cred.set("algorithm",   "Ed25519");
        cred.set("public_key",  machinePub);
        cred.addRecord();

        Enrollment.consume(db, codeRec, computerId);
        rateLimiter.recordSuccess(enrollLimit);

        Audit.log(db, Audit.COMPUTER_ENROLLED, Audit.ACTOR_MACHINE, machineId, "COMPUTER",
                  machineId, computerId, ip, Audit.RESULT_SUCCESS, "Computer " + hostname + " joined.");
        Audit.log(db, Audit.ENROLL_CODE_USED, Audit.ACTOR_MACHINE, machineId, "COMPUTER",
                  machineId, computerId, ip, Audit.RESULT_SUCCESS, null);

        Record org = db.fetchOne("select name from organization order by organization_id");

        JSONObject out = new JSONObject();
        out.put("ok", true);
        out.put("machineId", machineId);
        out.put("organization", org == null ? "" : org.getString("name"));
        out.put("serverTag", Enrollment.serverTag(canonical, effectiveDigest, clientNonce, machineId));
        out.put("policySigningKey", PolicyBuilder.publicKeyBase64());
        out.put("policyVersion", Settings.getLong(db, Settings.POLICY_VERSION, 1));
        String pem = ServerIdentity.certificatePem();
        if (pem != null)
            out.put("serverCertificate", pem);
        send(resp, 200, out);
    }

    // -----------------------------------------------------------------------
    //  Authenticated endpoints
    // -----------------------------------------------------------------------

    private MachineAuth.Result requireMachine(HttpServletRequest req, HttpServletResponse resp,
                                              Connection db, byte[] body, String method) throws Exception {
        //  The agent's own clock, which every signed request already carries
        //  because the signature covers it.  Recorded so that a drift can be
        //  reported as a drift -- Kerberos refuses anything beyond five minutes
        //  and calls it an authentication failure, which sends people to look
        //  at passwords.
        recordClockOffset(db, req);

        String version = req.getHeader("X-SD-Agent-Version");
        if (version != null && compareVersions(version, MIN_AGENT_VERSION) < 0) {
            send(resp, 426, error("This agent version (" + version + ") is older than the minimum this server supports ("
                                  + MIN_AGENT_VERSION + ").  Upgrade the agent on this computer."));
            return null;
        }

        MachineAuth.Result r = MachineAuth.verify(db, method, req.getRequestURI(),
                                                  req.getHeader("X-SD-Machine"),
                                                  req.getHeader("X-SD-Timestamp"),
                                                  req.getHeader("X-SD-Nonce"),
                                                  req.getHeader("X-SD-Signature"),
                                                  body);
        if (!r.ok) {
            send(resp, 401, error(r.failure));
            return null;
        }
        if (!r.computerEnabled) {
            //  A revoked machine must be told it is revoked -- that is what makes
            //  the agent purge its cache and stop serving central users.  Silence
            //  would leave it running stale policy indefinitely.
            JSONObject out = error("This computer's access has been revoked.");
            out.put("revoked", true);
            send(resp, 403, out);
            return null;
        }
        MachineAuth.touch(db, r.computerId, clientIp(req));
        return r;
    }

    /** Report status, learn whether policy has changed. */
    private void checkin(HttpServletRequest req, HttpServletResponse resp, Connection db, byte[] body, String method) throws Exception {
        MachineAuth.Result r = requireMachine(req, resp, db, body, method);
        if (r == null)
            return;

        JSONObject in = parse(body);
        Record comp = db.fetchOne("select * from computer where computer_id = ?", r.computerId);
        if (comp != null) {
            if (in.has("osName"))
                comp.set("os_name", in.getString("osName", null));
            if (in.has("osVersion"))
                comp.set("os_version", in.getString("osVersion", null));
            if (in.has("kernelVersion"))
                comp.set("kernel_version", in.getString("kernelVersion", null));
            if (in.has("agentVersion"))
                comp.set("agent_version", in.getString("agentVersion", null));
            if (in.has("policyVersionApplied"))
                comp.set("policy_version_applied", in.getLong("policyVersionApplied", 0L));
            if (in.has("hasCachedCredentials"))
                comp.set("has_cached_credentials", in.getBoolean("hasCachedCredentials", false));

            //  Inventory (section 22).  Each field is set only when the agent
            //  sent it, so an older agent that knows nothing about inventory
            //  keeps whatever is on record rather than blanking it -- a
            //  half-upgraded fleet should not lose facts as machines check in.
            if (in.has("architecture"))
                comp.set("architecture", in.getString("architecture", null));
            if (in.has("cpuModel"))
                comp.set("cpu_model", in.getString("cpuModel", null));
            if (in.has("cpuCount"))
                comp.set("cpu_count", in.getInt("cpuCount", 0));
            if (in.has("memoryBytes"))
                comp.set("memory_bytes", in.getLong("memoryBytes", 0L));
            if (in.has("storageBytes"))
                comp.set("storage_bytes", in.getLong("storageBytes", 0L));
            if (in.has("storageFreeBytes"))
                comp.set("storage_free_bytes", in.getLong("storageFreeBytes", 0L));
            if (in.has("primaryIp"))
                comp.set("primary_ip", in.getString("primaryIp", null));
            if (in.has("packageCount"))
                comp.set("package_count", in.getInt("packageCount", 0));
            if (in.has("securityUpdates"))
                comp.set("security_updates", in.getInt("securityUpdates", 0));
            if (in.has("policyApplyError"))
                comp.set("policy_apply_error", in.getString("policyApplyError", null));

            //  The agent reports how long it has been up; the server turns that
            //  into a boot time.  Sending the duration rather than a timestamp
            //  is deliberate -- a machine whose clock is wrong would otherwise
            //  report a boot time in 2038, and the fleet view would sort by it.
            if (in.has("bootedSecondsAgo")) {
                long up = in.getLong("bootedSecondsAgo", 0L);
                if (up > 0)
                    comp.setDateTime("last_boot", new java.util.Date(System.currentTimeMillis() - up * 1000L));
            }
            comp.set("inventory_updated", null);
            comp.setDateTime("inventory_updated", new java.util.Date());
            comp.update();

            //  Which policy-named packages are installed.  The agent sends the
            //  list only when it could answer for all of them, so its absence
            //  means "no news", not "none installed" -- replacing what we know
            //  with an incomplete answer would raise a compliance alarm about
            //  software that is very likely present.
            if (in.has("policyPackages")) {
                org.kissweb.json.JSONArray pkgs = in.getJSONArray("policyPackages");
                db.execute("delete from computer_package where computer_id = ?", r.computerId);
                for (int i = 0; pkgs != null && i < pkgs.length(); i++) {
                    String name = pkgs.getString(i);
                    if (name == null || name.trim().isEmpty())
                        continue;
                    Record pr = db.newRecord("computer_package");
                    pr.set("computer_id", r.computerId);
                    pr.set("package_name", name);
                    pr.addRecord();
                }
            }
        }

        JSONObject out = new JSONObject();
        out.put("ok", true);
        out.put("policyVersion", MachineAuth.policyVersion(db));
        out.put("checkinIntervalSeconds", 300);
        send(resp, 200, out);
    }

    /**
     * Serve the agent package this computer has been offered.
     *
     * The bytes are not signed here and do not need to be: the SHA-256 the
     * agent checks them against arrived inside the signed policy document, so
     * substituting the package requires forging the organization's Ed25519
     * signature.  This endpoint therefore only has to be honest about WHICH
     * file it serves, which is why it serves the release this computer is
     * actually offered rather than any filename the caller asks for.
     *
     * A machine that has not been offered a release gets 404, not the file.
     * Serving it anyway "because it asked" would let a computer excluded from a
     * staged rollout install the release regardless, which is the whole point
     * of staging it.
     */
    private void agentPackage(HttpServletRequest req, HttpServletResponse resp, Connection db, byte[] body, String method) throws Exception {
        MachineAuth.Result r = requireMachine(req, resp, db, body, method);
        if (r == null)
            return;

        com.tuxdom.agent.AgentRollout.Offer offer =
            com.tuxdom.agent.AgentRollout.forComputer(db, r.computerId);
        if (offer.release == null) {
            send(resp, 404, error(offer.why == null ? "No agent release is available." : offer.why));
            return;
        }

        sendPackage(resp, offer.release.getString("filename"));
    }

    /**
     * Serve the package for the version this computer is running NOW.
     *
     * The agent fetches this before upgrading, so a rollback path exists on
     * disk before it is needed -- downloading it after a failed upgrade would
     * require the network at the one moment the machine may have lost it.
     *
     * It is a separate route rather than a query parameter on the one above
     * because the machine signature covers the request path: a query string
     * that this server strips before verifying turns every such request into a
     * signature mismatch, which is exactly what happened.
     *
     * There is no version parameter, so nothing is chooseable: this serves the
     * version the computer already told the server it was running.
     */
    private void agentRollbackPackage(HttpServletRequest req, HttpServletResponse resp, Connection db, byte[] body, String method) throws Exception {
        MachineAuth.Result r = requireMachine(req, resp, db, body, method);
        if (r == null)
            return;

        Record comp = db.fetchOne("select os_name, agent_version from computer where computer_id = ?",
                                  r.computerId);
        if (comp == null || comp.getString("agent_version") == null) {
            send(resp, 404, error("This computer has not reported an agent version."));
            return;
        }
        String platform = com.tuxdom.policy.SoftwareCatalog.familyOf(comp.getString("os_name"));
        Record rel = db.fetchOne("select * from agent_release where version = ? and platform = ?",
                                 comp.getString("agent_version"), platform);
        if (rel == null) {
            send(resp, 404, error("The running version has not been published, so there is "
                                + "no rollback package to serve."));
            return;
        }
        sendPackage(resp, rel.getString("filename"));
    }

    private void sendPackage(HttpServletResponse resp, String filename) throws Exception {
        java.io.File f = com.tuxdom.agent.AgentReleases.fileFor(filename);
        if (f == null || !f.isFile()) {
            send(resp, 404, error("The published release is not present on this server."));
            return;
        }

        resp.setStatus(200);
        resp.setContentType("application/octet-stream");
        resp.setContentLengthLong(f.length());
        try (java.io.InputStream in = new java.io.FileInputStream(f);
             java.io.OutputStream out = resp.getOutputStream()) {
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) > 0)
                out.write(buf, 0, n);
        }
    }

    /**
     * Record what happened to an upgrade this computer attempted.
     *
     * Section 26 step 8.  The machine least able to notice a broken agent is
     * the machine with the broken agent, so a failure that exists only in a
     * local journal is a failure nobody sees until somebody cannot log in.
     */
    private void upgradeReport(HttpServletRequest req, HttpServletResponse resp, Connection db, byte[] body, String method) throws Exception {
        MachineAuth.Result r = requireMachine(req, resp, db, body, method);
        if (r == null)
            return;

        JSONObject in = parse(body);
        String version = in.getString("version", "");
        String outcome = in.getString("outcome", "");
        String detail  = in.getString("detail", "");

        if (!(outcome.equals("SUCCEEDED") || outcome.equals("FAILED") || outcome.equals("ROLLED_BACK"))) {
            send(resp, 400, error("Unknown outcome."));
            return;
        }

        Record a = db.newRecord("agent_upgrade_attempt");
        a.set("computer_id", r.computerId);
        a.set("to_version", version);
        a.set("outcome", outcome);
        a.set("detail", detail.length() > 300 ? detail.substring(0, 300) : detail);
        a.addRecord();

        Audit.machine(db, outcome.equals("SUCCEEDED") ? Audit.AGENT_UPGRADED : Audit.AGENT_UPGRADE_FAILED,
                      r.machineId, r.computerId, clientIp(req), outcome,
                      "Agent upgrade to " + version + (detail.isEmpty() ? "" : ": " + detail));

        JSONObject out = new JSONObject();
        out.put("ok", true);
        send(resp, 200, out);
    }

    /** Deliver the signed effective policy for this computer. */
    private void policy(HttpServletRequest req, HttpServletResponse resp, Connection db, byte[] body, String method) throws Exception {
        MachineAuth.Result r = requireMachine(req, resp, db, body, method);
        if (r == null)
            return;
        JSONObject out = PolicyBuilder.buildSigned(db, r.computerId);
        out.put("ok", true);
        send(resp, 200, out);
    }

    /**
     * Note how far the caller's clock is from ours.
     *
     * Best effort: a machine that sends no timestamp, or an unparsable one, is
     * simply not recorded rather than treated as an error -- this is
     * observation, and it must never be a reason to refuse a request.
     */
    private void recordClockOffset(Connection db, HttpServletRequest req) {
        try {
            String ts = req.getHeader("X-SD-Timestamp");
            String machine = req.getHeader("X-SD-Machine");
            if (ts == null || machine == null)
                return;
            long theirs = Long.parseLong(ts.trim());
            long ours = System.currentTimeMillis() / 1000L;
            long offset = theirs - ours;
            if (offset > Integer.MAX_VALUE || offset < Integer.MIN_VALUE)
                return;
            db.execute("update computer set clock_offset_seconds = ? where machine_id = ?",
                       (int) offset, machine.trim());
        } catch (Exception ignored) {
            //  Never fatal.  See above.
        }
    }

    /**
     * This machine's Kerberos keytab.
     * <br><br>
     * A keytab is the machine's credential: whoever holds it can act as that
     * host. So it is issued only over this endpoint, which requires the
     * machine's own signature, and only for the machine that asked -- the
     * hostname comes from the authenticated computer record, never from the
     * request body, or any enrolled machine could ask for any other's identity.
     * <br><br>
     * Issuing one rotates the key, invalidating any previous keytab for that
     * host. The agent therefore asks once and keeps it, rather than fetching on
     * every check-in -- a keytab re-issued on a schedule would break the
     * machine every time it was collected but not yet installed.
     */
    private void kerberosKeytab(HttpServletRequest req, HttpServletResponse resp, Connection db, byte[] body, String method) throws Exception {
        MachineAuth.Result r = requireMachine(req, resp, db, body, method);
        if (r == null)
            return;

        String realm = com.tuxdom.auth.Kerberos.realm(db);
        if (realm == null) {
            //  Not an error: a fleet with no realm is the ordinary case, and an
            //  agent asking should be told plainly rather than shown a failure
            //  it would log every time.
            JSONObject out = new JSONObject();
            out.put("ok", true);
            out.put("configured", false);
            send(resp, 200, out);
            return;
        }

        Record c = db.fetchOne("select hostname from computer where computer_id = ?", r.computerId);
        String hostname = c == null ? null : c.getString("hostname");
        if (hostname == null || hostname.trim().isEmpty()) {
            send(resp, 409, error("This computer has no host name recorded, so it cannot be given"
                                + " a Kerberos identity."));
            return;
        }

        com.tuxdom.auth.Kerberos.Result kr =
            com.tuxdom.auth.Kerberos.makeKeytab(hostname.trim(), realm);
        if (!kr.ok) {
            send(resp, 500, error("The server could not produce a keytab for this computer."));
            return;
        }

        Audit.log(db, Audit.COMPUTER_MODIFIED, Audit.ACTOR_SYSTEM, "server",
                  "COMPUTER", hostname, r.computerId, clientIp(req), Audit.RESULT_SUCCESS,
                  "issued a Kerberos keytab; any previous keytab for this computer is now invalid");

        JSONObject out = new JSONObject();
        out.put("ok", true);
        out.put("configured", true);
        out.put("realm", realm);
        out.put("keytab", kr.output);
        send(resp, 200, out);
    }

    /**
     * Authenticate a user with a password.
     * <br><br>
     * This is the only endpoint that ever sees a password.  It is reached only
     * from the agent's root-only socket, never from the NSS path.
     */
    private void authenticate(HttpServletRequest req, HttpServletResponse resp, Connection db, byte[] body, String method) throws Exception {
        MachineAuth.Result r = requireMachine(req, resp, db, body, method);
        if (r == null)
            return;

        JSONObject in = parse(body);
        String username = in.getString("username", null);
        String password = in.getString("password", null);
        String ip = clientIp(req);

        if (username == null || password == null) {
            send(resp, 400, error("The authentication request is incomplete."));
            return;
        }

        //  Check the backoff BEFORE verifying the password.  Doing the Argon2id
        //  work first would let an attacker consume the server's CPU at will,
        //  which is its own denial of service even when every guess is wrong.
        String limitKey = RateLimiter.authKey(r.machineId, username);
        RateLimiter.Decision decision = rateLimiter.check(limitKey);
        if (!decision.allowed) {
            JSONObject out = new JSONObject();
            out.put("ok", true);
            out.put("authenticated", false);
            out.put("message", "Too many failed attempts.  Try again in "
                             + decision.retryAfterSeconds + " seconds.");
            out.put("retryAfterSeconds", decision.retryAfterSeconds);
            Audit.log(db, Audit.LOGIN_THROTTLED, Audit.ACTOR_USER, username, "USER", username,
                      r.computerId, ip, Audit.RESULT_DENIED,
                      "throttled after " + rateLimiter.failureCount(limitKey)
                      + " consecutive failures from this computer");
            send(resp, 200, out);
            return;
        }

        Record u = db.fetchOne("select * from sd_user where username = ?", username);
        boolean allowed = false;
        String reason = null;

        if (u == null) {
            reason = "No such user.";
        } else if (!Boolean.TRUE.equals(u.getBoolean("enabled"))) {
            reason = "This account is disabled.";
        } else {
            java.util.Date expires = u.getDateTime("expires");
            if (expires != null && expires.before(new java.util.Date())) {
                reason = "This account has expired.";
            } else {
                Record cred = db.fetchOne("select * from credential where user_id = ?", u.getInt("user_id"));
                if (cred == null) {
                    reason = "This account has no password set.";
                } else if (!PasswordCredential.verify(password, cred.getString("hash"))) {
                    reason = "Incorrect password.";
                } else if (!AccessRules.usersWhoMayLogIn(db, r.computerId).contains(u.getInt("user_id"))) {
                    //  The password is right and the account is fine -- this
                    //  person simply is not permitted on THIS computer.
                    //
                    //  Enforcing that here, on the live authentication path, is
                    //  what makes an access rule take effect immediately.  The
                    //  policy snapshot is also filtered, but an agent only
                    //  refetches it at its next check-in, so relying on the
                    //  snapshot alone would leave a revoked person able to sign
                    //  in for minutes after the rule changed.
                    reason = "Not authorized on this computer.";
                } else {
                    allowed = true;
                    if (PasswordCredential.needsRehash(cred.getString("hash"))) {
                        cred.set("algorithm", PasswordCredential.ALGORITHM);
                        cred.set("hash", PasswordCredential.hash(password));
                        cred.setDateTime("updated", new java.util.Date());
                        cred.update();
                    }
                    u.setDateTime("last_auth", new java.util.Date());
                    u.update();

                    //  A successful online authentication is exactly the moment
                    //  the agent builds its offline verifier, so the server can
                    //  record that this machine now holds cached credentials
                    //  without waiting for the next check-in five minutes later.
                    //
                    //  Whether a laptop can authenticate someone while it is
                    //  missing is a security-relevant fact an administrator may
                    //  be acting on right now, and stale is the wrong kind of
                    //  wrong.  If the agent's cache write fails, the flag is
                    //  optimistic -- which errs toward over-reporting rather
                    //  than under-reporting, and the agent's own check-in
                    //  corrects it either way.
                    Record comp = db.fetchOne("select * from computer where computer_id = ?", r.computerId);
                    if (comp != null && !Boolean.TRUE.equals(comp.getBoolean("has_cached_credentials"))) {
                        comp.set("has_cached_credentials", true);
                        comp.update();
                    }
                }
            }
        }

        JSONObject out = new JSONObject();
        out.put("ok", true);
        out.put("authenticated", allowed);
        if (allowed) {
            //  Someone who eventually remembers their password should not carry
            //  a penalty into their next session.
            rateLimiter.recordSuccess(limitKey);
            Audit.log(db, Audit.LOGIN_SUCCESS, Audit.ACTOR_USER, username, "USER", username,
                      r.computerId, ip, Audit.RESULT_SUCCESS, null);
        } else {
            rateLimiter.recordFailure(limitKey);
            //  The agent is told only that authentication failed.  The specific
            //  reason goes to the audit log, where an administrator can see it,
            //  and not to the login screen, where it would tell an attacker
            //  whether a username exists.
            out.put("message", "Authentication failed.");
            //  A refusal because of policy is a different event from a wrong
            //  password, and an administrator reading the audit log needs to be
            //  able to tell them apart.
            boolean denied = "Not authorized on this computer.".equals(reason);
            Audit.log(db, denied ? Audit.LOGIN_DENIED : Audit.LOGIN_FAILED,
                      Audit.ACTOR_USER, username, "USER", username,
                      r.computerId, ip, denied ? Audit.RESULT_DENIED : Audit.RESULT_FAILURE, reason);
        }
        send(resp, 200, out);
    }

    /** Decide whether a user may log in, without a password.  Backs pam_sm_acct_mgmt. */
    private void authorize(HttpServletRequest req, HttpServletResponse resp, Connection db, byte[] body, String method) throws Exception {
        MachineAuth.Result r = requireMachine(req, resp, db, body, method);
        if (r == null)
            return;

        JSONObject in = parse(body);
        String username = in.getString("username", null);
        if (username == null) {
            send(resp, 400, error("The authorization request is incomplete."));
            return;
        }

        Record u = db.fetchOne("select * from sd_user where username = ? and enabled = true"
                               + " and (expires is null or expires > CURRENT_TIMESTAMP)", username);

        //  This is the account-management stage: authentication proved who the
        //  person is, this decides whether they may use this particular
        //  computer.  Keeping the two separate is what lets an administrator
        //  allow Accounting onto Accounting machines and deny them elsewhere
        //  without touching anyone's password.
        boolean allowed = u != null
                       && AccessRules.usersWhoMayLogIn(db, r.computerId).contains(u.getInt("user_id"));

        JSONObject out = new JSONObject();
        out.put("ok", true);
        out.put("allowed", allowed);
        if (!allowed) {
            Audit.log(db, Audit.LOGIN_DENIED, Audit.ACTOR_USER, username, "USER", username,
                      r.computerId, clientIp(req), Audit.RESULT_DENIED, "Not authorized on this computer.");
        }
        send(resp, 200, out);
    }

    /** Accept a batch of audit events the agent queued while it could not reach the server. */
    private void audit(HttpServletRequest req, HttpServletResponse resp, Connection db, byte[] body, String method) throws Exception {
        MachineAuth.Result r = requireMachine(req, resp, db, body, method);
        if (r == null)
            return;

        JSONObject in = parse(body);
        org.kissweb.json.JSONArray events = in.getJSONArray("events");
        int accepted = 0;
        if (events != null) {
            for (int i = 0; i < events.length(); i++) {
                JSONObject e = events.getJSONObject(i);
                Audit.log(db, e.getString("eventType", Audit.AGENT_ERROR),
                          Audit.ACTOR_MACHINE, r.machineId,
                          e.getString("targetType", null), e.getString("targetId", null),
                          r.computerId, clientIp(req),
                          e.getString("result", Audit.RESULT_SUCCESS),
                          e.getString("detail", null));
                accepted++;
            }
        }

        JSONObject out = new JSONObject();
        out.put("ok", true);
        out.put("accepted", accepted);
        send(resp, 200, out);
    }

    /** Deregister this computer at its own request. */
    private void leave(HttpServletRequest req, HttpServletResponse resp, Connection db, byte[] body, String method) throws Exception {
        MachineAuth.Result r = requireMachine(req, resp, db, body, method);
        if (r == null)
            return;

        db.execute("update machine_credential set revoked = CURRENT_TIMESTAMP"
                   + " where computer_id = ? and revoked is null", r.computerId);
        Record comp = db.fetchOne("select * from computer where computer_id = ?", r.computerId);
        if (comp != null) {
            comp.set("enabled", false);
            comp.set("has_cached_credentials", false);
            comp.update();
        }
        Audit.machine(db, Audit.COMPUTER_LEFT, r.machineId, r.computerId, clientIp(req),
                      Audit.RESULT_SUCCESS, "Computer left the organization.");

        JSONObject out = new JSONObject();
        out.put("ok", true);
        send(resp, 200, out);
    }

    // -----------------------------------------------------------------------
    //  Plumbing
    // -----------------------------------------------------------------------

    /**
     * Read the whole body, refusing anything oversized.
     *
     * @return the bytes, or null when the body exceeds the limit
     */
    private byte[] readBody(HttpServletRequest req) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (InputStream in = req.getInputStream()) {
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) {
                if (out.size() + n > MAX_BODY)
                    return null;
                out.write(buf, 0, n);
            }
        }
        return out.toByteArray();
    }

    private JSONObject parse(byte[] body) {
        if (body == null || body.length == 0)
            return new JSONObject();
        try {
            return new JSONObject(new String(body, StandardCharsets.UTF_8));
        } catch (Exception e) {
            return new JSONObject();
        }
    }

    private JSONObject error(String message) {
        JSONObject o = new JSONObject();
        o.put("ok", false);
        o.put("message", message);
        return o;
    }

    private void send(HttpServletResponse resp, int status, JSONObject body) {
        try {
            resp.setStatus(status);
            resp.setContentType("application/json");
            resp.setCharacterEncoding("UTF-8");
            resp.getWriter().write(body.toString());
        } catch (Exception e) {
            logger.error("could not write response: " + e.getMessage(), e);
        }
    }

    private String clientIp(HttpServletRequest req) {
        String fwd = req.getHeader("X-Forwarded-For");
        if (fwd != null && !fwd.isBlank()) {
            int comma = fwd.indexOf(',');
            return (comma < 0 ? fwd : fwd.substring(0, comma)).trim();
        }
        return req.getRemoteAddr();
    }

    /**
     * Compare dotted version strings numerically.
     *
     * @return negative when a is older, zero when equal, positive when newer
     */
    private static int compareVersions(String a, String b) {
        String[] pa = a.trim().split("\\.");
        String[] pb = b.trim().split("\\.");
        int n = Math.max(pa.length, pb.length);
        for (int i = 0; i < n; i++) {
            int va = i < pa.length ? parseIntSafe(pa[i]) : 0;
            int vb = i < pb.length ? parseIntSafe(pb[i]) : 0;
            if (va != vb)
                return va - vb;
        }
        return 0;
    }

    private static int parseIntSafe(String s) {
        try {
            return Integer.parseInt(s.replaceAll("[^0-9].*$", ""));
        } catch (Exception e) {
            return 0;
        }
    }
}
