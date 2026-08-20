package com.tuxdom.policy;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import com.tuxdom.Config;
import com.tuxdom.Settings;
import com.tuxdom.auth.Ed25519;
import com.tuxdom.auth.SshKeys;
import org.kissweb.json.JSONArray;
import org.kissweb.json.JSONObject;
import org.kissweb.database.Connection;
import org.kissweb.database.Record;
import org.kissweb.restServer.MainServlet;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.util.Base64;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Builds the effective policy for one computer.
 * <br><br>
 * The server computes the whole answer.  An agent never evaluates access rules,
 * never merges group memberships, and never resolves inheritance -- it receives
 * the finished set of users and groups that apply to it and does as it is told.
 * <br><br>
 * That has three consequences worth stating.  Every authorization decision is
 * made in one place and is therefore auditable.  The client stays small enough
 * to be reviewed line by line, which matters because it runs inside every
 * setuid process on the machine.  And offline behavior is correct by
 * construction, because the offline path reads exactly the same document the
 * online path does.
 * <br><br>
 * The cost is that the document is proportional to the number of users
 * authorized on a machine.  That is the right trade for the organization sizes
 * this product targets and the wrong one at tens of thousands of users, where a
 * delta protocol would be needed.  See IMPLEMENTATION-PLAN.md section 5.3.
 * <br><br>
 * Authorization itself lives in {@link AccessRules}; this class turns its answer
 * into the document an agent consumes.  Sudo grants are evaluated here too, but
 * the agent does not act on them until Phase 5 -- the synthetic group is
 * populated so the wiring is exercised end to end before anything depends on it.
 */
public class PolicyBuilder {

    private static final Logger logger = LogManager.getLogger(PolicyBuilder.class);

    /**
     * Name of the synthetic group whose membership grants sudo.  The client
     * package ships a static sudoers drop-in referencing this group, so
     * granting sudo never rewrites a file on the managed computer.  See
     * IMPLEMENTATION-PLAN.md section 7.
     */
    public static final String SUDO_GROUP = "tuxdom-sudo";

    private PolicyBuilder() {
    }

    /**
     * Build the signed effective policy for a computer.
     *
     * @param db         the database connection
     * @param computerId the computer
     * @return the policy document, including its signature
     * @throws Exception on database or signing error
     */
    public static JSONObject build(Connection db, Integer computerId) throws Exception {
        JSONObject out = new JSONObject();

        long version = Settings.getLong(db, Settings.POLICY_VERSION, 1);
        out.put("policyVersion", version);
        out.put("generatedAt", java.time.Instant.now().toString());
        out.put("uidBase", Settings.getLong(db, Settings.POSIX_UID_BASE, 0));
        out.put("offlineCacheDays", Settings.getLong(db, Settings.OFFLINE_CACHE_DAYS, 14));

        Record org = db.fetchOne("select name from organization order by organization_id");
        out.put("organization", org == null ? "" : org.getString("name"));

        //  Kerberos, when the organization runs a realm.
        //
        //  This travels in the signed policy document rather than being
        //  configured on each machine, because a krb5.conf copied between
        //  machines and since drifted is the single most common way a working
        //  realm stops working.  Here there is one source, it is signed, and a
        //  machine that has not fetched policy simply has no Kerberos rather
        //  than a stale idea of it.
        String realm = com.tuxdom.auth.Kerberos.realm(db);
        if (realm != null) {
            JSONObject krb = new JSONObject();
            krb.put("realm", realm);
            krb.put("kdc", com.tuxdom.auth.Kerberos.kdcHost(db));

            //  Kerberos resolves host NAMES, and this fleet may have no DNS.
            //  The server already knows every machine's name and the address it
            //  last checked in from, so it publishes them and the agent keeps a
            //  managed block in /etc/hosts.  That turns "you must run DNS
            //  before you can run Kerberos" into something the product does.
            //
            //  Only enabled computers with both a name and an address: a stale
            //  row would otherwise pin a name to an address nothing answers on,
            //  which is worse than not resolving at all.
            JSONArray hosts = new JSONArray();
            for (Record h : db.fetchAll("select hostname, last_ip from computer"
                                      + " where enabled = true and hostname is not null"
                                      + "   and last_ip is not null order by hostname")) {
                JSONObject jh = new JSONObject();
                jh.put("name", h.getString("hostname"));
                jh.put("ip", h.getString("last_ip"));
                hosts.put(jh);
            }
            //  The KDC itself, which is this server and may not be a computer
            //  row at all.
            String kdcHost = com.tuxdom.auth.Kerberos.kdcHost(db);
            String kdcIp = Settings.get(db, "server_address");
            if (kdcHost != null && kdcIp != null && !kdcIp.trim().isEmpty()) {
                JSONObject jh = new JSONObject();
                jh.put("name", kdcHost);
                jh.put("ip", kdcIp.trim());
                hosts.put(jh);
            }
            krb.put("hosts", hosts);
            out.put("kerberos", krb);
        }

        //  Shared directories: what this computer offers, and what it mounts.
        //
        //  Both are per-computer and resolved here, so the agent applies
        //  answers rather than working anything out.  A machine that offers
        //  nothing and mounts nothing gets neither key and does not touch NFS
        //  at all.
        {
            JSONArray exports = new JSONArray();
            for (Record f : db.fetchAll("select * from file_share"
                                      + " where computer_id = ? and enabled = true order by name",
                                        computerId)) {
                JSONObject je = new JSONObject();
                int shareId = f.getInt("file_share_id");
                je.put("name", f.getString("name"));
                je.put("path", f.getString("local_path"));
                je.put("security", f.getString("security"));

                //  The machines allowed to reach it -- by address, never "*".
                //  A share nobody mounts is exported to nobody, so an
                //  accidental share grants nothing until somebody is given it.
                JSONArray clients = new JSONArray();
                for (Record m : db.fetchAll("select distinct c.last_ip from file_share_mount m"
                                          + "   join computer c on c.computer_id = m.computer_id"
                                          + "  where m.file_share_id = ? and m.enabled = true"
                                          + "    and c.enabled = true and c.last_ip is not null",
                                            shareId)) {
                    clients.put(m.getString("last_ip"));
                }
                je.put("clients", clients);

                //  The ACL entries, already turned into what setfacl needs.
                //  NONE is emitted as an explicit empty permission so that
                //  "everyone may read, except this contractor" survives.
                JSONArray acl = new JSONArray();
                for (Record p2 : db.fetchAll("select * from file_share_permission"
                                           + " where file_share_id = ?", shareId)) {
                    String type = p2.getString("subject_type");
                    String access = p2.getString("access");
                    String perm = "WRITE".equals(access) ? "rwx"
                                : "READ".equals(access)  ? "r-x" : "---";
                    JSONObject ja = new JSONObject();
                    if ("EVERYONE".equals(type)) {
                        ja.put("kind", "other");
                        ja.put("name", "");
                    } else if ("USER".equals(type)) {
                        //  The NUMERIC uid, not the name.
                        //
                        //  setfacl resolves a name through NSS on the machine
                        //  running it, and the people named in a share's
                        //  permissions need not be permitted to log in to the
                        //  computer that offers it -- so their names do not
                        //  resolve there and every setfacl fails, which meant
                        //  the share was silently not exported at all.
                        //  A uid is the same number on every machine here,
                        //  which is exactly what central allocation bought.
                        Record u = db.fetchOne("select posix_uid from sd_user where user_id = ?",
                                               p2.getInt("subject_id"));
                        if (u == null)
                            continue;
                        ja.put("kind", "user");
                        ja.put("name", String.valueOf(u.getLong("posix_uid")));
                    } else {
                        Record g = db.fetchOne("select posix_gid from sd_group where group_id = ?",
                                               p2.getInt("subject_id"));
                        if (g == null)
                            continue;
                        ja.put("kind", "group");
                        ja.put("name", String.valueOf(g.getLong("posix_gid")));
                    }
                    ja.put("perm", perm);
                    acl.put(ja);
                }
                je.put("acl", acl);
                exports.put(je);
            }
            if (exports.length() > 0)
                out.put("shareExports", exports);

            JSONArray mounts = new JSONArray();
            for (Record m : db.fetchAll("select m.*, f.name as share_name, f.local_path,"
                                      + "       f.security, c.hostname as server_host"
                                      + "  from file_share_mount m"
                                      + "  join file_share f on f.file_share_id = m.file_share_id"
                                      + "  join computer c on c.computer_id = f.computer_id"
                                      + " where m.computer_id = ? and m.enabled = true"
                                      + "   and f.enabled = true and c.enabled = true"
                                      + " order by m.mount_point", computerId)) {
                JSONObject jm = new JSONObject();
                jm.put("server", m.getString("server_host"));
                jm.put("export", m.getString("local_path"));
                jm.put("name", m.getString("share_name"));
                jm.put("at", m.getString("mount_point"));
                jm.put("readOnly", Boolean.TRUE.equals(m.getBoolean("read_only")));
                jm.put("security", m.getString("security"));
                mounts.put(jm);
            }
            if (mounts.length() > 0)
                out.put("shareMounts", mounts);
        }

        //  Section 43: the agent receives a normalized effective policy rather
        //  than reconstructing inheritance itself.  The server has already
        //  resolved every setting; the agent applies what it is told, which is
        //  the same division of labour as access rules.
        //  ONLY SETTINGS SOMEBODY ACTUALLY DECIDED.
        //
        //  The catalogue has a default for every setting so the console can show
        //  a complete Effective Policy view, but a default is what applies when
        //  nobody has said anything -- it is not an instruction.  Sending
        //  defaults would mean that merely installing the agent rewrites sshd's
        //  configuration on every machine in the organization, whether or not an
        //  administrator ever created a policy.  That is how a management agent
        //  becomes the thing people uninstall.
        //
        //  Found the hard way: with no policy at all, an agent applied the
        //  catalogue default for sshRootLogin and switched root SSH off.
        JSONObject settings = new JSONObject();
        for (EffectivePolicy.Resolved r : EffectivePolicy.forComputer(db, computerId).values()) {
            if (!"DEFAULT".equals(r.level))
                settings.put(r.key, r.value);
        }
        out.put("settings", settings);

        //  Software, with every distribution's name for it rather than the one
        //  this server believes the computer needs.
        //
        //  The server records an operating system at enrollment, and it would be
        //  natural to resolve the package name from that.  But that record is a
        //  claim made once, and a machine that has since been reinstalled -- or
        //  reported something this server parsed wrongly -- would be sent a
        //  package name its package manager has never heard of, and the failure
        //  would look like "the policy does not work" rather than "the server is
        //  wrong about what this machine is".  The agent knows which package
        //  manager it actually has, with certainty, so it is the one that
        //  chooses.  Two extra strings per entry is a small price for removing a
        //  whole class of wrong-fleet-half bugs.
        JSONObject software   = new JSONObject();
        JSONArray  required   = new JSONArray();
        JSONArray  prohibited = new JSONArray();
        for (EffectivePolicy.Resolved r : EffectivePolicy.softwareFor(db, computerId).values()) {
            JSONObject o = new JSONObject();
            o.put("name",   r.key);
            o.put("fedora", SoftwareCatalog.resolve(r.key, SoftwareCatalog.FEDORA));
            o.put("debian", SoftwareCatalog.resolve(r.key, SoftwareCatalog.DEBIAN));
            if ("PROHIBITED".equals(r.value))
                prohibited.put(o);
            else
                required.put(o);
        }
        software.put("required",   required);
        software.put("prohibited", prohibited);
        out.put("software", software);

        //  The agent release this computer should be offered, if any.
        //
        //  The SHA-256 travels inside this document, which is signed with the
        //  organization's Ed25519 key and verified by the agent before anything
        //  in it is read.  So the package's authenticity rests on the signature
        //  the agent already checks, rather than on a second key that would have
        //  to be distributed, protected, and rotated to re-establish a guarantee
        //  this one already gives.  An attacker who could substitute the package
        //  would have to forge this signature, which is the same barrier that
        //  protects every user account and access rule in the document.
        com.tuxdom.agent.AgentRollout.Offer offer =
            com.tuxdom.agent.AgentRollout.forComputer(db, computerId);
        if (offer.release != null) {
            JSONObject upd = new JSONObject();
            upd.put("version",  offer.release.getString("version"));
            upd.put("sha256",   offer.release.getString("sha256"));
            upd.put("filename", offer.release.getString("filename"));
            upd.put("sizeBytes", offer.release.getLong("size_bytes"));
            upd.put("mode",     offer.mode);
            upd.put("minimumSupported", com.tuxdom.agent.AgentVersions.MINIMUM_SUPPORTED);
            out.put("agentUpdate", upd);
        }

        JSONArray users  = new JSONArray();
        JSONArray groups = new JSONArray();

        List<Record> userRecs = authorizedUsers(db, computerId);
        Set<Long> gidsSeen = new HashSet<>();

        for (Record u : userRecs) {
            Integer userId = u.getInt("user_id");
            String  name   = u.getString("username");

            JSONObject ju = new JSONObject();
            ju.put("name",  name);
            ju.put("uid",   u.getLong("posix_uid"));
            ju.put("gid",   u.getLong("posix_gid"));
            ju.put("gecos", u.getString("display_name"));
            String home = u.getString("home_dir");
            ju.put("home",  home == null || home.isBlank() ? "/home/" + name : home);
            ju.put("shell", u.getString("login_shell"));
            //  Only enabled users are sent at all, so this is always true today.
            //  It is present because the agent's offline cache needs an explicit
            //  disabled marker when a refresh removes a user it already knows.
            ju.put("enabled",  true);
            ju.put("canLogin", true);
            ju.put("canSudo",  canSudo(db, userId, computerId));

            //  Section 9.1: the agent makes authorized public keys available to
            //  sshd, so nobody copies authorized_keys between machines.  The
            //  keys travel only to computers this person may actually reach
            //  over SSH -- sending everybody's keys everywhere would turn a
            //  policy snapshot into a directory of who could try which server.
            boolean maySsh = AccessRules.usersWhoMaySsh(db, computerId).contains(userId);
            ju.put("canSsh", maySsh);
            JSONArray keys = new JSONArray();
            if (maySsh) {
                for (String line : SshKeys.authorizedKeysFor(db, userId))
                    keys.put(line);
            }
            ju.put("sshKeys", keys);

            JSONArray memberOf = new JSONArray();
            memberOf.put(name);        // user private group
            for (Record g : db.fetchAll("select g.name from sd_group g"
                                        + " join user_group ug on ug.group_id = g.group_id"
                                        + " where ug.user_id = ? and g.enabled = true and g.is_private = false"
                                        + " order by g.name", userId)) {
                memberOf.put(g.getString("name"));
            }
            if (ju.getBoolean("canSudo"))
                memberOf.put(SUDO_GROUP);
            ju.put("groups", memberOf);

            users.put(ju);

            //  Each user's private group travels with the user.
            long gid = u.getLong("posix_gid");
            if (gidsSeen.add(gid)) {
                JSONObject jg = new JSONObject();
                jg.put("name", name);
                jg.put("gid",  gid);
                jg.put("members", new JSONArray());
                groups.put(jg);
            }
        }

        //  Shared groups, restricted to members this computer already knows about.
        Set<String> knownUsers = new HashSet<>();
        for (Record u : userRecs)
            knownUsers.add(u.getString("username"));

        for (Record g : db.fetchAll("select group_id, name, posix_gid from sd_group"
                                    + " where enabled = true and is_private = false order by name")) {
            JSONArray members = new JSONArray();
            for (Record m : db.fetchAll("select u.username from sd_user u"
                                        + " join user_group ug on ug.user_id = u.user_id"
                                        + " where ug.group_id = ? and u.enabled = true"
                                        + " order by u.username", g.getInt("group_id"))) {
                String mn = m.getString("username");
                if (knownUsers.contains(mn))
                    members.put(mn);
            }
            JSONObject jg = new JSONObject();
            jg.put("name", g.getString("name"));
            jg.put("gid",  g.getLong("posix_gid"));
            jg.put("members", members);
            groups.put(jg);
        }

        //  The sudo group is synthetic: it exists only in policy, never in the
        //  database, and its gid is drawn from the reserved slot immediately
        //  below the group base so it can never collide with an allocated gid.
        JSONArray sudoMembers = new JSONArray();
        for (int i = 0; i < users.length(); i++) {
            JSONObject ju = users.getJSONObject(i);
            if (ju.getBoolean("canSudo"))
                sudoMembers.put(ju.getString("name"));
        }
        JSONObject sudoGroup = new JSONObject();
        sudoGroup.put("name", SUDO_GROUP);
        sudoGroup.put("gid",  Settings.getLong(db, Settings.POSIX_GID_BASE, 0) - 1);
        sudoGroup.put("members", sudoMembers);
        groups.put(sudoGroup);

        out.put("users",  users);
        out.put("groups", groups);

        return out;
    }

    /**
     * Build the signed envelope an agent actually receives.
     * <br><br>
     * The policy document is serialized once, and <i>those exact bytes</i> are
     * both signed and transmitted, base64-encoded:
     * <pre>
     *     { "policy": "&lt;base64 of the signed bytes&gt;", "signature": "&lt;base64&gt;" }
     * </pre>
     * Signing the encoded bytes rather than the parsed object removes any need
     * for canonical JSON ordering -- there is no re-serialization step on
     * either side that could produce different bytes than were signed.  It also
     * lets the agent verify <i>before</i> parsing, which is the correct order
     * for input it does not yet trust.
     *
     * @param db         the database connection
     * @param computerId the computer
     * @return the envelope
     * @throws Exception on database or signing error
     */
    public static JSONObject buildSigned(Connection db, Integer computerId) throws Exception {
        JSONObject policy = build(db, computerId);
        byte[] bytes = policy.toString().getBytes(StandardCharsets.UTF_8);

        JSONObject env = new JSONObject();
        env.put("policy", Base64.getEncoder().encodeToString(bytes));
        env.put("signature", Base64.getEncoder().encodeToString(Ed25519.sign(signingKey(), bytes)));
        env.put("policyVersion", policy.getLong("policyVersion"));
        return env;
    }

    /**
     * The users authorized to log into a computer.
     * <br><br>
     * Phase 0: every enabled, unexpired user.  Phase 3 replaces the body of
     * this method with access-rule evaluation, where an explicit DENY beats an
     * allow.  Nothing outside this method depends on how the answer is reached.
     *
     * @param db         the database connection
     * @param computerId the computer
     * @return the authorized users
     * @throws Exception on database error
     */
    private static List<Record> authorizedUsers(Connection db, Integer computerId) throws Exception {
        Set<Integer> permitted = AccessRules.usersWhoMayLogIn(db, computerId);
        List<Record> out = new ArrayList<>();
        for (Record u : db.fetchAll("select * from sd_user"
                                    + " where enabled = true"
                                    + "   and (expires is null or expires > CURRENT_TIMESTAMP)"
                                    + " order by username")) {
            if (permitted.contains(u.getInt("user_id")))
                out.add(u);
        }
        return out;
    }

    /**
     * Whether a user may use sudo on a computer.
     * <br><br>
     * Evaluated independently of login: a SUDO rule grants sudo and says nothing
     * about whether the person may sign in, so the two can never quietly imply
     * each other.
     *
     * @param db         the database connection
     * @param userId     the user
     * @param computerId the computer
     * @return true when sudo is granted
     * @throws Exception on database error
     */
    private static boolean canSudo(Connection db, Integer userId, Integer computerId) throws Exception {
        return AccessRules.usersWhoMaySudo(db, computerId).contains(userId);
    }

    // -----------------------------------------------------------------------
    //  Signing
    // -----------------------------------------------------------------------

    /**
     * The Ed25519 public key that agents use to verify policy, base64.
     * <br><br>
     * Handed to each agent during enrollment and pinned there.
     *
     * @return the raw 32-byte public key, base64
     * @throws Exception on key error
     */
    public static String publicKeyBase64() throws Exception {
        return Base64.getEncoder().encodeToString(Ed25519.rawFromPublicKey(keyPair().getPublic()));
    }

    private static KeyPair cachedPair;

    private static PrivateKey signingKey() throws Exception {
        return keyPair().getPrivate();
    }

    /**
     * Load the policy signing key, generating it on first use.
     * <br><br>
     * Both halves are stored.  The JDK exposes no way to derive an Ed25519
     * public key from its private seed, so keeping only the seed would make the
     * public key unrecoverable and force every computer to re-enroll after a
     * server restart.
     * <br><br>
     * The file is created 0600.  It signs authorization decisions for every
     * managed computer, so it is treated exactly like the TLS private key:
     * never logged, never transmitted, and included in backups only as part of
     * the whole encrypted server backup.
     *
     * @return the key pair
     * @throws Exception on key generation or file error
     */
    private static synchronized KeyPair keyPair() throws Exception {
        if (cachedPair != null)
            return cachedPair;

        Path path = keyPath();
        if (path.toFile().exists()) {
            String text = new String(Files.readAllBytes(path), StandardCharsets.UTF_8);
            String priv = null, pub = null;
            for (String line : text.split("\n")) {
                line = line.trim();
                if (line.startsWith("private="))
                    priv = line.substring(8).trim();
                else if (line.startsWith("public="))
                    pub = line.substring(7).trim();
            }
            if (priv == null || pub == null)
                throw new Exception("The policy signing key file " + path + " is malformed.  "
                                    + "Restore it from backup; deleting it invalidates every enrolled computer.");
            Base64.Decoder dec = Base64.getDecoder();
            cachedPair = new KeyPair(Ed25519.publicKeyFromRaw(dec.decode(pub)),
                                     Ed25519.privateKeyFromRaw(dec.decode(priv)));
            //  Repair the permissions on a key file written by an earlier
            //  version, which created it with the umask and tightened it
            //  afterwards.  Those servers are already running with a
            //  world-readable signing key and will not rewrite the file.
            restrictToOwner(path);
            return cachedPair;
        }

        KeyPair kp = Ed25519.generate();
        Base64.Encoder enc = Base64.getEncoder();
        String body = "# tuxdom policy signing key -- do not edit, do not share\n"
                    + "private=" + enc.encodeToString(seedOf(kp)) + "\n"
                    + "public="  + enc.encodeToString(Ed25519.rawFromPublicKey(kp.getPublic())) + "\n";
        writeSecret(path, body);
        cachedPair = kp;
        return cachedPair;
    }

    /**
     * Write a secret so that it is never briefly readable and never half written.
     * <br><br>
     * Two hazards, both particular to this file. It signs every authorization
     * decision, and a corrupt copy of it forces every enrolled computer to
     * re-enroll.
     * <br><br>
     * {@code Files.write} creates a file with the process umask -- usually 0644 --
     * so tightening the permissions afterwards leaves a window in which the
     * private key is world readable. The permissions go on at creation instead.
     * <br><br>
     * A write in place is also not atomic: an interruption partway through leaves
     * a truncated file, which the loader correctly rejects as malformed. That is a
     * restore-from-backup state arrived at by an ordinary crash or a full disk.
     * The content goes to a temporary file in the same directory and is renamed
     * over the target, which is atomic.
     *
     * @param path where the secret belongs
     * @param body its content
     * @throws Exception if it cannot be written
     */
    private static void writeSecret(Path path, String body) throws Exception {
        Set<PosixFilePermission> owner = new HashSet<>();
        owner.add(PosixFilePermission.OWNER_READ);
        owner.add(PosixFilePermission.OWNER_WRITE);

        Path dir = path.toAbsolutePath().getParent();
        Path tmp = Files.createTempFile(dir, ".policy-signing", ".tmp",
                                        PosixFilePermissions.asFileAttribute(owner));
        try {
            Files.write(tmp, body.getBytes(StandardCharsets.UTF_8));
            Files.move(tmp, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (Exception e) {
            Files.deleteIfExists(tmp);
            throw e;
        }
    }

    private static Path keyPath() {
        String name = Config.get(Config.POLICY_SIGNING_KEY, "policy-signing.key");
        Path path = Paths.get(name);
        if (!path.isAbsolute()) {
            String appPath = MainServlet.getApplicationPath();
            if (appPath != null && !appPath.isBlank())
                path = Paths.get(appPath, name);
        }
        return path;
    }

    private static void restrictToOwner(Path path) {
        try {
            Set<PosixFilePermission> perms = new HashSet<>();
            perms.add(PosixFilePermission.OWNER_READ);
            perms.add(PosixFilePermission.OWNER_WRITE);
            Files.setPosixFilePermissions(path, perms);
        } catch (Exception e) {
            logger.error("could not restrict permissions on " + path + ": " + e.getMessage(), e);
        }
    }

    /**
     * Extract the 32-byte seed from a JDK Ed25519 private key's PKCS#8 encoding.
     * The seed is the final 32 bytes of the DER structure.
     */
    private static byte[] seedOf(KeyPair kp) throws Exception {
        byte[] enc = kp.getPrivate().getEncoded();
        if (enc.length < Ed25519.RAW_KEY_LEN)
            throw new Exception("Unexpected Ed25519 private key encoding.");
        byte[] seed = new byte[Ed25519.RAW_KEY_LEN];
        System.arraycopy(enc, enc.length - Ed25519.RAW_KEY_LEN, seed, 0, Ed25519.RAW_KEY_LEN);
        return seed;
    }
}
