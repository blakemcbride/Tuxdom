package com.tuxdom.auth;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.kissweb.database.Connection;
import org.kissweb.database.Record;

import java.io.ByteArrayOutputStream;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;

/**
 * The organization's Kerberos realm, run by the product rather than by hand.
 * <br><br>
 * <b>Why this exists at all.</b> Kerberos is the right mechanism for
 * authenticating one person to many services without a password crossing the
 * network, and it is also the mechanism with the worst reputation for setup.
 * Almost all of that reputation comes from doing it by hand: a realm somebody
 * created two years ago, a {@code krb5.conf} copied between machines and since
 * drifted, principals that do not match the accounts they belong to, and a
 * master key nobody can find.
 * <br><br>
 * None of that is inherent. Every one of those problems is an administration
 * problem, and this product already administers users, machines and
 * configuration centrally. So the bet this class makes is narrow and testable:
 * <b>if the realm can be created, populated and distributed without a person
 * typing a Kerberos command anywhere, then Kerberos costs an organization
 * nothing it is not already paying.</b>
 * <br><br>
 * <b>Privilege.</b> The web application runs unprivileged, and its unit sets
 * {@code NoNewPrivileges=yes} -- so it cannot sudo, and should not be able to.
 * Everything here therefore writes a request to a unix socket that systemd owns
 * ({@code tuxdom-kerberosd.socket}), which starts one short-lived root
 * process per request. A flaw in this class can ask that helper to do one of
 * five things and cannot ask the machine to do anything else; the root code
 * never appears in this process's tree at all.
 * <br><br>
 * The helper validates every argument again on its side, because a socket
 * constrains who may ask and not what they may ask for.
 * <br><br>
 * <b>Passwords never appear in a command line.</b> Anything in {@code argv} is
 * readable by every user on the machine through {@code ps}, so a password
 * handed to a Kerberos tool as an argument would be readable by exactly the
 * people it protects. They travel on the socket instead.
 */
public class Kerberos {

    private static final Logger logger = LogManager.getLogger(Kerberos.class);

    /**
     * Where the privileged helper listens.
     * <br><br>
     * A socket rather than a program this process runs, because the server unit
     * sets {@code NoNewPrivileges=yes} -- correctly -- which forbids setuid and
     * therefore sudo. Relaxing that to run one helper would trade a fleet-wide
     * protection for a convenience; talking to a socket keeps the root code out
     * of this process's tree entirely, and systemd owns the boundary.
     */
    private static final String SOCKET = "/run/tuxdom-kerberos/socket";

    /** Settings key holding the realm name, once there is one. */
    public static final String REALM_SETTING = "kerberos_realm";

    /** Settings key holding the host clients should reach the KDC at. */
    public static final String KDC_SETTING = "kerberos_kdc_host";

    private Kerberos() {
    }

    /** What ran, and what it said. */
    public static class Result {
        /** True when the helper exited zero. */
        public final boolean ok;
        /** Everything it wrote to standard output. */
        public final String output;
        /** Everything it wrote to standard error. */
        public final String error;

        Result(boolean ok, String output, String error) {
            this.ok = ok;
            this.output = output;
            this.error = error;
        }
    }

    /**
     * The realm this server runs, or null when none has been created.
     *
     * @param db the database connection
     * @return the realm name, or null
     * @throws Exception on database error
     */
    public static String realm(Connection db) throws Exception {
        String r = com.tuxdom.Settings.get(db, REALM_SETTING);
        return r == null || r.trim().isEmpty() ? null : r.trim();
    }

    /**
     * The host name clients should use to reach the KDC.
     *
     * @param db the database connection
     * @return the host, or null
     * @throws Exception on database error
     */
    public static String kdcHost(Connection db) throws Exception {
        String r = com.tuxdom.Settings.get(db, KDC_SETTING);
        return r == null || r.trim().isEmpty() ? null : r.trim();
    }

    /**
     * Is a realm configured and running here?
     *
     * @return the helper's status lines
     */
    public static Result status() {
        return run(null, "status");
    }

    /**
     * Create the realm.
     * <br><br>
     * Idempotent in the helper: an existing database is left untouched, because
     * the one genuinely unrecoverable thing this product could do is destroy a
     * Kerberos database that every machine depends on.
     *
     * @param realm   the realm name, conventionally the upper-cased DNS domain
     * @param kdcHost the name clients will reach this server by
     * @return what happened
     */
    public static Result createRealm(String realm, String kdcHost) {
        return run(null, "create-realm", realm, kdcHost);
    }

    /**
     * Create or update a person's principal so that their central password is
     * the password Kerberos knows.
     * <br><br>
     * <b>This is the join that makes the whole thing tolerable.</b> The classic
     * Kerberos failure is two password stores drifting apart until nobody can
     * say which is authoritative. Here there is one: this server owns the
     * password, and writes it to the KDC in the same operation that sets it.
     * There is no synchronisation job to fail, because there is nothing to
     * synchronise.
     *
     * @param username the login name
     * @param realm    the realm
     * @param password the password just set
     * @return what happened
     */
    public static Result setUserPassword(String username, String realm, String password) {
        return run(password, "set-user", username + "@" + realm);
    }

    /**
     * Stop a person's principal issuing tickets, or let it again.
     * <br><br>
     * <b>Why this exists.</b> Disabling an account used to stop console and
     * agent authentication and leave the Kerberos principal live -- so somebody
     * who had left the organization went on holding a working credential for
     * every Kerberos service, until a person noticed. The whole leaver story
     * depends on one action being enough.
     * <br><br>
     * Locked, not deleted: deleting would lose the association, and re-enabling
     * somebody would silently create a different account with the same name.
     * <br><br>
     * <b>Existing tickets keep working until they expire.</b> That is inherent
     * to Kerberos -- a ticket is a signed statement the KDC is no longer
     * consulted about -- so disabling is effective within the ticket lifetime
     * rather than instantly. Ten hours by default, which is the argument for
     * keeping that lifetime short rather than for pretending otherwise.
     *
     * @param username the login name
     * @param realm    the realm
     * @param locked   true to refuse tickets, false to allow them again
     * @return what happened
     */
    public static Result setUserLocked(String username, String realm, boolean locked) {
        return run(null, locked ? "lock-principal" : "unlock-principal", username + "@" + realm);
    }

    /**
     * Every principal in the realm.
     *
     * @return one principal per line in {@code output}
     */
    public static Result listPrincipals() {
        return run(null, "list-principals");
    }

    /**
     * Remove a person's principal.
     *
     * @param username the login name
     * @param realm    the realm
     * @return what happened
     */
    public static Result deleteUser(String username, String realm) {
        return run(null, "delete-principal", username + "@" + realm);
    }

    /**
     * Produce a machine's keytab, base64.
     * <br><br>
     * Generating one rotates the machine's key, invalidating any keytab handed
     * out before -- so this is called when a machine enrolls, and not
     * speculatively.
     *
     * @param hostname the machine
     * @param realm    the realm
     * @return the keytab in {@code output}, base64
     */
    public static Result makeKeytab(String hostname, String realm) {
        return run(null, "make-keytab", hostname, realm);
    }

    /**
     * Give every enabled user a principal, for a realm that has just been
     * created.
     * <br><br>
     * <b>The passwords are not available here, and that is the point.</b> They
     * are stored as one-way hashes, which is correct and must stay true, so a
     * realm created after the fact cannot back-fill everybody's Kerberos
     * password. Each person's principal is therefore created without a usable
     * password and marked as needing one; it becomes usable the next time they
     * set their password.
     * <br><br>
     * Saying so plainly is the whole of the migration story: an organization
     * turning Kerberos on is told that people get Kerberos credentials as they
     * next change their password, rather than discovering it one confused
     * person at a time.
     *
     * @param db    the database connection
     * @param realm the realm
     * @return how many principals were created
     * @throws Exception on database error
     */
    public static int provisionExistingUsers(Connection db, String realm) throws Exception {
        int n = 0;
        for (Record u : db.fetchAll("select username from sd_user where enabled = true order by username")) {
            String name = u.getString("username");
            //  A random password nobody holds: the principal exists, appears in
            //  the KDC, and cannot be used until its owner sets a real one.
            String placeholder = org.kissweb.RandomUtil.randomAlphaNumeric(40);
            Result r = setUserPassword(name, realm, placeholder);
            if (r.ok) {
                //  Recorded, so the console can answer "who still cannot use
                //  Kerberos?" instead of leaving it to be discovered one
                //  confused person at a time.
                db.execute("update sd_user set kerberos_pending = true where username = ?", name);
                n++;
            }
            else
                logger.warn("could not create a principal for {}: {}", name, r.error);
        }
        return n;
    }

    /* ------------------------------------------------------------------ */

    /**
     * Run the helper under sudo, with any secret on standard input.
     *
     * @param secret written to the helper's stdin, or null
     * @param args   the subcommand and its arguments
     * @return what happened
     */
    private static Result run(String secret, String... args) {
        StringBuilder request = new StringBuilder();
        for (int i = 0; i < args.length; i++) {
            //  Every argument is validated again by the helper, but a space or
            //  newline here would split one argument into two on the way, so
            //  they are refused before the request is built rather than
            //  producing a request that means something else.
            if (args[i] == null || args[i].isEmpty()
                || args[i].indexOf(' ') >= 0 || args[i].indexOf('\n') >= 0) {
                return new Result(false, "", "A Kerberos argument was not usable.");
            }
            if (i > 0)
                request.append(' ');
            request.append(args[i]);
        }
        request.append('\n');
        if (secret != null) {
            if (secret.indexOf('\n') >= 0)
                return new Result(false, "", "A password containing a line break cannot be used with Kerberos.");
            request.append(secret).append('\n');
        }

        try (SocketChannel ch = SocketChannel.open(UnixDomainSocketAddress.of(SOCKET))) {
            ch.write(ByteBuffer.wrap(request.toString().getBytes(StandardCharsets.UTF_8)));
            //  Half-close so the helper's read reaches end of input; without
            //  this both ends wait for the other and the request hangs until
            //  the unit's timeout.
            ch.shutdownOutput();

            ByteArrayOutputStream got = new ByteArrayOutputStream();
            ByteBuffer buf = ByteBuffer.allocate(8192);
            while (ch.read(buf) > 0) {
                buf.flip();
                byte[] b = new byte[buf.remaining()];
                buf.get(b);
                got.write(b);
                buf.clear();
            }
            String out = got.toString(StandardCharsets.UTF_8).trim();

            //  The helper writes its refusals to standard error, which systemd
            //  sends to the journal rather than back down the socket -- so an
            //  empty answer means it refused, and saying that is more useful
            //  than reporting success with nothing in it.
            if (out.isEmpty())
                return new Result(false, "", "The Kerberos helper refused the request; see the server journal.");
            return new Result(true, out, "");
        } catch (Exception e) {
            logger.error("Kerberos helper socket failed", e);
            return new Result(false, "",
                "This server cannot reach its Kerberos helper.  Is tuxdom-kerberosd.socket enabled?");
        }
    }
}
