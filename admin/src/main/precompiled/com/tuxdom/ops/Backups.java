package com.tuxdom.ops;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.io.ByteArrayOutputStream;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;

/**
 * Backups and restores, driven from the console.
 * <br><br>
 * <b>Why this cannot simply run the command.</b> The web application is
 * unprivileged and its unit sets {@code NoNewPrivileges=yes}, so it cannot read
 * the Kerberos master key, write {@code /var/backups}, or stop a service. Every
 * operation therefore goes to the same socket the Kerberos work uses, which
 * systemd answers by starting one short-lived root process per request.
 * <br><br>
 * <b>What restore does to the caller.</b> It replaces the database this
 * application is running on. Every session ends, including the one that asked
 * for it, and the connection pool is left pointing at data that has been
 * swapped underneath it. That is inherent -- there is no way to restore a
 * server's own database without disturbing the server -- so the console tells
 * the administrator plainly that they will be signed out, and the server is
 * restarted afterwards rather than left in a state nobody can reason about.
 */
public class Backups {

    private static final Logger logger = LogManager.getLogger(Backups.class);

    private static final String SOCKET = "/run/tuxdom-kerberos/socket";

    private Backups() {
    }

    /** What a privileged call produced. */
    public static class Result {
        /** True when the helper answered at all. */
        public final boolean ok;
        /** Everything it wrote. */
        public final String output;

        Result(boolean ok, String output) {
            this.ok = ok;
            this.output = output;
        }
    }

    /**
     * Take a backup now.
     *
     * @return what the backup command said
     */
    public static Result backupNow() {
        return call("backup");
    }

    /**
     * The backups on this server, newest first.
     *
     * @return tab-separated name, size and modification time per line
     */
    public static Result list() {
        return call("list-backups");
    }

    /**
     * Read a backup's manifest without restoring it.
     * <br><br>
     * This is the operation that turns a backup from a hope into evidence: it
     * says what is inside -- how many users, which schema version, whether the
     * policy signing key and the Kerberos master key are there -- so that a
     * backup missing something can be found now rather than during an
     * emergency.
     *
     * @param name the archive's file name
     * @return the manifest
     */
    public static Result verify(String name) {
        return call("verify-backup", name);
    }

    /**
     * Replace this server's data with a backup.
     * <br><br>
     * Deliberately slow to reach: the console requires the archive's name to be
     * typed before it will call this. A confirmation dialog is not enough for
     * an action whose blast radius is the whole organization.
     *
     * @param name the archive's file name
     * @return what the restore said
     */
    public static Result restore(String name) {
        //  Longer than the others: a restore drops and reloads every table, and
        //  on a large database that is minutes, not seconds.
        return call(600, "restore", name);
    }

    /* ------------------------------------------------------------------ */

    private static Result call(String... args) {
        return call(120, args);
    }

    private static Result call(int timeoutSeconds, String... args) {
        StringBuilder request = new StringBuilder();
        for (int i = 0; i < args.length; i++) {
            //  Arguments are validated again by the helper, but a space or
            //  newline here would split one argument into two on the way, so
            //  they are refused before the request is built.
            if (args[i] == null || args[i].isEmpty()
                || args[i].indexOf(' ') >= 0 || args[i].indexOf('\n') >= 0) {
                return new Result(false, "That is not a usable backup name.");
            }
            if (i > 0)
                request.append(' ');
            request.append(args[i]);
        }
        request.append('\n');

        try (SocketChannel ch = SocketChannel.open(UnixDomainSocketAddress.of(SOCKET))) {
            ch.write(ByteBuffer.wrap(request.toString().getBytes(StandardCharsets.UTF_8)));
            //  Half-close so the helper's read reaches end of input; without it
            //  both ends wait for the other.
            ch.shutdownOutput();

            ByteArrayOutputStream got = new ByteArrayOutputStream();
            ByteBuffer buf = ByteBuffer.allocate(8192);
            long deadline = System.currentTimeMillis() + timeoutSeconds * 1000L;
            while (ch.read(buf) > 0) {
                buf.flip();
                byte[] b = new byte[buf.remaining()];
                buf.get(b);
                got.write(b);
                buf.clear();
                if (System.currentTimeMillis() > deadline)
                    break;
            }
            String out = got.toString(StandardCharsets.UTF_8).trim();
            if (out.isEmpty())
                return new Result(false, "The server's backup helper refused the request.");
            return new Result(true, out);
        } catch (Exception e) {
            logger.error("backup helper socket failed", e);
            return new Result(false,
                "This server cannot reach its backup helper.  Is tuxdom-kerberosd.socket enabled?");
        }
    }
}
