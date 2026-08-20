package com.tuxdom.ops;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.kissweb.database.Connection;
import org.kissweb.database.Record;
import org.kissweb.restServer.MainServlet;

import java.util.List;

/**
 * Sending the alert digest by email.
 * <br><br>
 * Version 2 plan section 35: "Initially support: administration dashboard,
 * email. <b>Do not build a complex notification framework.</b>" Later
 * integrations "only if there is demand".
 * <br><br>
 * So this is one method that sends one message to the administrators, and there
 * is no subscription model, no per-event routing, no template store, and no
 * delivery queue. Each of those is a thing to configure, get wrong, and
 * explain, and none of them is needed to tell somebody that twelve computers
 * have gone quiet.
 * <br><br>
 * <b>Nothing is sent when there is nothing to say.</b> A digest that arrives
 * every morning saying everything is fine is how an organization learns to
 * filter these messages into a folder nobody opens -- at which point the one
 * that matters is filtered too. Silence is the signal that all is well.
 */
public class AlertMail {

    private static final Logger logger = LogManager.getLogger(AlertMail.class);

    private AlertMail() {
    }

    /**
     * Send the current alerts to every administrator with an email address.
     *
     * @param db the database connection
     * @return the number of messages sent
     * @throws Exception on database error
     */
    public static int sendDigest(Connection db) throws Exception {
        List<Alerts.Alert> alerts = Alerts.current(db);
        if (alerts.isEmpty())
            return 0;                       //  see the class comment

        String host = env("SmtpHost");
        if (host == null || host.trim().isEmpty()) {
            //  Not an error.  Email is optional, and a server with no SMTP
            //  configured should not fill its log with failures for a feature
            //  nobody asked for -- the dashboard still has everything.
            return 0;
        }

        StringBuilder body = new StringBuilder();
        body.append("The following need attention on ").append(orgName(db)).append(":\n\n");
        for (Alerts.Alert a : alerts) {
            body.append("  - ").append(a.sentence).append('\n');
            if (a.action != null && !a.action.isEmpty())
                body.append("    ").append(a.action).append('\n');
        }
        body.append("\nThis message is sent only when something needs doing.\n");

        int sent = 0;
        for (Record u : db.fetchAll("select username, email from sd_user"
                                  + " where is_admin = true and enabled = true")) {
            String to = u.getString("email");
            if (to == null || to.trim().isEmpty())
                continue;
            try {
                send(host, to, alerts.size() + " thing(s) need attention", body.toString());
                sent++;
            } catch (Exception e) {
                //  One bad address must not stop the others.
                logger.warn("could not send the alert digest to " + to + ": " + e.getMessage());
            }
        }
        return sent;
    }

    private static void send(String host, String to, String subject, String body) throws Exception {
        String from = env("SmtpFrom");
        if (from == null || from.trim().isEmpty())
            from = "tuxdom@localhost";
        int port = 25;
        String p = env("SmtpPort");
        if (p != null && !p.trim().isEmpty()) {
            try {
                port = Integer.parseInt(p.trim());
            } catch (NumberFormatException e) {
                port = 25;
            }
        }
        //  A minimal SMTP submission, written out rather than pulled in.
        //
        //  Section 35 says not to build a notification framework, and adding a
        //  mail library to send one plain-text message to a relay on the same
        //  network would be the first step toward one.  What is deliberately
        //  NOT supported is authentication and STARTTLS: this speaks to an
        //  internal relay that accepts mail from this host.  A deployment
        //  needing authenticated submission to an external provider should
        //  point SmtpHost at a local relay that handles it -- which is the
        //  ordinary arrangement anyway, and keeps a provider's credentials out
        //  of this application's configuration.
        try (java.net.Socket sock = new java.net.Socket()) {
            sock.connect(new java.net.InetSocketAddress(host, port), 10000);
            sock.setSoTimeout(15000);
            java.io.BufferedReader in = new java.io.BufferedReader(
                new java.io.InputStreamReader(sock.getInputStream(), java.nio.charset.StandardCharsets.UTF_8));
            java.io.Writer outw = new java.io.OutputStreamWriter(
                sock.getOutputStream(), java.nio.charset.StandardCharsets.UTF_8);

            expect(in, "220");
            say(outw, in, "EHLO tuxdom", null);      //  banner may be multi-line; not parsed
            say(outw, in, "MAIL FROM:<" + from + ">", "250");
            say(outw, in, "RCPT TO:<" + to + ">", "250");
            say(outw, in, "DATA", "354");

            StringBuilder msg = new StringBuilder();
            msg.append("From: ").append(from).append("\r\n");
            msg.append("To: ").append(to).append("\r\n");
            msg.append("Subject: ").append(subject.replace("\r", "").replace("\n", "")).append("\r\n");
            msg.append("Content-Type: text/plain; charset=UTF-8\r\n\r\n");
            for (String line : body.split("\n")) {
                //  Dot-stuffing: a line that is a single dot ends the message.
                if (line.startsWith("."))
                    msg.append('.');
                msg.append(line).append("\r\n");
            }
            msg.append(".\r\n");
            outw.write(msg.toString());
            outw.flush();
            expect(in, "250");
            say(outw, in, "QUIT", null);
        }
    }

    private static void say(java.io.Writer out, java.io.BufferedReader in,
                            String command, String expected) throws Exception {
        out.write(command + "\r\n");
        out.flush();
        String reply = readReply(in);
        if (expected != null && !reply.startsWith(expected))
            throw new Exception("SMTP said: " + reply);
    }

    private static void expect(java.io.BufferedReader in, String code) throws Exception {
        String reply = readReply(in);
        if (!reply.startsWith(code))
            throw new Exception("SMTP said: " + reply);
    }

    /**  Read a reply, following multi-line continuations ("250-" then "250 "). */
    private static String readReply(java.io.BufferedReader in) throws Exception {
        String line = in.readLine();
        if (line == null)
            throw new Exception("the mail server closed the connection");
        while (line.length() > 3 && line.charAt(3) == '-') {
            String next = in.readLine();
            if (next == null)
                break;
            line = next;
        }
        return line;
    }

    private static String env(String key) {
        Object v = MainServlet.getEnvironment(key);
        return v == null ? null : v.toString();
    }

    private static String orgName(Connection db) throws Exception {
        Record o = db.fetchOne("select name from organization order by organization_id");
        return o == null ? "this organization" : o.getString("name");
    }
}
