package com.tuxdom.auth;

import org.kissweb.database.Connection;
import org.kissweb.database.Record;

import java.security.MessageDigest;
import java.util.Base64;

/**
 * Central SSH public keys.
 * <br><br>
 * Version 2 plan section 9. The server stores public keys only, and this class
 * is where that is enforced rather than assumed.
 * <br><br>
 * <b>Validation is the whole job here.</b> A key that is accepted and then
 * turns out to be malformed does not fail at registration -- it fails at three
 * in the morning when somebody cannot reach a server, and the reason is a line
 * in an <code>authorized_keys</code> file on a machine nobody is looking at.
 * So the format is checked, the base64 is decoded, the type inside the blob is
 * compared with the type in the prefix, and anything resembling a private key
 * is refused outright with an explanation, because pasting the wrong file is
 * the ordinary way that mistake is made.
 */
public class SshKeys {

    private SshKeys() {
    }

    /** The key types accepted.  A closed set, like every other vocabulary here. */
    private static final String[] TYPES = {
        "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com"
    };

    /** Thrown with a message meant for the person pasting the key. */
    public static class Invalid extends Exception {
        public Invalid(String message) {
            super(message);
        }
    }

    /**
     * A validated key, split into the parts worth storing.
     */
    public static class Parsed {
        public final String type;
        public final String body;
        public final String fingerprint;

        Parsed(String type, String body, String fingerprint) {
            this.type = type;
            this.body = body;
            this.fingerprint = fingerprint;
        }

        /** The line as it belongs in an authorized_keys file. */
        public String line() {
            return type + " " + body;
        }
    }

    /**
     * Check a pasted public key and work out its fingerprint.
     *
     * @param text what the person pasted
     * @return the parsed key
     * @throws Invalid when it is not a usable public key, with the reason
     */
    public static Parsed parse(String text) throws Invalid {
        if (text == null || text.trim().isEmpty())
            throw new Invalid("Paste your public key.");

        String s = text.trim().replace("\r", "");
        if (s.contains("\n") && !s.startsWith("---"))
            s = s.substring(0, s.indexOf('\n')).trim();

        //  The mistake worth catching by name.
        if (s.startsWith("-----BEGIN") || s.contains("PRIVATE KEY")) {
            throw new Invalid("That is a private key.  Never share it with anyone, including "
                            + "this server -- it is the secret half.  The public one is the "
                            + "matching file ending in .pub, usually one line beginning "
                            + "\"ssh-ed25519\" or \"ssh-rsa\".");
        }

        String[] parts = s.split("\\s+");
        if (parts.length < 2) {
            throw new Invalid("That does not look like a public key.  It should be one line: "
                            + "a type, then a long string, then optionally a comment.");
        }

        String type = parts[0];
        boolean known = false;
        for (String t : TYPES) {
            if (t.equals(type)) {
                known = true;
                break;
            }
        }
        if (!known) {
            throw new Invalid("\"" + type + "\" is not a key type this server accepts.  "
                            + "Use ed25519 if you are making a new key: "
                            + "ssh-keygen -t ed25519");
        }

        byte[] blob;
        try {
            blob = Base64.getDecoder().decode(parts[1]);
        } catch (IllegalArgumentException e) {
            throw new Invalid("The key itself is damaged -- it is not valid base64.  "
                            + "Copy the whole line from your .pub file without adding line breaks.");
        }

        //  An SSH key blob begins with its own type, length-prefixed.  Checking
        //  it against the prefix catches a line that was assembled by hand or
        //  truncated in the middle, which base64 alone would accept.
        String inner = readString(blob);
        if (inner == null || !inner.equals(type)) {
            throw new Invalid("The key does not match its own type, so it is damaged or "
                            + "incomplete.  Copy the whole line from your .pub file.");
        }

        return new Parsed(type, parts[1], fingerprint(blob));
    }

    /** The SHA256 fingerprint, in the form ssh-keygen prints. */
    private static String fingerprint(byte[] blob) throws Invalid {
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(blob);
            return "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(d);
        } catch (Exception e) {
            throw new Invalid("Could not read that key.");
        }
    }

    /** The first length-prefixed string in an SSH blob, or null. */
    private static String readString(byte[] b) {
        if (b.length < 4)
            return null;
        int n = ((b[0] & 0xff) << 24) | ((b[1] & 0xff) << 16) | ((b[2] & 0xff) << 8) | (b[3] & 0xff);
        if (n < 0 || n > 64 || 4 + n > b.length)
            return null;
        return new String(b, 4, n, java.nio.charset.StandardCharsets.US_ASCII);
    }

    /**
     * The authorized_keys lines a person may use, or an empty list.
     * <br><br>
     * Returns nothing when SSH is switched off for them, which is section 9.2's
     * "disable all SSH access without disabling their desktop login".
     *
     * @param db     the database connection
     * @param userId the user
     * @return their key lines
     * @throws Exception on database error
     */
    public static java.util.List<String> authorizedKeysFor(Connection db, int userId) throws Exception {
        java.util.List<String> out = new java.util.ArrayList<>();
        Record u = db.fetchOne("select ssh_enabled from sd_user where user_id = ?", userId);
        if (u == null || !Boolean.TRUE.equals(u.getBoolean("ssh_enabled")))
            return out;
        for (Record r : db.fetchAll("select key_type, public_key from ssh_public_key where user_id = ?", userId))
            out.add(r.getString("key_type") + " " + r.getString("public_key"));
        return out;
    }
}
