package com.tuxdom.auth;

import com.tuxdom.Settings;
import org.kissweb.database.Connection;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * The organization's password rules.
 * <br><br>
 * Version 2 plan section 28 is unusually specific about what <i>not</i> to
 * build. It asks for a minimum length and compromised-password detection, and
 * says to avoid "old-fashioned complexity requirements" -- one uppercase, one
 * digit, one punctuation mark -- "unless customers specifically require them",
 * because long passwords and knowing a password has been breached are worth
 * more than composition rules.
 * <br><br>
 * That is not merely a preference. Composition rules push people toward
 * <code>Password1!</code> and toward writing passwords down, so they lower the
 * real strength of the passwords in use while raising the apparent strength on
 * a screen. There are no composition rules here and adding some would need a
 * reason.
 * <br><br>
 * <b>Compromised-password detection is deliberately local.</b> The usual
 * implementation asks a public breach service, which means every password an
 * organization sets travels -- even k-anonymised -- to a third party, from a
 * server whose entire purpose is that credentials stay inside the building. A
 * small built-in list of the passwords that actually appear at the top of every
 * breach corpus catches the cases that matter without that. A downloadable
 * corpus is the way to grow it, if it is ever worth growing.
 */
public class PasswordPolicy {

    private PasswordPolicy() {
    }

    /** Fewest characters a password may have. */
    public static final String MIN_LENGTH = "password_min_length";

    /** What section 28 suggests, and what applies when nothing is set. */
    public static final int DEFAULT_MIN_LENGTH = 14;

    /** Below this, length stops being the protection it is relied on to be. */
    public static final int FLOOR = 8;

    /**
     * The passwords that top every breach corpus, plus the ones this product
     * invites by existing. Lower-cased; comparison is too.
     */
    private static final Set<String> COMMON = new HashSet<>(Arrays.asList(
        "password", "password1", "password123", "passw0rd", "p@ssw0rd", "p@ssword",
        "123456", "1234567", "12345678", "123456789", "1234567890", "12345",
        "qwerty", "qwerty123", "qwertyuiop", "abc123", "iloveyou", "admin",
        "administrator", "welcome", "welcome1", "letmein", "monkey", "dragon",
        "sunshine", "princess", "football", "baseball", "master", "shadow",
        "trustno1", "changeme", "secret", "default", "root", "toor",
        "tuxdom", "tuxdom", "linux", "redhat", "fedora", "debian",
        "ubuntu", "correcthorsebatterystaple"));

    /**
     * The minimum length in force.
     *
     * @param db the database connection
     * @return the configured minimum, or the default
     * @throws Exception on database error
     */
    public static int minimumLength(Connection db) throws Exception {
        long n = Settings.getLong(db, MIN_LENGTH, DEFAULT_MIN_LENGTH);
        return (int) Math.max(FLOOR, n);
    }

    /**
     * Check a proposed password.
     * <br><br>
     * Returns the reason it is not acceptable, in words meant for the person
     * choosing it, or null when it is fine. A message that says what to do is
     * the difference between a rule and an obstacle.
     *
     * @param db       the database connection
     * @param password the proposed password
     * @param username the account, so a password equal to it can be refused
     * @return the problem, or null
     * @throws Exception on database error
     */
    public static String check(Connection db, String password, String username) throws Exception {
        if (password == null || password.isEmpty())
            return "A password is required.";

        int min = minimumLength(db);
        if (password.length() < min) {
            return "Passwords here must be at least " + min + " characters.  "
                 + "A few ordinary words together are easier to remember than a short "
                 + "complicated one, and harder to guess.";
        }

        String lower = password.toLowerCase();
        if (COMMON.contains(lower)) {
            return "That password appears in every list of breached passwords, so it is "
                 + "among the first things anybody would try.  Choose something else.";
        }
        if (username != null && !username.isEmpty() && lower.contains(username.toLowerCase())) {
            return "A password should not contain the account name.";
        }

        //  A single repeated character reaches any length and is worthless.
        boolean varied = false;
        for (int i = 1; i < password.length(); i++) {
            if (password.charAt(i) != password.charAt(0)) {
                varied = true;
                break;
            }
        }
        if (!varied)
            return "That is one character repeated.  Choose something else.";

        return null;
    }
}
