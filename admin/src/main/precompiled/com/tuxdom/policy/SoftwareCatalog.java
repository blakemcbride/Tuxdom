package com.tuxdom.policy;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Software an administrator can require or prohibit, and what each one is
 * actually called on each distribution.
 * <br><br>
 * Version 2 plan section 18: "The administrator should work with logical
 * software names wherever practical." The reason is not tidiness. The Java
 * development kit is {@code java-21-openjdk-devel} on Fedora and
 * {@code openjdk-21-jdk} on Debian, and an administrator who types one of those
 * into a policy that reaches both has written a policy that silently does
 * nothing on half the fleet. A logical name is the only form that can be
 * correct for a mixed fleet, so it is the form the console offers first.
 * <br><br>
 * <b>Raw package names are still accepted</b>, because "wherever practical" is
 * not "always" and a catalogue that cannot express {@code tcpdump} is a
 * catalogue people work around. A raw name is used verbatim on every
 * distribution and is marked as raw so the console can say so -- an
 * administrator should be able to see, before saving, which of their entries
 * this server can promise to translate and which it is passing through.
 * <br><br>
 * <b>What must never be removed.</b> {@link #NEVER_REMOVE} is the short list of
 * packages whose removal would end the machine's usefulness or this system's
 * ability to reach it. It is checked here, when the policy is written, and
 * again by the agent before it removes anything. Two checks for one rule is
 * deliberate: the server's check gives the administrator an immediate error
 * instead of a broken fleet an hour later, and the agent's check means a
 * machine protects itself even from this server -- which is the property that
 * matters if the server is ever wrong, compromised, or simply older than the
 * agent reading from it.
 */
public class SoftwareCatalog {

    /** A distribution family, which is really "which package manager". */
    public static final String FEDORA = "fedora";
    /** Debian, Ubuntu, and derivatives. */
    public static final String DEBIAN = "debian";

    /** One piece of software, and its name on each supported distribution. */
    public static class Entry {
        public final String name;
        public final String label;
        public final String category;
        private final Map<String, String> packages = new LinkedHashMap<>();

        Entry(String name, String label, String category) {
            this.name = name;
            this.label = label;
            this.category = category;
        }

        Entry on(String family, String packageName) {
            packages.put(family, packageName);
            return this;
        }

        /**
         * What this software is called on one distribution family.
         *
         * @param family FEDORA or DEBIAN
         * @return the package name, or null when this software is not offered there
         */
        public String packageFor(String family) {
            return packages.get(family);
        }
    }

    private static final Map<String, Entry> CATALOG = new LinkedHashMap<>();

    /**
     * Packages this system will not remove from a computer, whatever a policy
     * says.
     * <br><br>
     * Three kinds of thing are here: what makes the machine boot
     * (systemd, the kernel, glibc), what makes it reachable and administrable
     * (openssh-server, sudo), and this system's own client. The last one is not
     * self-preservation for its own sake -- an agent that removes itself takes
     * away the only mechanism that could ever put anything back, so that
     * particular mistake is unrecoverable except by walking to the machine.
     */
    public static final Set<String> NEVER_REMOVE = Collections.unmodifiableSet(
        new LinkedHashSet<>(Arrays.asList(
            "systemd", "systemd-libs", "systemd-udev",
            "kernel", "kernel-core", "linux-image-amd64", "linux-image-generic",
            "glibc", "libc6", "bash", "coreutils", "util-linux",
            "openssh-server", "openssh-clients", "openssh-client", "openssh",
            "sudo", "polkit", "dbus", "dbus-broker",
            "pam", "libpam-modules", "libpam0g",
            "dnf", "rpm", "apt", "dpkg",
            "tuxdom-client", "tuxdom-server")));

    private static Entry add(String name, String label, String category) {
        Entry e = new Entry(name, label, category);
        CATALOG.put(name.toLowerCase(), e);
        return e;
    }

    static {
        add("git", "Git", "Development")
            .on(FEDORA, "git").on(DEBIAN, "git");

        add("gcc", "GCC (C compiler)", "Development")
            .on(FEDORA, "gcc").on(DEBIAN, "gcc");

        add("openjdk-21", "OpenJDK 21", "Development")
            .on(FEDORA, "java-21-openjdk-devel").on(DEBIAN, "openjdk-21-jdk");

        add("python3", "Python 3", "Development")
            .on(FEDORA, "python3").on(DEBIAN, "python3");

        add("vim", "Vim", "Development")
            .on(FEDORA, "vim-enhanced").on(DEBIAN, "vim");

        add("firefox", "Firefox", "Applications")
            .on(FEDORA, "firefox").on(DEBIAN, "firefox-esr");

        add("libreoffice", "LibreOffice", "Applications")
            .on(FEDORA, "libreoffice").on(DEBIAN, "libreoffice");

        add("thunderbird", "Thunderbird", "Applications")
            .on(FEDORA, "thunderbird").on(DEBIAN, "thunderbird");

        add("curl", "curl", "Utilities")
            .on(FEDORA, "curl").on(DEBIAN, "curl");

        add("tcpdump", "tcpdump", "Utilities")
            .on(FEDORA, "tcpdump").on(DEBIAN, "tcpdump");

        add("rsync", "rsync", "Utilities")
            .on(FEDORA, "rsync").on(DEBIAN, "rsync");

        //  The plan's own example of something to prohibit (section 20).
        add("telnet", "telnet (client)", "Utilities")
            .on(FEDORA, "telnet").on(DEBIAN, "telnet");
    }

    private SoftwareCatalog() {
    }

    /**
     * Every catalogued piece of software, in the order to show it.
     *
     * @return the catalogue
     */
    public static List<Entry> all() {
        return Collections.unmodifiableList(new ArrayList<>(CATALOG.values()));
    }

    /**
     * One catalogue entry.
     *
     * @param name the logical name
     * @return the entry, or null when the name is not catalogued
     */
    public static Entry get(String name) {
        return name == null ? null : CATALOG.get(name.toLowerCase());
    }

    /**
     * Check a name an administrator typed, whether catalogued or raw.
     *
     * @param name        the logical or raw package name
     * @param disposition REQUIRED or PROHIBITED
     * @return the problem in words, or null when the name is usable
     */
    public static String check(String name, String disposition) {
        if (name == null || name.trim().isEmpty())
            return "Name the software.";
        String n = name.trim();
        if (n.length() > 64)
            return "That name is too long to be a package name.";

        //  A package name is passed to a package manager, so the characters it
        //  may contain are worth being strict about rather than sorry about.
        if (!n.matches("[A-Za-z0-9][A-Za-z0-9._+-]*"))
            return "\"" + n + "\" does not look like a package name.  Letters, digits, "
                 + "and . _ + - are allowed.";

        if ("PROHIBITED".equals(disposition)) {
            //  Check the logical name, and every distribution's name for it: an
            //  administrator prohibiting "openssh" must be stopped whether they
            //  typed the logical name or the Debian one.
            if (isProtected(n))
                return "\"" + n + "\" is part of what makes a computer work or stay "
                     + "reachable, so this system will not remove it.";
            Entry e = get(n);
            if (e != null) {
                for (String family : new String[] { FEDORA, DEBIAN }) {
                    String pkg = e.packageFor(family);
                    if (pkg != null && isProtected(pkg))
                        return "\"" + n + "\" is " + pkg + " on some distributions, which "
                             + "this system will not remove.";
                }
            }
        }
        return null;
    }

    /**
     * Whether a package is on the never-remove list.
     *
     * @param packageName the package name
     * @return true when it must never be removed
     */
    public static boolean isProtected(String packageName) {
        return packageName != null && NEVER_REMOVE.contains(packageName.toLowerCase());
    }

    /**
     * What to actually ask the package manager for, on one distribution.
     *
     * @param name   the logical or raw name from the policy
     * @param family FEDORA or DEBIAN
     * @return the package name for that family; a raw name is returned unchanged
     */
    public static String resolve(String name, String family) {
        Entry e = get(name);
        if (e == null)
            return name;                       // raw name, passed through
        String pkg = e.packageFor(family);
        return pkg == null ? name : pkg;
    }

    /**
     * The distribution family for an operating-system name the agent reported.
     *
     * @param osName what the computer calls itself, e.g. "Fedora Linux 42"
     * @return FEDORA or DEBIAN
     */
    public static String familyOf(String osName) {
        String s = osName == null ? "" : osName.toLowerCase();
        if (s.contains("debian") || s.contains("ubuntu") || s.contains("mint")
            || s.contains("pop!_os") || s.contains("pop!os"))
            return DEBIAN;
        return FEDORA;
    }
}
