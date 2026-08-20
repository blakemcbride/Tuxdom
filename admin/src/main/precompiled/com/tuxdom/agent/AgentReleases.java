package com.tuxdom.agent;

import org.kissweb.restServer.MainServlet;

import java.io.File;
import java.io.InputStream;
import java.nio.file.Files;
import java.security.MessageDigest;

/**
 * Where agent packages live on the server, and how they are identified.
 * <br><br>
 * Version 2 plan section 26 step 2: "verify package signature". This system
 * verifies a SHA-256 that travels inside the Ed25519-signed policy document
 * instead, which is the same guarantee reached with a key that already exists.
 * What this class provides is the other half: computing that hash when a
 * release is published, and resolving a filename to a file without letting the
 * filename choose which file.
 */
public class AgentReleases {

    private AgentReleases() {
    }

    /**
     * The directory holding published agent packages.
     *
     * @return the directory, created if absent
     */
    public static File directory() {
        Object cfg = MainServlet.getEnvironment("AgentReleaseDirectory");
        String configured = cfg == null ? null : cfg.toString();
        File dir = (configured == null || configured.trim().isEmpty())
                 ? new File("/var/lib/tuxdom-server/agent-releases")
                 : new File(configured.trim());
        if (!dir.isDirectory())
            dir.mkdirs();
        return dir;
    }

    /**
     * Resolve a published filename to a file inside the release directory.
     * <br><br>
     * <b>The name is a name, never a path.</b> A filename arriving from a
     * database row still gets its directory separators refused rather than
     * resolved: "../../etc/shadow" is a perfectly good varchar, and an endpoint
     * that serves files by name is exactly where that becomes a file this
     * server hands out. The check is here rather than at the call site so that
     * every future caller inherits it.
     *
     * @param filename the published filename
     * @return the file, or null when the name is not a plain filename
     */
    public static File fileFor(String filename) {
        if (filename == null)
            return null;
        String n = filename.trim();
        if (n.isEmpty() || n.contains("/") || n.contains("\\") || n.contains("..")
            || n.startsWith("."))
            return null;
        return new File(directory(), n);
    }

    /**
     * The SHA-256 of a file, lower-case hex.
     *
     * @param f the file
     * @return its hash
     * @throws Exception when it cannot be read
     */
    public static String sha256(File f) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        try (InputStream in = Files.newInputStream(f.toPath())) {
            byte[] buf = new byte[64 * 1024];
            int n;
            while ((n = in.read(buf)) > 0)
                md.update(buf, 0, n);
        }
        StringBuilder sb = new StringBuilder();
        for (byte b : md.digest())
            sb.append(String.format("%02x", b));
        return sb.toString();
    }
}
