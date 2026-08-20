package com.tuxdom;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.kissweb.Hash;
import org.kissweb.restServer.MainServlet;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Base64;

/**
 * The server's own TLS certificate, as the server knows it.
 * <br><br>
 * This exists because of a specific attack on the enrollment handshake.  The
 * joining client hashes the certificate it was actually served and folds that
 * digest into an HMAC keyed by the enrollment code.  If the server simply
 * trusted the digest the client reported, an attacker terminating TLS with its
 * own certificate could report its own digest, forward the exchange, and both
 * tags would verify -- the binding would prove nothing.
 * <br><br>
 * The server therefore has to compute the digest of its own certificate
 * independently and compare.  A mismatch means someone is sitting in the
 * middle, and enrollment is refused.
 */
public class ServerIdentity {

    private static final Logger logger = LogManager.getLogger(ServerIdentity.class);

    private static String cachedDigestHex;
    private static String cachedPem;
    private static boolean loaded;

    private ServerIdentity() {
    }

    /**
     * Whether enrollment is permitted without certificate binding.
     * <br><br>
     * Development only.  With this set, a man in the middle can enroll itself
     * or capture an enrollment, so it must never be true on a real server.
     *
     * @return true when the insecure path is explicitly enabled
     */
    public static boolean insecureEnrollmentAllowed() {
        return Config.getBoolean(Config.ALLOW_INSECURE_JOIN);
    }

    /**
     * SHA-256 of the server certificate's DER encoding, hex.
     *
     * @return the digest, or null when no certificate is configured
     */
    public static synchronized String certificateDigestHex() {
        load();
        return cachedDigestHex;
    }

    /**
     * The server certificate in PEM form, for a joining client to pin.
     *
     * @return the PEM text, or null when no certificate is configured
     */
    public static synchronized String certificatePem() {
        load();
        return cachedPem;
    }

    private static void load() {
        if (loaded)
            return;
        loaded = true;

        String file = Config.get(Config.TLS_CERTIFICATE);
        if (file == null)
            return;

        try {
            Path path = Paths.get(file);
            if (!path.isAbsolute()) {
                String appPath = MainServlet.getApplicationPath();
                if (appPath != null && !appPath.isBlank())
                    path = Paths.get(appPath, file);
            }
            byte[] raw = Files.readAllBytes(path);
            X509Certificate cert;
            try (InputStream in = new ByteArrayInputStream(raw)) {
                cert = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
            }
            byte[] der = cert.getEncoded();
            cachedDigestHex = Hash.sha256Hex(der);

            String b64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8))
                               .encodeToString(der);
            cachedPem = "-----BEGIN CERTIFICATE-----\n" + b64 + "\n-----END CERTIFICATE-----\n";
        } catch (Exception e) {
            logger.error("could not read TlsCertificateFile (" + file + "): " + e.getMessage()
                         + " -- computers will not be able to enroll until this is fixed.", e);
        }
    }

    /**
     * Check the certificate digest a joining client reported.
     *
     * @param clientReportedHex the digest the client computed, hex
     * @return null when acceptable, otherwise an administrator-readable reason
     */
    public static String checkClientReportedDigest(String clientReportedHex) {
        String mine = certificateDigestHex();
        if (mine == null) {
            if (insecureEnrollmentAllowed())
                return null;
            return "This server cannot verify its own TLS certificate, so it cannot prove its identity to a "
                   + "joining computer.  Set TlsCertificateFile in application.ini.";
        }
        if (clientReportedHex == null || clientReportedHex.isBlank())
            return "The joining computer did not report which certificate it was served.";
        if (!mine.equalsIgnoreCase(clientReportedHex.trim())) {
            return "The joining computer was served a different TLS certificate than this server presents.  "
                   + "Something is intercepting the connection.  Enrollment refused.";
        }
        return null;
    }
}
