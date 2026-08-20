package com.tuxdom.auth;

import org.bouncycastle.crypto.params.Argon2Parameters;
import org.bouncycastle.crypto.generators.Argon2BytesGenerator;
import org.kissweb.ConstantTime;
import org.kissweb.RandomUtil;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Argon2id password hashing and verification.
 * <br><br>
 * This is the single credential mechanism for the product.  The same stored
 * hash backs both administration-console login and the agent authentication
 * endpoint, so a person has one password rather than two that drift apart.
 * <br><br>
 * The encoded form is the standard PHC string:
 * <pre>
 *     $argon2id$v=19$m=65536,t=3,p=4$&lt;salt-b64&gt;$&lt;hash-b64&gt;
 * </pre>
 * Parameters are stored inside the string rather than assumed, so they can be
 * raised later without invalidating existing credentials -- an old hash keeps
 * verifying with its own parameters and gets rewritten at the next successful
 * login.
 */
public class PasswordCredential {

    public static final String ALGORITHM = "argon2id";

    //  RFC 9106 second recommended option: 64 MiB, 3 passes, 4 lanes.
    private static final int MEMORY_KB  = 65536;
    private static final int ITERATIONS = 3;
    private static final int PARALLEL   = 4;
    private static final int SALT_LEN   = 16;
    private static final int HASH_LEN   = 32;

    private PasswordCredential() {
    }

    /**
     * Hash a password for storage.
     *
     * @param password the plaintext password
     * @return the PHC-encoded Argon2id string
     */
    public static String hash(String password) {
        byte[] salt = RandomUtil.randomBytes(SALT_LEN);
        byte[] out = derive(password, salt, MEMORY_KB, ITERATIONS, PARALLEL, HASH_LEN);
        Base64.Encoder enc = Base64.getEncoder().withoutPadding();
        return "$argon2id$v=19$m=" + MEMORY_KB + ",t=" + ITERATIONS + ",p=" + PARALLEL
               + "$" + enc.encodeToString(salt) + "$" + enc.encodeToString(out);
    }

    /**
     * Verify a password against a stored hash.
     * <br><br>
     * Returns false rather than throwing on a malformed stored value: a corrupt
     * credential row must read as "wrong password", never as an exception that
     * a caller might mistake for a system error and retry differently.
     *
     * @param password the plaintext password offered
     * @param stored   the PHC-encoded string from the database
     * @return true when the password matches
     */
    public static boolean verify(String password, String stored) {
        if (password == null || stored == null)
            return false;
        try {
            String[] parts = stored.split("\\$");
            //  "", "argon2id", "v=19", "m=...,t=...,p=...", salt, hash
            if (parts.length != 6 || !"argon2id".equals(parts[1]))
                return false;

            int memory = 0, iterations = 0, parallel = 0;
            for (String p : parts[3].split(",")) {
                int eq = p.indexOf('=');
                if (eq < 0)
                    return false;
                String k = p.substring(0, eq);
                int v = Integer.parseInt(p.substring(eq + 1));
                if ("m".equals(k))
                    memory = v;
                else if ("t".equals(k))
                    iterations = v;
                else if ("p".equals(k))
                    parallel = v;
            }
            if (memory <= 0 || iterations <= 0 || parallel <= 0)
                return false;

            Base64.Decoder dec = Base64.getDecoder();
            byte[] salt     = dec.decode(parts[4]);
            byte[] expected = dec.decode(parts[5]);
            byte[] actual   = derive(password, salt, memory, iterations, parallel, expected.length);
            return ConstantTime.equals(expected, actual);
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Report whether a stored hash uses the current parameters.  When it does
     * not, the caller should re-hash after a successful login.
     *
     * @param stored the PHC-encoded string from the database
     * @return true when the stored hash should be upgraded
     */
    public static boolean needsRehash(String stored) {
        if (stored == null)
            return true;
        return !stored.startsWith("$argon2id$v=19$m=" + MEMORY_KB + ",t=" + ITERATIONS + ",p=" + PARALLEL + "$");
    }

    private static byte[] derive(String password, byte[] salt, int memory, int iterations, int parallel, int len) {
        Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withSalt(salt)
                .withMemoryAsKB(memory)
                .withIterations(iterations)
                .withParallelism(parallel)
                .build();
        Argon2BytesGenerator gen = new Argon2BytesGenerator();
        gen.init(params);
        byte[] out = new byte[len];
        gen.generateBytes(password.getBytes(StandardCharsets.UTF_8), out);
        return out;
    }
}
