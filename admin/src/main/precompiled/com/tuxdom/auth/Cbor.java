package com.tuxdom.auth;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Just enough CBOR to read what an authenticator sends.
 * <br><br>
 * WebAuthn encodes two things in CBOR: the attestation object returned when a
 * passkey is created, and the COSE public key inside it. Both are small,
 * well-defined structures produced by the authenticator, so this decodes the
 * major types they use and refuses everything else rather than pretending to be
 * a general CBOR library.
 * <br><br>
 * <b>Why hand-written.</b> Kiss stays dependency-free where it reasonably can,
 * and this is roughly two hundred lines against a new third-party dependency in
 * the authentication path -- somewhere an unexpected library update is
 * particularly unwelcome. The decoder is deliberately strict: unknown major
 * types, indefinite-length items, and anything that would read past the end all
 * throw, because every input here comes from outside and "decoded something
 * plausible from malformed bytes" is how parsers become vulnerabilities.
 */
public class Cbor {

    private final byte[] data;
    private int pos;

    private Cbor(byte[] data) {
        this.data = data;
        this.pos = 0;
    }

    /**
     * Decode one CBOR item from the front of the array.
     *
     * @param data the bytes
     * @return a Map, List, byte[], String, Long, Boolean, or null
     * @throws Exception when the bytes are not CBOR this understands
     */
    public static Object decode(byte[] data) throws Exception {
        Cbor c = new Cbor(data);
        Object o = c.item();
        return o;
    }

    /**
     * Decode one item and report how many bytes it used.
     * <br><br>
     * The attestation object's authenticator data ends with a COSE key followed
     * by nothing, but a credential id of declared length sits before it, so the
     * caller needs to know where the key stopped.
     *
     * @param data   the bytes
     * @param offset where to start
     * @return the decoded item and the position just past it
     * @throws Exception when the bytes are not CBOR this understands
     */
    public static Decoded decodeAt(byte[] data, int offset) throws Exception {
        Cbor c = new Cbor(data);
        c.pos = offset;
        Object o = c.item();
        return new Decoded(o, c.pos);
    }

    /** One decoded item and where it ended. */
    public static class Decoded {
        /** The value. */
        public final Object value;
        /** Index just past the last byte consumed. */
        public final int end;

        Decoded(Object value, int end) {
            this.value = value;
            this.end = end;
        }
    }

    private Object item() throws Exception {
        int ib = u8();
        int major = ib >> 5;
        int minor = ib & 0x1f;

        switch (major) {
            case 0:                       // unsigned integer
                return length(minor);
            case 1:                       // negative integer
                return -1L - length(minor);
            case 2: {                     // byte string
                int n = (int) length(minor);
                return bytes(n);
            }
            case 3: {                     // text string
                int n = (int) length(minor);
                return new String(bytes(n), java.nio.charset.StandardCharsets.UTF_8);
            }
            case 4: {                     // array
                int n = (int) length(minor);
                List<Object> out = new ArrayList<>(Math.min(n, 64));
                for (int i = 0; i < n; i++)
                    out.add(item());
                return out;
            }
            case 5: {                     // map
                int n = (int) length(minor);
                //  Insertion-ordered, because the COSE key's parameters are read
                //  by label and a caller may reasonably want to see them in the
                //  order the authenticator wrote them.
                Map<Object, Object> out = new LinkedHashMap<>();
                for (int i = 0; i < n; i++) {
                    Object k = item();
                    out.put(k, item());
                }
                return out;
            }
            case 7:                       // simple values
                switch (minor) {
                    case 20: return Boolean.FALSE;
                    case 21: return Boolean.TRUE;
                    case 22: return null;
                    default: throw new Exception("Unsupported CBOR simple value " + minor + ".");
                }
            default:
                //  Major type 6 is a semantic tag.  Nothing WebAuthn sends here
                //  uses one, and silently unwrapping tags would mean accepting
                //  input this was never meant to read.
                throw new Exception("Unsupported CBOR major type " + major + ".");
        }
    }

    private long length(int minor) throws Exception {
        if (minor < 24)
            return minor;
        switch (minor) {
            case 24: return u8();
            case 25: return (u8() << 8) | u8();
            case 26: return ((long) u8() << 24) | ((long) u8() << 16) | ((long) u8() << 8) | u8();
            case 27: {
                long v = 0;
                for (int i = 0; i < 8; i++)
                    v = (v << 8) | u8();
                if (v < 0)
                    throw new Exception("CBOR length does not fit in a signed long.");
                return v;
            }
            default:
                //  31 is indefinite length.  Authenticators do not use it, and
                //  supporting it would add a streaming mode for no purpose.
                throw new Exception("Unsupported CBOR length encoding " + minor + ".");
        }
    }

    private int u8() throws Exception {
        if (pos >= data.length)
            throw new Exception("CBOR data ended unexpectedly.");
        return data[pos++] & 0xff;
    }

    private byte[] bytes(int n) throws Exception {
        if (n < 0 || pos + n > data.length)
            throw new Exception("CBOR string length runs past the end of the data.");
        byte[] out = new byte[n];
        System.arraycopy(data, pos, out, 0, n);
        pos += n;
        return out;
    }
}
