package com.tuxdom.sso;

import org.kissweb.database.Connection;
import org.kissweb.database.Record;
import org.kissweb.json.JSONArray;
import org.kissweb.json.JSONObject;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.UUID;

/**
 * The key that signs id_tokens, and the JWKS that lets applications check them.
 * <br><br>
 * <b>RSA, not the Ed25519 key this system already has.</b> Policy documents are
 * signed with Ed25519 because both ends are this project's own code. An
 * id_token is verified by somebody else's OIDC library, and RS256 is the one
 * algorithm every such library supports. Choosing the elegant algorithm here
 * would mean every application that wants to use this identity server first has
 * to find a library that agrees with us, which is the opposite of what single
 * sign-on is for.
 * <br><br>
 * <b>The key lives in the database, not a file.</b> Two servers sharing a
 * database then publish the same JWKS and can each validate tokens the other
 * issued. A key on local disk would make a second server a silent
 * authentication failure for every application holding a cached JWKS.
 */
public class OidcKeys {

    private static final int KEY_BITS = 2048;

    private OidcKeys() {
    }

    /** A key pair with the identifier that appears in every token header. */
    public static class Keys {
        public final String     kid;
        public final PrivateKey privateKey;
        public final PublicKey  publicKey;

        Keys(String kid, PrivateKey privateKey, PublicKey publicKey) {
            this.kid = kid;
            this.privateKey = privateKey;
            this.publicKey = publicKey;
        }
    }

    /**
     * The signing key, generating one on first use.
     *
     * @param db the database connection
     * @return the key pair
     * @throws Exception on key or database error
     */
    public static synchronized Keys current(Connection db) throws Exception {
        Record r = db.fetchOne("select * from oidc_key order by oidc_key_id");
        if (r == null) {
            KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");
            g.initialize(KEY_BITS);
            KeyPair pair = g.generateKeyPair();
            String kid = UUID.randomUUID().toString().replace("-", "").substring(0, 16);

            Record n = db.newRecord("oidc_key");
            n.set("kid", kid);
            n.set("private_pkcs8", Base64.getEncoder().encodeToString(pair.getPrivate().getEncoded()));
            n.set("public_x509", Base64.getEncoder().encodeToString(pair.getPublic().getEncoded()));
            n.addRecord();
            return new Keys(kid, pair.getPrivate(), pair.getPublic());
        }

        KeyFactory kf = KeyFactory.getInstance("RSA");
        PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(
            Base64.getDecoder().decode(r.getString("private_pkcs8"))));
        PublicKey pub = kf.generatePublic(new X509EncodedKeySpec(
            Base64.getDecoder().decode(r.getString("public_x509"))));
        return new Keys(r.getString("kid"), priv, pub);
    }

    /**
     * The JWKS document applications fetch to verify tokens.
     *
     * @param db the database connection
     * @return the JWKS
     * @throws Exception on key or database error
     */
    public static JSONObject jwks(Connection db) throws Exception {
        Keys keys = current(db);
        RSAPublicKey pub = (RSAPublicKey) keys.publicKey;

        JSONObject k = new JSONObject();
        k.put("kty", "RSA");
        k.put("use", "sig");
        k.put("alg", "RS256");
        k.put("kid", keys.kid);
        k.put("n", b64u(pub.getModulus()));
        k.put("e", b64u(pub.getPublicExponent()));

        JSONArray arr = new JSONArray();
        arr.put(k);
        JSONObject out = new JSONObject();
        out.put("keys", arr);
        return out;
    }

    /**
     * A positive integer as base64url, without the sign byte.
     * <br><br>
     * BigInteger.toByteArray prepends a zero byte whenever the high bit is set,
     * so that the value reads as positive. JWKS wants the raw unsigned bytes,
     * and leaving that byte in produces a modulus one byte too long -- which
     * many libraries accept silently and then fail to verify a signature that
     * is perfectly good.
     */
    private static String b64u(BigInteger v) {
        byte[] b = v.toByteArray();
        if (b.length > 1 && b[0] == 0) {
            byte[] trimmed = new byte[b.length - 1];
            System.arraycopy(b, 1, trimmed, 0, trimmed.length);
            b = trimmed;
        }
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }
}
