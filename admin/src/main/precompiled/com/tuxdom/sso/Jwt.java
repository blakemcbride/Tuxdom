package com.tuxdom.sso;

import org.kissweb.json.JSONObject;

import java.nio.charset.StandardCharsets;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.Base64;

/**
 * Signing an id_token.
 * <br><br>
 * A JWT is three base64url segments joined by dots: header, payload, and a
 * signature over the first two. There is no parsing here and no verification,
 * because this server only ever issues them -- the applications verify. Writing
 * a verifier that is never exercised would be writing a security-critical code
 * path that nothing tests.
 */
public class Jwt {

    private Jwt() {
    }

    /**
     * Sign a set of claims as an RS256 JWT.
     *
     * @param claims the payload
     * @param keys   the signing key
     * @return the compact serialization
     * @throws Exception on signing error
     */
    public static String signRs256(JSONObject claims, OidcKeys.Keys keys) throws Exception {
        JSONObject header = new JSONObject();
        header.put("alg", "RS256");
        header.put("typ", "JWT");
        //  The kid matters: an application caches the JWKS, and without a key id
        //  it has to guess which key to try when the set holds more than one.
        header.put("kid", keys.kid);

        String signingInput = b64u(header.toString()) + "." + b64u(claims.toString());

        Signature sig = Signature.getInstance("SHA256withRSA");
        sig.initSign(keys.privateKey);
        sig.update(signingInput.getBytes(StandardCharsets.UTF_8));
        String signature = Base64.getUrlEncoder().withoutPadding().encodeToString(sig.sign());

        return signingInput + "." + signature;
    }

    private static String b64u(String s) {
        return Base64.getUrlEncoder().withoutPadding()
                     .encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }
}
