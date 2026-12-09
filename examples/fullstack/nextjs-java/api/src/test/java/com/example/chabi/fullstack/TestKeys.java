package com.example.chabi.fullstack;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

/** An RSA signing key, its key set and access tokens shaped like Chabi's. */
final class TestKeys {

    static final String ISSUER = "https://chabi.test";
    static final String CLIENT_ID = "client-web";
    static final String MOBILE_CLIENT_ID = "client-mobile";

    final RSAKey key;
    /** The algorithm the key set says the key is for. */
    String jwksAlg = "RS512";
    String kty = "RSA";
    final AtomicInteger fetches = new AtomicInteger();
    private final Clock clock;

    TestKeys(Clock clock) {
        this.clock = clock;
        try {
            key = new RSAKeyGenerator(2048).keyID("k1").keyUse(KeyUse.SIGNATURE).generate();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The key set Chabi would serve. */
    String jwks() {
        fetches.incrementAndGet();
        Map<String, Object> jwk = new LinkedHashMap<>(key.toPublicJWK().toJSONObject());
        if (jwksAlg == null) {
            jwk.remove("alg");
        } else {
            jwk.put("alg", jwksAlg);
        }
        jwk.put("kty", kty);
        return JSONObjectUtils.toJSONString(Map.of("keys", List.of(jwk)));
    }

    /** Default claims of a user access token for the web application. */
    Map<String, Object> claims() {
        long now = clock.instant().getEpochSecond();
        Map<String, Object> c = new LinkedHashMap<>();
        c.put("iss", ISSUER);
        c.put("aud", CLIENT_ID);
        c.put("token_use", "access");
        c.put("sub", "user-1");
        c.put("sid", "sess-1");
        c.put("email", "ada@example.com");
        c.put("roles", List.of("reader"));
        c.put("permissions", List.of("notes:read"));
        c.put("iat", now);
        c.put("exp", now + 900);
        return c;
    }

    String token(Map<String, Object> claims) {
        return token(claims, "RS512", "k1");
    }

    /** Signs claims; a {@code null} value removes the claim, a {@code null} kid leaves it out. */
    String token(Map<String, Object> claims, String alg, String kid) {
        try {
            JWTClaimsSet.Builder b = new JWTClaimsSet.Builder();
            claims.forEach((k, v) -> {
                if (v != null) {
                    b.claim(k, v);
                }
            });
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.parse(alg)).keyID(kid).build(), b.build());
            jwt.sign(new RSASSASigner(key));
            return jwt.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException(e);
        }
    }

    /** A user token for the web application with some claims changed. */
    String tokenWith(Object... kv) {
        Map<String, Object> c = claims();
        for (int i = 0; i < kv.length; i += 2) {
            c.put((String) kv[i], kv[i + 1]);
        }
        return token(c);
    }
}
