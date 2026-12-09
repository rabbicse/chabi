package com.example.chabi.fullstack;

import com.example.chabi.fullstack.chabi.ChabiError;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.proc.JWSKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import java.security.Key;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import org.springframework.security.oauth2.jwt.MappedJwtClaimSetConverter;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

/**
 * Verifies Chabi access tokens locally (CONTRACT.md section 4.3), in order: a compact JWS with
 * the pinned alg and a kid; the key with that kid, kty RSA and the pinned alg; the signature;
 * exp and nbf with 5 seconds of leeway; iss; aud; token_use; sub and sid.
 *
 * <p>Two decoders share one key set: the session cookie's token must be for CHABI_CLIENT_ID,
 * a bearer token of /api for any entry of API_AUDIENCES.
 */
public final class TokenVerifier {

    /** The verified claims the backend uses. */
    public record Claims(String sub, String sid, String email, List<String> roles, List<String> permissions) {
        public boolean can(String permission) {
            return permissions.contains(permission);
        }

        public boolean is(String role) {
            return roles.contains(role);
        }
    }

    static final Duration LEEWAY = Duration.ofSeconds(5);
    private static final String EXPIRED = "token_expired";
    private static final String INVALID = "invalid_token";
    private static final Pattern COMPACT = Pattern.compile("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+");

    private final NimbusJwtDecoder session;
    private final NimbusJwtDecoder api;

    public TokenVerifier(Config cfg, Jwks jwks, Clock clock) {
        this.session = decoder(cfg, jwks, clock, Set.of(cfg.clientId()));
        this.api = decoder(cfg, jwks, clock, Set.copyOf(cfg.apiAudiences()));
    }

    /** The session cookie's access token: audience CHABI_CLIENT_ID. */
    public Claims forSession(String token) {
        return verify(session, token);
    }

    /** A bearer token of /api: audience any entry of API_AUDIENCES. */
    public Claims forApi(String token) {
        return verify(api, token);
    }

    private static Claims verify(NimbusJwtDecoder decoder, String token) {
        // Rule 1, first half: three base64url parts (no JWE, no unsecured JWT).
        if (token == null || !COMPACT.matcher(token).matches()) {
            throw invalid(INVALID);
        }
        Jwt jwt;
        try {
            jwt = decoder.decode(token);
        } catch (JwtValidationException e) {
            String first = e.getErrors().stream().findFirst().map(OAuth2Error::getErrorCode).orElse(INVALID);
            throw invalid(EXPIRED.equals(first) ? EXPIRED : INVALID);
        } catch (JwtException e) {
            if (e.getCause() instanceof ChabiError c) {
                throw c;
            }
            throw invalid(INVALID);
        } catch (ChabiError e) {
            throw e;
        } catch (RuntimeException e) {
            throw invalid(INVALID);
        }
        Map<String, Object> c = jwt.getClaims();
        return new Claims((String) c.get("sub"), (String) c.get("sid"),
                c.get("email") instanceof String s ? s : "", strings(c.get("roles")), strings(c.get("permissions")));
    }

    private static ChabiError invalid(String code) {
        return new ChabiError(401, code, EXPIRED.equals(code) ? "the access token has expired" : "the access token is not valid");
    }

    private static List<String> strings(Object v) {
        List<String> out = new ArrayList<>();
        if (v instanceof List<?> l) {
            for (Object o : l) {
                if (o instanceof String s) {
                    out.add(s);
                }
            }
        }
        return List.copyOf(out);
    }

    private static NimbusJwtDecoder decoder(Config cfg, Jwks jwks, Clock clock, Set<String> audiences) {
        JWSAlgorithm pinned = JWSAlgorithm.parse(cfg.alg());
        DefaultJWTProcessor<SecurityContext> p = new DefaultJWTProcessor<>();
        // Chabi's tokens may carry any typ; the claims are checked by the validators below.
        p.setJWSTypeVerifier((type, ctx) -> {});
        // Rules 1 and 2: the header's alg is the pinned one, its kid is set, and the key set has
        // an RSA key with that kid for the pinned alg. Rule 3 (the signature) is Nimbus's.
        JWSKeySelector<SecurityContext> keys = (header, ctx) -> {
            String kid = header.getKeyID();
            if (!pinned.equals(header.getAlgorithm()) || kid == null || kid.isEmpty()) {
                return List.of();
            }
            return jwks.key(kid).<List<Key>>map(List::of).orElse(List.of());
        };
        p.setJWSKeySelector(keys);
        p.setJWTClaimsSetVerifier((claims, ctx) -> {});

        NimbusJwtDecoder d = new NimbusJwtDecoder(p);
        // Claims stay as Chabi sent them, so the validators see their real types.
        Converter<Object, Object> same = v -> v;
        d.setClaimSetConverter(MappedJwtClaimSetConverter.withDefaults(Map.of(
                "iss", same, "aud", same, "sub", same, "sid", same, "token_use", same,
                "iat", v -> null, "exp", TokenVerifier::instant, "nbf", TokenVerifier::instant)));
        d.setJwtValidator(new DelegatingOAuth2TokenValidator<>(List.of(
                times(clock), issuer(cfg.issuer()), audience(audiences), tokenUse(), subject())));
        return d;
    }

    private static Object instant(Object v) {
        // Nimbus has already parsed exp and nbf as NumericDate; anything else is refused. The
        // converter also runs for an absent claim, which stays absent.
        if (v == null) {
            return null;
        }
        if (v instanceof Instant i) {
            return i;
        }
        if (v instanceof java.util.Date d) {
            return d.toInstant();
        }
        if (v instanceof Number n && !(v instanceof Double || v instanceof Float)) {
            return Instant.ofEpochSecond(n.longValue());
        }
        if (v instanceof Double || v instanceof Float) {
            return Instant.ofEpochSecond((long) Math.floor(((Number) v).doubleValue()));
        }
        throw new IllegalArgumentException("not a NumericDate");
    }

    private static OAuth2TokenValidatorResult fail(String code) {
        return OAuth2TokenValidatorResult.failure(new OAuth2Error(code));
    }

    // Rule 4: exp is present and now < exp + 5 s; nbf, when present, nbf - 5 s <= now.
    private static OAuth2TokenValidator<Jwt> times(Clock clock) {
        return jwt -> {
            Instant now = clock.instant();
            Object exp = jwt.getClaims().get("exp");
            if (!(exp instanceof Instant e)) {
                return fail(INVALID);
            }
            if (!now.isBefore(e.plus(LEEWAY))) {
                return fail(EXPIRED);
            }
            Object nbf = jwt.getClaims().get("nbf");
            if (nbf != null && (!(nbf instanceof Instant n) || n.minus(LEEWAY).isAfter(now))) {
                return fail(INVALID);
            }
            return OAuth2TokenValidatorResult.success();
        };
    }

    // Rule 5: iss equals CHABI_ISSUER exactly.
    private static OAuth2TokenValidator<Jwt> issuer(String issuer) {
        return jwt -> issuer.equals(jwt.getClaims().get("iss")) ? OAuth2TokenValidatorResult.success() : fail(INVALID);
    }

    // Rule 6: aud, a string or an array of strings, contains an expected audience.
    private static OAuth2TokenValidator<Jwt> audience(Set<String> expected) {
        return jwt -> {
            Object aud = jwt.getClaims().get("aud");
            if (aud instanceof String s && expected.contains(s)) {
                return OAuth2TokenValidatorResult.success();
            }
            if (aud instanceof List<?> l && l.stream().allMatch(o -> o instanceof String)
                    && l.stream().anyMatch(expected::contains)) {
                return OAuth2TokenValidatorResult.success();
            }
            return fail(INVALID);
        };
    }

    // Rule 7: token_use is access (ID tokens carry id).
    private static OAuth2TokenValidator<Jwt> tokenUse() {
        return jwt -> "access".equals(jwt.getClaims().get("token_use")) ? OAuth2TokenValidatorResult.success() : fail(INVALID);
    }

    // Rule 8: sub and sid are non-empty strings.
    private static OAuth2TokenValidator<Jwt> subject() {
        return jwt -> {
            Object sub = jwt.getClaims().get("sub");
            Object sid = jwt.getClaims().get("sid");
            return sub instanceof String a && !a.isEmpty() && sid instanceof String b && !b.isEmpty()
                    ? OAuth2TokenValidatorResult.success()
                    : fail(INVALID);
        };
    }
}
