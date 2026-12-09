package com.example.chabi.fullstack;

import com.example.chabi.fullstack.chabi.ChabiError;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyType;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.function.Supplier;

/**
 * Chabi's signing keys (CONTRACT.md section 4.3 rule 2): fetched from
 * CHABI_URL/.well-known/jwks.json over HTTP whatever the transport, cached for 5 minutes; an
 * unknown kid triggers a refetch at most once every 30 seconds. A key is used only when its kty
 * is RSA and its alg is the pinned algorithm.
 */
public final class Jwks {

    static final Duration TTL = Duration.ofMinutes(5);
    static final Duration MIN_REFETCH = Duration.ofSeconds(30);

    private final Supplier<String> fetch;
    private final Clock clock;
    private final JWSAlgorithm alg;

    private JWKSet set;
    private Instant fetchedAt;
    private Instant lastAttempt;

    /**
     * @param fetch returns the key set document; throws when Chabi cannot be reached
     * @param alg the pinned algorithm, RS256, RS384 or RS512
     */
    public Jwks(Supplier<String> fetch, Clock clock, String alg) {
        this.fetch = fetch;
        this.clock = clock;
        this.alg = JWSAlgorithm.parse(alg);
    }

    /**
     * The RSA key with this kid for the pinned algorithm, or empty when there is none. Throws
     * {@code chabi_unavailable} when no key set could be fetched at all.
     */
    public synchronized Optional<RSAPublicKey> key(String kid) {
        Instant now = clock.instant();
        if ((set == null || !now.isBefore(fetchedAt.plus(TTL))) && mayFetch(now)) {
            refetch(now);
        }
        if (set == null) {
            throw ChabiError.unavailable("Chabi's signing keys could not be fetched");
        }
        JWK k = set.getKeyByKeyId(kid);
        if (k == null && mayFetch(now)) {
            refetch(now);
            k = set.getKeyByKeyId(kid);
        }
        if (k == null || !KeyType.RSA.equals(k.getKeyType()) || !alg.equals(k.getAlgorithm())) {
            return Optional.empty();
        }
        try {
            return Optional.of(k.toRSAKey().toRSAPublicKey());
        } catch (JOSEException e) {
            return Optional.empty();
        }
    }

    private boolean mayFetch(Instant now) {
        return lastAttempt == null || !now.isBefore(lastAttempt.plus(MIN_REFETCH));
    }

    private void refetch(Instant now) {
        lastAttempt = now;
        try {
            set = JWKSet.parse(fetch.get());
            fetchedAt = now;
        } catch (Exception e) {
            // Keep the keys we have; without any, key() reports Chabi as unavailable.
        }
    }
}
