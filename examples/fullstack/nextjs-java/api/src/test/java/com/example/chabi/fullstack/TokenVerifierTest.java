package com.example.chabi.fullstack;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.example.chabi.fullstack.chabi.ChabiError;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Access-token verification, one test per rule of CONTRACT.md section 4.3. */
class TokenVerifierTest {

    final Stack st = new Stack();

    void refused(String token, String code) {
        assertThatThrownBy(() -> st.verifier.forApi(token))
                .isInstanceOf(ChabiError.class)
                .hasFieldOrPropertyWithValue("code", code)
                .hasFieldOrPropertyWithValue("status", 401);
    }

    @Test
    void acceptsAGoodToken() {
        TokenVerifier.Claims c = st.verifier.forSession(st.keys.tokenWith());
        assertThat(c.sub()).isEqualTo("user-1");
        assertThat(c.sid()).isEqualTo("sess-1");
        assertThat(c.email()).isEqualTo("ada@example.com");
        assertThat(c.roles()).containsExactly("reader");
        assertThat(c.permissions()).containsExactly("notes:read");
    }

    // Rule 1: a compact JWS whose alg is the pinned one and whose kid is set.
    @Test
    void rule1NotACompactJws() {
        refused("not-a-token", "invalid_token");
        refused(st.keys.tokenWith() + ".x", "invalid_token");
        refused("", "invalid_token");
    }

    @Test
    void rule1AnotherAlgorithm() {
        // Signed by the right key with RS256 while RS512 is pinned and the key set says RS512.
        refused(st.keys.token(st.keys.claims(), "RS256", "k1"), "invalid_token");
    }

    @Test
    void rule1AlgNone() {
        String[] parts = st.keys.tokenWith().split("\\.");
        String header = Base64.getUrlEncoder().withoutPadding().encodeToString("{\"alg\":\"none\",\"kid\":\"k1\"}".getBytes());
        refused(header + "." + parts[1] + ".", "invalid_token");
        refused(header + "." + parts[1] + "." + parts[2], "invalid_token");
    }

    @Test
    void rule1MissingKid() {
        refused(st.keys.token(st.keys.claims(), "RS512", null), "invalid_token");
    }

    // Rule 2: the key with that kid, kty RSA and the pinned alg.
    @Test
    void rule2KeyForAnotherAlgorithm() {
        st.keys.jwksAlg = "RS256";
        refused(st.keys.tokenWith(), "invalid_token");
    }

    @Test
    void rule2KeyWithoutAlg() {
        st.keys.jwksAlg = null;
        refused(st.keys.tokenWith(), "invalid_token");
    }

    @Test
    void rule2UnknownKid() {
        refused(st.keys.token(st.keys.claims(), "RS512", "k2"), "invalid_token");
    }

    // Rule 3: the signature.
    @Test
    void rule3Signature() {
        String[] p = st.keys.tokenWith().split("\\.");
        String other = st.keys.tokenWith("sub", "user-2").split("\\.")[1];
        refused(p[0] + "." + other + "." + p[2], "invalid_token");
        byte[] sig = Base64.getUrlDecoder().decode(p[2]);
        sig[10] ^= 1;
        refused(p[0] + "." + p[1] + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(sig), "invalid_token");
    }

    // Rule 4: exp and nbf, with 5 seconds of leeway.
    @Test
    void rule4Expired() {
        refused(st.keys.tokenWith("exp", st.now() - 5), "token_expired");
        st.verifier.forApi(st.keys.tokenWith("exp", st.now() - 4));
    }

    @Test
    void rule4MissingExp() {
        refused(st.keys.tokenWith("exp", null), "invalid_token");
    }

    @Test
    void rule4NotYetValid() {
        refused(st.keys.tokenWith("nbf", st.now() + 6), "invalid_token");
        st.verifier.forApi(st.keys.tokenWith("nbf", st.now() + 5));
    }

    // Rule 5: the issuer.
    @Test
    void rule5Issuer() {
        refused(st.keys.tokenWith("iss", "https://chabi.test/"), "invalid_token");
        refused(st.keys.tokenWith("iss", "https://evil.test"), "invalid_token");
        refused(st.keys.tokenWith("iss", null), "invalid_token");
    }

    // Rule 6: the audience.
    @Test
    void rule6Audience() {
        refused(st.keys.tokenWith("aud", "client-other"), "invalid_token");
        refused(st.keys.tokenWith("aud", null), "invalid_token");
        refused(st.keys.tokenWith("aud", List.of("client-other")), "invalid_token");
        st.verifier.forApi(st.keys.tokenWith("aud", List.of("client-other", TestKeys.CLIENT_ID)));
    }

    @Test
    void rule6ApiAudiencesAcceptsEveryListedClient() {
        st.verifier.forApi(st.keys.tokenWith("aud", TestKeys.MOBILE_CLIENT_ID));
        // The session cookie only takes tokens issued to the BFF's own application.
        assertThatThrownBy(() -> st.verifier.forSession(st.keys.tokenWith("aud", TestKeys.MOBILE_CLIENT_ID)))
                .hasFieldOrPropertyWithValue("code", "invalid_token");
    }

    @Test
    void rule6ApiAudiencesDefaultsToTheClientId() {
        Map<String, String> s = Stack.settings();
        s.remove("API_AUDIENCES");
        Stack only = new Stack(Map.of("API_AUDIENCES", TestKeys.CLIENT_ID));
        assertThat(Config.from(s).apiAudiences()).containsExactly(TestKeys.CLIENT_ID);
        assertThatThrownBy(() -> only.verifier.forApi(only.keys.tokenWith("aud", TestKeys.MOBILE_CLIENT_ID)))
                .hasFieldOrPropertyWithValue("code", "invalid_token");
    }

    // Rule 7: token_use is access.
    @Test
    void rule7TokenUse() {
        refused(st.keys.tokenWith("token_use", "id"), "invalid_token");
        refused(st.keys.tokenWith("token_use", null), "invalid_token");
    }

    // Rule 8: sub and sid are non-empty strings.
    @Test
    void rule8SubAndSid() {
        refused(st.keys.tokenWith("sub", ""), "invalid_token");
        refused(st.keys.tokenWith("sub", null), "invalid_token");
        refused(st.keys.tokenWith("sid", null), "invalid_token");
        refused(st.keys.tokenWith("sid", ""), "invalid_token");
        refused(st.keys.tokenWith("sid", 5), "invalid_token");
    }

    @Test
    void keySetIsCachedAndUnknownKidsRefetchAtMostEvery30Seconds() {
        st.verifier.forApi(st.keys.tokenWith());
        st.verifier.forApi(st.keys.tokenWith());
        assertThat(st.keys.fetches.get()).isEqualTo(1);
        String unknown = st.keys.token(st.keys.claims(), "RS512", "k2");
        refused(unknown, "invalid_token");
        refused(unknown, "invalid_token");
        // The first fetch was just now, so the unknown kid waits for the 30-second limit.
        assertThat(st.keys.fetches.get()).isEqualTo(1);
        st.clock.advance(Duration.ofSeconds(30));
        refused(unknown, "invalid_token");
        assertThat(st.keys.fetches.get()).isEqualTo(2);
        refused(unknown, "invalid_token");
        assertThat(st.keys.fetches.get()).isEqualTo(2);
        st.clock.advance(Duration.ofMinutes(5));
        st.verifier.forApi(st.keys.tokenWith("exp", st.now() + 60));
        assertThat(st.keys.fetches.get()).isEqualTo(3);
    }
}
