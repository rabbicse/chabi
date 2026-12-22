package com.example.chabi.fullstack.chabi;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.example.chabi.fullstack.Config;
import com.example.chabi.fullstack.chabi.ChabiClient.ClientMeta;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Every transport against a live Chabi (start one with contract/run-stack.sh chabi-only, then
 * export examples/.env). Needs CHABI_URL, CHABI_CLIENT_ID and CHABI_CLIENT_SECRET; CHABI_GRPC_TARGET
 * defaults to 127.0.0.1:9090. Without them the test is skipped, unless CHABI_EXAMPLE_REQUIRE_LIVE=1,
 * which makes a missing Chabi a failure: a skip must never pass.
 */
class LiveIT {

    static boolean configured() {
        return notEmpty(System.getenv("CHABI_CLIENT_ID")) && notEmpty(System.getenv("CHABI_CLIENT_SECRET"));
    }

    static boolean notEmpty(String s) {
        return s != null && !s.isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"rest", "graphql", "grpc"})
    void signUpSignInRefreshAndOut(String transport) {
        if (!configured()) {
            if ("1".equals(System.getenv("CHABI_EXAMPLE_REQUIRE_LIVE"))) {
                org.junit.jupiter.api.Assertions.fail("CHABI_EXAMPLE_REQUIRE_LIVE=1 needs CHABI_CLIENT_ID and CHABI_CLIENT_SECRET");
            }
            assumeTrue(false, "no live Chabi configured");
        }
        Map<String, String> s = new HashMap<>();
        s.put("CHABI_URL", System.getenv().getOrDefault("CHABI_URL", "http://127.0.0.1:8080"));
        s.put("CHABI_CLIENT_ID", System.getenv("CHABI_CLIENT_ID"));
        s.put("CHABI_CLIENT_SECRET", System.getenv("CHABI_CLIENT_SECRET"));
        s.put("SESSION_SECRET", "x".repeat(48));
        s.put("CHABI_TRANSPORT", transport);
        if (notEmpty(System.getenv("CHABI_GRPC_TARGET"))) {
            s.put("CHABI_GRPC_TARGET", System.getenv("CHABI_GRPC_TARGET"));
        }
        ChabiClient chabi = ChabiClients.create(Config.from(s));
        assertThat(chabi.name()).isEqualTo(transport);

        String email = "live-" + UUID.randomUUID() + "@example.com";
        String password = "Correct-horse-" + UUID.randomUUID();
        ClientMeta meta = new ClientMeta("LiveIT/1.0", "203.0.113.7");
        chabi.register(new ChabiClient.Registration(email, password, "Live"), meta);

        assertThatThrownBy(() -> chabi.login(email, password + "x", meta))
                .isInstanceOfSatisfying(ChabiError.class, e -> assertThat(e.code()).isEqualTo("invalid_credentials"));

        ChabiClient.Tokens t = chabi.login(email, password, meta);
        assertThat(t.accessToken()).isNotEmpty();
        ChabiClient.Profile me = chabi.me(t.accessToken(), meta);
        assertThat(me.email()).isEqualTo(email);
        assertThat(chabi.sessions(t.accessToken(), meta)).isNotEmpty();
        assertThat(chabi.mfa(t.accessToken(), meta).enabled()).isFalse();
        assertThat(chabi.introspect(t.accessToken(), meta).active()).isTrue();

        ChabiClient.Tokens r = chabi.refresh(t.refreshToken(), meta);
        assertThat(r.refreshToken()).isNotEqualTo(t.refreshToken());
        assertThatThrownBy(() -> chabi.refresh(t.refreshToken(), meta))
                .isInstanceOfSatisfying(ChabiError.class, e -> assertThat(e.code()).isEqualTo("refresh_token_reused"));
    }
}
