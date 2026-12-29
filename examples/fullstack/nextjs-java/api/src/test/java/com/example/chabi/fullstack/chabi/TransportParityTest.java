package com.example.chabi.fullstack.chabi;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import com.example.chabi.fullstack.chabi.ChabiClient.ClientMeta;
import java.util.Map;
import java.util.function.Supplier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

/**
 * Review focus 3: invalid_credentials, mfa_required (with its token), refresh_token_reused and
 * rate_limited (with retry_after_seconds) reach the caller with the same code, status and details
 * from REST, GraphQL and gRPC. Each transport fails the same way a real Chabi does (section 8.4).
 */
class TransportParityTest {

    interface Fixture {
        ChabiClient client();

        /** The next call fails with Chabi's code (and gRPC status) and these details. */
        void fail(String code, int grpcCode, int httpStatus, Map<String, String> details);
    }

    FakeGrpcChabi grpc;
    Fixture rest;
    Fixture graphql;
    Fixture grpcFixture;

    @BeforeEach
    void setUp() throws Exception {
        RestClient.Builder rb = RestClient.builder();
        MockRestServiceServer rs = MockRestServiceServer.bindTo(rb).build();
        RestChabiClient restClient = new RestChabiClient(rb, "https://chabi.test", "id", "secret");
        rest = new Fixture() {
            public ChabiClient client() { return restClient; }
            public void fail(String code, int g, int h, Map<String, String> d) {
                rs.reset();
                rs.expect(requestTo("https://chabi.test/api/v1/auth/login")).andRespond(withStatus(HttpStatus.valueOf(h))
                        .contentType(MediaType.APPLICATION_JSON)
                        .body("{\"error\":{\"code\":\"" + code + "\",\"message\":\"m\",\"details\":" + json(d) + "}}"));
            }
        };
        RestClient.Builder gb = RestClient.builder();
        MockRestServiceServer gs = MockRestServiceServer.bindTo(gb).build();
        GraphqlChabiClient gqlClient = new GraphqlChabiClient(gb, "https://chabi.test", "id", "secret");
        graphql = new Fixture() {
            public ChabiClient client() { return gqlClient; }
            public void fail(String code, int g, int h, Map<String, String> d) {
                gs.reset();
                gs.expect(requestTo("https://chabi.test/graphql")).andRespond(withSuccess("{\"errors\":[{\"message\":\"m\","
                        + "\"extensions\":{\"code\":\"" + code + "\",\"details\":" + json(d) + "}}],\"data\":null}",
                        MediaType.APPLICATION_JSON));
            }
        };
        grpc = new FakeGrpcChabi();
        GrpcChabiClient grpcClient = new GrpcChabiClient(grpc.channel, "id", "secret");
        grpcFixture = new Fixture() {
            public ChabiClient client() { return grpcClient; }
            public void fail(String code, int g, int h, Map<String, String> d) { grpc.fail(g, code, d); }
        };
    }

    @AfterEach
    void tearDown() throws Exception {
        grpc.close();
    }

    static String json(Map<String, String> d) {
        StringBuilder b = new StringBuilder("{");
        d.forEach((k, v) -> b.append(b.length() > 1 ? "," : "").append('"').append(k).append("\":\"").append(v).append('"'));
        return b.append('}').toString();
    }

    private void expect(String code, int status, int grpcCode, int httpStatus, Map<String, String> details) {
        for (Fixture f : new Fixture[] {rest, graphql, grpcFixture}) {
            f.fail(code, grpcCode, httpStatus, details);
            assertThatThrownBy(() -> f.client().login("a@example.com", "pw", ClientMeta.NONE))
                    .as(f.client().name())
                    .isInstanceOfSatisfying(ChabiError.class, e -> {
                        assertThat(e.code()).isEqualTo(code);
                        assertThat(e.status()).isEqualTo(status);
                        assertThat(e.details()).isEqualTo(details);
                    });
        }
    }

    @Test
    void invalidCredentials() {
        expect("invalid_credentials", 401, 16, 401, Map.of());
    }

    @Test
    void mfaRequiredWithItsToken() {
        expect("mfa_required", 401, 16, 401, Map.of("mfa_token", "mt-1", "expires_in", "300"));
    }

    @Test
    void refreshTokenReused() {
        expect("refresh_token_reused", 401, 16, 401, Map.of());
    }

    @Test
    void rateLimitedWithRetryAfter() {
        expect("rate_limited", 429, 8, 429, Map.of("retry_after_seconds", "42"));
    }

    @Test
    void anUnknownCodeIsUpstreamOnEveryTransport() {
        for (Fixture f : new Fixture[] {rest, graphql, grpcFixture}) {
            f.fail("something_new", 13, 500, Map.of());
            assertThatThrownBy(() -> f.client().login("a", "b", ClientMeta.NONE)).as(f.client().name())
                    .hasFieldOrPropertyWithValue("code", "upstream_error");
        }
    }
}
