package com.example.chabi.fullstack.chabi;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.headerDoesNotExist;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withException;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withRawStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import com.example.chabi.fullstack.chabi.ChabiClient.ClientMeta;
import java.io.IOException;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

/** The REST client against a fake Chabi (CONTRACT.md sections 4.4, 4.8, 8.4 and 10). */
class RestChabiClientTest {

    static final String BASE = "https://chabi.test";
    static final ClientMeta META = new ClientMeta("Browser/1.0", "203.0.113.9");
    static final String TOKENS = "{\"data\":{\"access_token\":\"at\",\"expires_in\":900,\"refresh_token\":\"rt\","
            + "\"refresh_expires_in\":86400,\"session_id\":\"sid-1\",\"token_type\":\"Bearer\"},\"meta\":{}}";

    MockRestServiceServer server;
    RestChabiClient client;
    String secret;
    String basic;

    @BeforeEach
    void setUp() {
        RestClient.Builder b = RestClient.builder();
        server = MockRestServiceServer.bindTo(b).build();
        secret = "s3crét:" + System.nanoTime();
        basic = "Basic " + Base64.getEncoder().encodeToString(("client-web:" + secret).getBytes(StandardCharsets.UTF_8));
        client = new RestChabiClient(b, BASE, "client-web", secret);
    }

    @Test
    void name() {
        assertThat(client.name()).isEqualTo("rest");
    }

    @Test
    void loginIsAnAppCallWithTheBrowsersAddressAndAgent() {
        server.expect(requestTo(BASE + "/api/v1/auth/login")).andExpect(method(HttpMethod.POST))
                .andExpect(header("Authorization", basic))
                .andExpect(header("X-Forwarded-For", "203.0.113.9"))
                .andExpect(header("User-Agent", "Browser/1.0"))
                .andExpect(headerDoesNotExist("Cookie"))
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(content().json("{\"email\":\"ada@example.com\",\"password\":\"pw\"}", true))
                .andRespond(withSuccess(TOKENS, MediaType.APPLICATION_JSON));
        assertThat(client.login("ada@example.com", "pw", META))
                .isEqualTo(new ChabiClient.Tokens("at", 900, "rt", 86400, "sid-1"));
        server.verify();
    }

    @Test
    void userCallsCarryTheBearerTokenOnly() {
        server.expect(requestTo(BASE + "/api/v1/users/me")).andExpect(method(HttpMethod.GET))
                .andExpect(header("Authorization", "Bearer access-1"))
                .andExpect(header("X-Forwarded-For", "203.0.113.9"))
                .andExpect(header("User-Agent", "Browser/1.0"))
                .andRespond(withSuccess("{\"data\":{\"id\":\"u1\",\"email\":\"a@example.com\",\"name\":\"Ada\","
                        + "\"roles\":[\"editor\"],\"permissions\":[\"notes:read\"]}}", MediaType.APPLICATION_JSON));
        assertThat(client.me("access-1", META))
                .isEqualTo(new ChabiClient.Profile("u1", "a@example.com", "Ada", List.of("editor"), List.of("notes:read")));
        server.verify();
    }

    @Test
    void everyOperation() {
        server.expect(requestTo(BASE + "/api/v1/auth/register")).andExpect(header("Authorization", basic))
                .andExpect(content().json("{\"email\":\"a@example.com\",\"password\":\"pw\"}", true))
                .andRespond(withStatus(HttpStatus.CREATED).contentType(MediaType.APPLICATION_JSON)
                        .body("{\"data\":{\"id\":\"u1\",\"email\":\"a@example.com\",\"name\":\"\"}}"));
        server.expect(requestTo(BASE + "/api/v1/auth/register"))
                .andExpect(content().json("{\"email\":\"a@example.com\",\"password\":\"pw\",\"name\":\"Ada\"}", true))
                .andRespond(withStatus(HttpStatus.CREATED).contentType(MediaType.APPLICATION_JSON)
                        .body("{\"data\":{\"id\":\"u1\",\"email\":\"a@example.com\",\"name\":\"Ada\"}}"));
        server.expect(requestTo(BASE + "/api/v1/auth/login/mfa")).andExpect(header("Authorization", basic))
                .andExpect(content().json("{\"mfa_token\":\"m\",\"mfa_code\":\"123456\"}", true))
                .andRespond(withSuccess(TOKENS, MediaType.APPLICATION_JSON));
        server.expect(requestTo(BASE + "/api/v1/auth/refresh")).andExpect(header("Authorization", basic))
                .andExpect(content().json("{\"refresh_token\":\"rt\"}", true))
                .andRespond(withSuccess(TOKENS, MediaType.APPLICATION_JSON));
        server.expect(requestTo(BASE + "/api/v1/auth/logout")).andExpect(header("Authorization", basic))
                .andExpect(content().json("{\"refresh_token\":\"rt\"}", true))
                .andRespond(withStatus(HttpStatus.NO_CONTENT));
        server.expect(requestTo(BASE + "/api/v1/auth/introspect")).andExpect(header("Authorization", basic))
                .andExpect(content().json("{\"token\":\"at\"}", true))
                .andRespond(withSuccess("{\"data\":{\"active\":true,\"sub\":\"u1\",\"email\":\"a@example.com\","
                        + "\"roles\":[\"r\"],\"permissions\":[\"p\"],\"sid\":\"sid-1\"}}", MediaType.APPLICATION_JSON));
        server.expect(requestTo(BASE + "/api/v1/users/me/sessions?limit=100")).andExpect(header("Authorization", "Bearer at"))
                .andRespond(withSuccess("{\"data\":[{\"id\":\"s1\",\"ip\":\"10.0.0.1\",\"user_agent\":\"UA\","
                        + "\"created_at\":\"2026-12-09T10:11:12.123456Z\",\"last_seen_at\":\"x\"}],\"meta\":{}}", MediaType.APPLICATION_JSON));
        server.expect(requestTo(BASE + "/api/v1/users/me/sessions/s1")).andExpect(method(HttpMethod.DELETE))
                .andExpect(header("Authorization", "Bearer at"))
                .andRespond(withStatus(HttpStatus.NO_CONTENT));
        server.expect(requestTo(BASE + "/api/v1/users/me/mfa")).andExpect(header("Authorization", "Bearer at"))
                .andRespond(withSuccess("{\"data\":{\"enabled\":true,\"recovery_codes_left\":7}}", MediaType.APPLICATION_JSON));
        server.expect(requestTo(BASE + "/api/v1/users/me/mfa/totp")).andExpect(header("Authorization", "Bearer at"))
                .andExpect(content().json("{\"password\":\"pw\"}", true))
                .andRespond(withSuccess("{\"data\":{\"secret\":\"S\",\"otpauth_uri\":\"otpauth://x\"}}", MediaType.APPLICATION_JSON));
        server.expect(requestTo(BASE + "/api/v1/users/me/mfa/totp/confirm")).andExpect(header("Authorization", "Bearer at"))
                .andExpect(content().json("{\"mfa_code\":\"123456\"}", true))
                .andRespond(withSuccess("{\"data\":{\"recovery_codes\":[\"A\",\"B\"]}}", MediaType.APPLICATION_JSON));

        assertThat(client.register(new ChabiClient.Registration("a@example.com", "pw", ""), META).id()).isEqualTo("u1");
        assertThat(client.register(new ChabiClient.Registration("a@example.com", "pw", "Ada"), META).name()).isEqualTo("Ada");
        assertThat(client.loginMfa("m", "123456", META).accessToken()).isEqualTo("at");
        assertThat(client.refresh("rt", META).sessionId()).isEqualTo("sid-1");
        client.logout("rt", META);
        assertThat(client.introspect("at", META))
                .isEqualTo(new ChabiClient.Introspection(true, "u1", "a@example.com", List.of("r"), List.of("p"), "sid-1"));
        assertThat(client.sessions("at", META))
                .containsExactly(new ChabiClient.Session("s1", "10.0.0.1", "UA", Instant.parse("2026-12-09T10:11:12.123456Z")));
        client.revokeSession("at", "s1", META);
        assertThat(client.mfa("at", META)).isEqualTo(new ChabiClient.MfaStatus(true, 7));
        assertThat(client.beginTotp("at", "pw", META)).isEqualTo(new ChabiClient.TotpSetup("S", "otpauth://x"));
        assertThat(client.confirmTotp("at", "123456", META)).containsExactly("A", "B");
        server.verify();
    }

    @Test
    void mfaRequiredKeepsItsDetails() {
        server.expect(requestTo(BASE + "/api/v1/auth/login")).andRespond(withStatus(HttpStatus.UNAUTHORIZED)
                .contentType(MediaType.APPLICATION_JSON)
                .body("{\"error\":{\"code\":\"mfa_required\",\"message\":\"two-step sign-in required\","
                        + "\"details\":{\"mfa_token\":\"mt\",\"expires_in\":\"300\"}},\"meta\":{\"request_id\":\"r\"}}"));
        assertThatThrownBy(() -> client.login("a@example.com", "pw", META))
                .isInstanceOfSatisfying(ChabiError.class, e -> {
                    assertThat(e.code()).isEqualTo("mfa_required");
                    assertThat(e.details()).containsEntry("mfa_token", "mt").containsEntry("expires_in", "300");
                    assertThat(e.getMessage()).doesNotContain("mt");
                });
    }

    @Test
    void errorStatusComesFromTheContractNotChabi() {
        server.expect(requestTo(BASE + "/api/v1/auth/login")).andRespond(withStatus(HttpStatus.BAD_REQUEST)
                .contentType(MediaType.APPLICATION_JSON)
                .body("{\"error\":{\"code\":\"rate_limited\",\"message\":\"slow\",\"details\":{\"retry_after_seconds\":\"9\"}}}"));
        assertThatThrownBy(() -> client.login("a", "b", META)).isInstanceOfSatisfying(ChabiError.class, e -> {
            assertThat(e.status()).isEqualTo(429);
            assertThat(e.details()).containsEntry("retry_after_seconds", "9");
        });
    }

    @Test
    void unknownCodesAreUpstreamErrors() {
        server.expect(requestTo(BASE + "/api/v1/auth/login")).andRespond(withStatus(HttpStatus.INTERNAL_SERVER_ERROR)
                .contentType(MediaType.APPLICATION_JSON).body("{\"error\":{\"code\":\"internal_error\",\"message\":\"x\"}}"));
        assertThatThrownBy(() -> client.login("a", "b", META)).hasFieldOrPropertyWithValue("code", "upstream_error")
                .hasFieldOrPropertyWithValue("status", 502);
    }

    @Test
    void unreadableAnswers() {
        server.expect(requestTo(BASE + "/api/v1/auth/login")).andRespond(withStatus(HttpStatus.BAD_REQUEST).body("<html>"));
        server.expect(requestTo(BASE + "/api/v1/auth/login")).andRespond(withSuccess("{\"data\":", MediaType.APPLICATION_JSON));
        server.expect(requestTo(BASE + "/api/v1/auth/login")).andRespond(withSuccess("{\"data\":{\"access_token\":5}}", MediaType.APPLICATION_JSON));
        for (int i = 0; i < 3; i++) {
            assertThatThrownBy(() -> client.login("a", "b", META)).hasFieldOrPropertyWithValue("code", "upstream_error");
        }
    }

    @Test
    void noAnswerIsUnavailable() {
        server.expect(requestTo(BASE + "/api/v1/auth/login")).andRespond(withStatus(HttpStatus.BAD_GATEWAY).body("bad gateway"));
        server.expect(requestTo(BASE + "/api/v1/auth/login")).andRespond(withRawStatus(503));
        server.expect(requestTo(BASE + "/api/v1/auth/login")).andRespond(withStatus(HttpStatus.GATEWAY_TIMEOUT).body(""));
        server.expect(requestTo(BASE + "/api/v1/auth/login")).andRespond(withException(new SocketTimeoutException("timeout")));
        server.expect(requestTo(BASE + "/api/v1/auth/login")).andRespond(withException(new IOException("connection refused")));
        for (int i = 0; i < 5; i++) {
            assertThatThrownBy(() -> client.login("a", "b", META)).hasFieldOrPropertyWithValue("code", "chabi_unavailable")
                    .hasFieldOrPropertyWithValue("status", 503);
        }
    }

    @Test
    void chabisErrorBodyOn503IsPassedThrough() {
        server.expect(requestTo(BASE + "/api/v1/auth/login")).andRespond(withStatus(HttpStatus.SERVICE_UNAVAILABLE)
                .contentType(MediaType.APPLICATION_JSON).body("{\"error\":{\"code\":\"mfa_unavailable\",\"message\":\"x\"}}"));
        assertThatThrownBy(() -> client.login("a", "b", META)).hasFieldOrPropertyWithValue("code", "mfa_unavailable");
    }

    @Test
    void sessionIdIsPathEscaped() {
        server.expect(requestTo(BASE + "/api/v1/users/me/sessions/a%2Fb")).andRespond(withStatus(HttpStatus.NO_CONTENT));
        client.revokeSession("at", "a/b", META);
        server.verify();
    }

    @Test
    void emptyMetaSendsNoForwardingHeaders() {
        server.expect(requestTo(BASE + "/api/v1/auth/refresh")).andExpect(headerDoesNotExist("X-Forwarded-For"))
                .andRespond(withSuccess(TOKENS, MediaType.APPLICATION_JSON));
        client.refresh("rt", ClientMeta.NONE);
        server.verify();
    }

    @Test
    void userAgentIsCutTo512Bytes() {
        server.expect(requestTo(BASE + "/api/v1/auth/refresh"))
                .andExpect(header("User-Agent", "a".repeat(512)))
                .andRespond(withSuccess(TOKENS, MediaType.APPLICATION_JSON));
        client.refresh("rt", new ClientMeta("a".repeat(700), ""));
        server.verify();
        assertThat(RestChabiClient.cut("é".repeat(300), 512)).hasSize(256);
    }

    @Test
    void detailsAreStrings() {
        assertThat(Map.of()).isEmpty();
        server.expect(requestTo(BASE + "/api/v1/auth/login")).andRespond(withStatus(HttpStatus.TOO_MANY_REQUESTS)
                .contentType(MediaType.APPLICATION_JSON)
                .body("{\"error\":{\"code\":\"rate_limited\",\"message\":\"x\",\"details\":{\"retry_after_seconds\":12}}}"));
        assertThatThrownBy(() -> client.login("a", "b", META)).isInstanceOfSatisfying(ChabiError.class,
                e -> assertThat(e.details()).containsEntry("retry_after_seconds", "12"));
    }
}
