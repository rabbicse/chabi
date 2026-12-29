package com.example.chabi.fullstack.chabi;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.content;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.headerDoesNotExist;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.jsonPath;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withException;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withRawStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withStatus;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import com.example.chabi.fullstack.chabi.ChabiClient.ClientMeta;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

/** The GraphQL client against a fake Chabi (CONTRACT.md sections 4.4, 4.8, 8.4 and 10). */
class GraphqlChabiClientTest {

    static final String BASE = "https://chabi.test";
    static final String URL = BASE + "/graphql";
    static final ClientMeta META = new ClientMeta("Browser/1.0", "203.0.113.9");
    static final String TOKENS = "{\"accessToken\":\"at\",\"expiresIn\":900,\"refreshToken\":\"rt\","
            + "\"refreshExpiresIn\":86400,\"sessionId\":\"sid-1\"}";

    MockRestServiceServer server;
    GraphqlChabiClient client;
    String basic;

    @BeforeEach
    void setUp() {
        RestClient.Builder b = RestClient.builder();
        server = MockRestServiceServer.bindTo(b).build();
        basic = "Basic " + Base64.getEncoder().encodeToString("client-web:s3crét".getBytes(StandardCharsets.UTF_8));
        client = new GraphqlChabiClient(b, BASE, "client-web", "s3crét");
    }

    static String data(String field, String value) {
        return "{\"data\":{\"" + field + "\":" + value + "}}";
    }

    @Test
    void name() {
        assertThat(client.name()).isEqualTo("graphql");
    }

    @Test
    void loginPostsTheContractDocumentAsAnAppCall() {
        server.expect(requestTo(URL)).andExpect(method(HttpMethod.POST))
                .andExpect(header("Authorization", basic))
                .andExpect(header("X-Forwarded-For", "203.0.113.9"))
                .andExpect(header("User-Agent", "Browser/1.0"))
                .andExpect(headerDoesNotExist("Cookie"))
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.operationName").value("Login"))
                .andExpect(jsonPath("$.query").value(org.hamcrest.Matchers.containsString("login(email: $email, password: $password)")))
                .andExpect(jsonPath("$.variables.email").value("ada@example.com"))
                .andExpect(jsonPath("$.variables.password").value("pw"))
                .andRespond(withSuccess(data("login", "{\"tokens\":" + TOKENS + "}"), MediaType.APPLICATION_JSON));
        assertThat(client.login("ada@example.com", "pw", META))
                .isEqualTo(new ChabiClient.Tokens("at", 900, "rt", 86400, "sid-1"));
        server.verify();
    }

    @Test
    void userCallsCarryTheBearerTokenOnly() {
        server.expect(requestTo(URL)).andExpect(header("Authorization", "Bearer access-1"))
                .andExpect(jsonPath("$.operationName").value("Me"))
                .andRespond(withSuccess(data("me", "{\"user\":{\"id\":\"u1\",\"email\":\"a@example.com\",\"name\":\"Ada\"},"
                        + "\"roles\":[\"editor\"],\"permissions\":[\"notes:read\"]}"), MediaType.APPLICATION_JSON));
        assertThat(client.me("access-1", META))
                .isEqualTo(new ChabiClient.Profile("u1", "a@example.com", "Ada", List.of("editor"), List.of("notes:read")));
        server.verify();
    }

    @Test
    void everyOperation() {
        server.expect(requestTo(URL)).andExpect(jsonPath("$.operationName").value("Register"))
                .andExpect(jsonPath("$.variables.name").value("Ada"))
                .andRespond(withSuccess(data("register", "{\"id\":\"u1\"}"), MediaType.APPLICATION_JSON));
        server.expect(requestTo(URL)).andExpect(jsonPath("$.operationName").value("LoginMfa"))
                .andExpect(jsonPath("$.variables.mfaToken").value("m")).andExpect(jsonPath("$.variables.mfaCode").value("123456"))
                .andRespond(withSuccess(data("loginMfa", "{\"tokens\":" + TOKENS + "}"), MediaType.APPLICATION_JSON));
        server.expect(requestTo(URL)).andExpect(jsonPath("$.operationName").value("Refresh"))
                .andExpect(jsonPath("$.variables.refreshToken").value("rt"))
                .andRespond(withSuccess(data("refresh", TOKENS), MediaType.APPLICATION_JSON));
        server.expect(requestTo(URL)).andExpect(jsonPath("$.operationName").value("Logout"))
                .andRespond(withSuccess(data("logout", "true"), MediaType.APPLICATION_JSON));
        server.expect(requestTo(URL)).andExpect(jsonPath("$.operationName").value("IntrospectToken"))
                .andExpect(jsonPath("$.variables.token").value("at"))
                .andRespond(withSuccess(data("introspectToken", "{\"active\":true,\"subject\":\"u1\",\"email\":\"a@example.com\","
                        + "\"roles\":[\"r\"],\"permissions\":[\"p\"],\"sessionId\":\"sid-1\"}"), MediaType.APPLICATION_JSON));
        server.expect(requestTo(URL)).andExpect(jsonPath("$.operationName").value("MySessions"))
                .andRespond(withSuccess(data("mySessions", "{\"items\":[{\"id\":\"s1\",\"ip\":\"10.0.0.1\",\"userAgent\":\"UA\","
                        + "\"createdAt\":\"2026-12-09T10:11:12.123456Z\"}]}"), MediaType.APPLICATION_JSON));
        server.expect(requestTo(URL)).andExpect(jsonPath("$.operationName").value("RevokeMySession"))
                .andExpect(jsonPath("$.variables.sessionId").value("s1"))
                .andRespond(withSuccess(data("revokeMySession", "true"), MediaType.APPLICATION_JSON));
        server.expect(requestTo(URL)).andExpect(jsonPath("$.operationName").value("MyMfa"))
                .andRespond(withSuccess(data("myMfa", "{\"enabled\":true,\"recoveryCodesLeft\":7}"), MediaType.APPLICATION_JSON));
        server.expect(requestTo(URL)).andExpect(jsonPath("$.operationName").value("BeginTotp"))
                .andExpect(jsonPath("$.variables.password").value("pw"))
                .andRespond(withSuccess(data("beginTotp", "{\"secret\":\"S\",\"otpauthUri\":\"otpauth://x\"}"), MediaType.APPLICATION_JSON));
        server.expect(requestTo(URL)).andExpect(jsonPath("$.operationName").value("ConfirmTotp"))
                .andExpect(jsonPath("$.variables.mfaCode").value("123456"))
                .andRespond(withSuccess(data("confirmTotp", "[\"A\",\"B\"]"), MediaType.APPLICATION_JSON));

        assertThat(client.register(new ChabiClient.Registration("a@example.com", "pw", "Ada"), META).id()).isEqualTo("u1");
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
    void errorsAreReadFromExtensionsOnAnHttp200() {
        server.expect(requestTo(URL)).andRespond(withSuccess("{\"errors\":[{\"message\":\"two-step\",\"extensions\":{"
                + "\"code\":\"mfa_required\",\"details\":{\"mfa_token\":\"mt\",\"expires_in\":\"300\",\"request_id\":\"r1\"}}}],"
                + "\"data\":{\"login\":null}}", MediaType.APPLICATION_JSON));
        assertThatThrownBy(() -> client.login("a", "b", META)).isInstanceOfSatisfying(ChabiError.class, e -> {
            assertThat(e.code()).isEqualTo("mfa_required");
            assertThat(e.details()).containsOnlyKeys("mfa_token", "expires_in");
            assertThat(e.getMessage()).doesNotContain("mt");
        });
    }

    @Test
    void errorsOnA400AreStillRead() {
        server.expect(requestTo(URL)).andRespond(withStatus(HttpStatus.BAD_REQUEST).contentType(MediaType.APPLICATION_JSON)
                .body("{\"errors\":[{\"message\":\"x\",\"extensions\":{\"code\":\"invalid_request\"}}]}"));
        assertThatThrownBy(() -> client.login("a", "b", META)).hasFieldOrPropertyWithValue("code", "invalid_request");
    }

    @Test
    void unreadableOrEmptyAnswersAreUpstreamErrors() {
        server.expect(requestTo(URL)).andRespond(withSuccess("{\"data\":{\"login\":null}}", MediaType.APPLICATION_JSON));
        server.expect(requestTo(URL)).andRespond(withSuccess("<html>", MediaType.APPLICATION_JSON));
        server.expect(requestTo(URL)).andRespond(withSuccess(data("login", "{\"tokens\":{\"accessToken\":5}}"), MediaType.APPLICATION_JSON));
        server.expect(requestTo(URL)).andRespond(withSuccess("{\"errors\":[{\"message\":\"x\"}]}", MediaType.APPLICATION_JSON));
        server.expect(requestTo(URL)).andRespond(withStatus(HttpStatus.INTERNAL_SERVER_ERROR).body("oops"));
        for (int i = 0; i < 5; i++) {
            assertThatThrownBy(() -> client.login("a", "b", META)).hasFieldOrPropertyWithValue("code", "upstream_error");
        }
    }

    @Test
    void noAnswerIsUnavailable() {
        server.expect(requestTo(URL)).andRespond(withStatus(HttpStatus.BAD_GATEWAY).body("bad gateway"));
        server.expect(requestTo(URL)).andRespond(withRawStatus(503));
        server.expect(requestTo(URL)).andRespond(withException(new IOException("connection refused")));
        for (int i = 0; i < 3; i++) {
            assertThatThrownBy(() -> client.login("a", "b", META)).hasFieldOrPropertyWithValue("code", "chabi_unavailable")
                    .hasFieldOrPropertyWithValue("status", 503);
        }
    }

    @Test
    void emptyMetaSendsNoForwardingHeaders() {
        server.expect(requestTo(URL)).andExpect(headerDoesNotExist("X-Forwarded-For"))
                .andRespond(withSuccess(data("refresh", TOKENS), MediaType.APPLICATION_JSON));
        client.refresh("rt", ClientMeta.NONE);
        server.verify();
    }
}
