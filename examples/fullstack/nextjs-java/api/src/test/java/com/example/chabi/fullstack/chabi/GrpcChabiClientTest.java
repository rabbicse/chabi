package com.example.chabi.fullstack.chabi;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import chabi.v1.Account;
import chabi.v1.Auth;
import com.example.chabi.fullstack.chabi.ChabiClient.ClientMeta;
import io.grpc.Metadata;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** The gRPC client against an in-process Chabi (CONTRACT.md sections 4.4, 4.8, 8.4 and 10). */
class GrpcChabiClientTest {

    static final ClientMeta META = new ClientMeta("Browser/1.0", "203.0.113.9");
    static final Metadata.Key<String> AUTH = Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER);
    static final Metadata.Key<String> XFF = Metadata.Key.of("x-forwarded-for", Metadata.ASCII_STRING_MARSHALLER);

    FakeGrpcChabi fake;
    GrpcChabiClient client;
    String basic;

    @BeforeEach
    void setUp() throws Exception {
        fake = new FakeGrpcChabi();
        client = new GrpcChabiClient(fake.channel, "client-web", "s3crét");
        basic = "Basic " + Base64.getEncoder().encodeToString("client-web:s3crét".getBytes(StandardCharsets.UTF_8));
    }

    @AfterEach
    void tearDown() throws Exception {
        fake.close();
    }

    @Test
    void name() {
        assertThat(client.name()).isEqualTo("grpc");
    }

    @Test
    void appCallsCarryBasicCredentialsAndTheBrowsersAddress() {
        assertThat(client.login("ada@example.com", "pw", META))
                .isEqualTo(new ChabiClient.Tokens("at", 900, "rt", 86400, "sid-1"));
        assertThat(fake.methods).containsExactly("chabi.v1.AuthService/Login");
        assertThat(fake.lastMetadata.get().get(AUTH)).isEqualTo(basic);
        assertThat(fake.lastMetadata.get().get(XFF)).isEqualTo("203.0.113.9");
        Auth.LoginRequest r = (Auth.LoginRequest) fake.lastRequest.get();
        assertThat(r.getEmail()).isEqualTo("ada@example.com");
        assertThat(r.getPassword()).isEqualTo("pw");
        assertThat(r.getClientSecret()).isEmpty();
    }

    @Test
    void userCallsCarryTheBearerTokenOnly() {
        assertThat(client.me("access-1", META))
                .isEqualTo(new ChabiClient.Profile("u1", "a@example.com", "Ada", List.of("editor"), List.of("notes:read")));
        assertThat(fake.lastMetadata.get().getAll(AUTH)).containsExactly("Bearer access-1");
    }

    @Test
    void everyCallHasAFiveSecondDeadline() {
        client.refresh("rt", META);
        assertThat(fake.lastDeadline.get()).isNotNull();
        long left = fake.lastDeadline.get().timeRemaining(TimeUnit.MILLISECONDS);
        assertThat(left).isBetween(3000L, 5000L);
    }

    @Test
    void everyOperation() {
        assertThat(client.register(new ChabiClient.Registration("a@example.com", "pw", "Ada"), META).id()).isEmpty();
        assertThat(((Auth.RegisterRequest) fake.lastRequest.get()).getName()).isEqualTo("Ada");
        assertThat(client.loginMfa("m", "123456", META).accessToken()).isEqualTo("at");
        assertThat(client.refresh("rt", META).sessionId()).isEqualTo("sid-1");
        client.logout("rt", META);
        assertThat(client.introspect("at", META))
                .isEqualTo(new ChabiClient.Introspection(true, "u1", "a@example.com", List.of("r"), List.of("p"), "sid-1"));
        assertThat(client.sessions("at", META))
                .containsExactly(new ChabiClient.Session("s1", "10.0.0.1", "UA", Instant.parse("2026-12-09T10:11:12.123456Z")));
        assertThat(((Account.ListMySessionsRequest) fake.lastRequest.get()).getLimit()).isEqualTo(100);
        client.revokeSession("at", "s1", META);
        assertThat(client.mfa("at", META)).isEqualTo(new ChabiClient.MfaStatus(true, 7));
        assertThat(client.beginTotp("at", "pw", META)).isEqualTo(new ChabiClient.TotpSetup("S", "otpauth://x"));
        assertThat(client.confirmTotp("at", "123456", META)).containsExactly("A", "B");
    }

    @Test
    void anAddresslessCallSendsNoForwardingEntry() {
        client.refresh("rt", ClientMeta.NONE);
        assertThat(fake.lastMetadata.get().containsKey(XFF)).isFalse();
    }

    @Test
    void errorInfoOfDomainChabiIsReadWithoutTheRequestId() {
        fake.fail(16, "mfa_required", Map.of("mfa_token", "mt", "expires_in", "300", "request_id", "r1"));
        assertThatThrownBy(() -> client.login("a", "b", META)).isInstanceOfSatisfying(ChabiError.class, e -> {
            assertThat(e.code()).isEqualTo("mfa_required");
            assertThat(e.details()).containsOnlyKeys("mfa_token", "expires_in");
            assertThat(e.getMessage()).doesNotContain("mt");
        });
    }

    @Test
    void anErrorInfoOfAnotherDomainIsNotChabis() {
        fake.failure.set(com.google.rpc.Status.newBuilder().setCode(16).setMessage("x")
                .addDetails(com.google.protobuf.Any.pack(com.google.rpc.ErrorInfo.newBuilder()
                        .setDomain("someone-else").setReason("invalid_credentials").build())).build());
        assertThatThrownBy(() -> client.login("a", "b", META)).hasFieldOrPropertyWithValue("code", "upstream_error");
    }

    @Test
    void aStatusWithoutDetailsIsUpstreamOrUnavailable() throws Exception {
        fake.failure.set(com.google.rpc.Status.newBuilder().setCode(13).setMessage("boom").build());
        assertThatThrownBy(() -> client.login("a", "b", META)).hasFieldOrPropertyWithValue("code", "upstream_error");
        fake.failure.set(com.google.rpc.Status.newBuilder().setCode(14).setMessage("down").build());
        assertThatThrownBy(() -> client.login("a", "b", META)).hasFieldOrPropertyWithValue("code", "chabi_unavailable")
                .hasFieldOrPropertyWithValue("status", 503);
    }

    @Test
    void noServerIsUnavailable() throws Exception {
        io.grpc.ManagedChannel dead = io.grpc.inprocess.InProcessChannelBuilder.forName("nobody-" + System.nanoTime())
                .directExecutor().build();
        GrpcChabiClient c = new GrpcChabiClient(dead, "id", "secret");
        assertThatThrownBy(() -> c.login("a", "b", META)).hasFieldOrPropertyWithValue("code", "chabi_unavailable");
        dead.shutdownNow();
    }

    @Test
    void tokensMissingTheirPartsAreUpstream() {
        assertThatThrownBy(() -> GrpcChabiClient.tokens(chabi.v1.Types.Tokens.newBuilder().setExpiresIn(5).build()))
                .hasFieldOrPropertyWithValue("code", "upstream_error");
        assertThatThrownBy(() -> GrpcChabiClient.tokens(chabi.v1.Types.Tokens.newBuilder().setAccessToken("a")
                .setRefreshToken("r").build())).hasFieldOrPropertyWithValue("code", "upstream_error");
    }
}
