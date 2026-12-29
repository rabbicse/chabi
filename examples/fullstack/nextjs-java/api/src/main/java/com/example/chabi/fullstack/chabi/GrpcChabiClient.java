package com.example.chabi.fullstack.chabi;

import chabi.v1.Account;
import chabi.v1.AccountServiceGrpc;
import chabi.v1.Auth;
import chabi.v1.AuthServiceGrpc;
import chabi.v1.Types;
import com.example.chabi.fullstack.Config;
import com.google.protobuf.Any;
import com.google.protobuf.InvalidProtocolBufferException;
import com.google.protobuf.Timestamp;
import com.google.rpc.ErrorInfo;
import io.grpc.ManagedChannel;
import io.grpc.ManagedChannelBuilder;
import io.grpc.Metadata;
import io.grpc.Status;
import io.grpc.StatusRuntimeException;
import io.grpc.protobuf.StatusProto;
import io.grpc.stub.MetadataUtils;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

/**
 * Chabi over gRPC (package chabi.v1, stubs generated from {@code src/transport/grpc/proto} by the
 * build). Plaintext HTTP/2 to CHABI_GRPC_TARGET: Chabi's gRPC listener has no TLS, so use this
 * only on loopback or a private network. Credentials and the browser's address are call
 * metadata; every call has a 5-second deadline. gRPC owns the {@code user-agent} header, so
 * Chabi records the channel's user agent, {@value #USER_AGENT}, not the browser's.
 */
public final class GrpcChabiClient implements ChabiClient {

    public static final String USER_AGENT = "chabi-example/nextjs-java";

    private static final String DOMAIN = "chabi";
    private static final Metadata.Key<String> AUTHORIZATION =
            Metadata.Key.of("authorization", Metadata.ASCII_STRING_MARSHALLER);
    private static final Metadata.Key<String> FORWARDED_FOR =
            Metadata.Key.of("x-forwarded-for", Metadata.ASCII_STRING_MARSHALLER);

    private final ManagedChannel channel;
    private final String basic;

    public GrpcChabiClient(ManagedChannel channel, String clientId, String clientSecret) {
        this.channel = channel;
        this.basic = "Basic " + Base64.getEncoder()
                .encodeToString((clientId + ":" + clientSecret).getBytes(StandardCharsets.UTF_8));
    }

    /** The production client: a plaintext channel to the target, with the example's user agent. */
    public static GrpcChabiClient create(Config cfg) {
        ManagedChannel ch = ManagedChannelBuilder.forTarget(cfg.grpcTarget()).usePlaintext().userAgent(USER_AGENT).build();
        return new GrpcChabiClient(ch, cfg.clientId(), cfg.clientSecret());
    }

    @Override
    public String name() {
        return "grpc";
    }

    // App calls.

    @Override
    public User register(Registration r, ClientMeta c) {
        Auth.RegisterRequest req = Auth.RegisterRequest.newBuilder().setEmail(r.email()).setPassword(r.password())
                .setName(r.name() == null ? "" : r.name()).build();
        call(basic, c, (s) -> auth(s).register(req));
        return new User("", "", "");
    }

    @Override
    public Tokens login(String email, String password, ClientMeta c) {
        Auth.LoginRequest req = Auth.LoginRequest.newBuilder().setEmail(email).setPassword(password).build();
        return tokens(call(basic, c, s -> auth(s).login(req)).getTokens());
    }

    @Override
    public Tokens loginMfa(String mfaToken, String code, ClientMeta c) {
        Auth.LoginMFARequest req = Auth.LoginMFARequest.newBuilder().setMfaToken(mfaToken).setMfaCode(code).build();
        return tokens(call(basic, c, s -> auth(s).loginMFA(req)).getTokens());
    }

    @Override
    public Tokens refresh(String refreshToken, ClientMeta c) {
        Auth.RefreshRequest req = Auth.RefreshRequest.newBuilder().setRefreshToken(refreshToken).build();
        return tokens(call(basic, c, s -> auth(s).refresh(req)).getTokens());
    }

    @Override
    public void logout(String refreshToken, ClientMeta c) {
        Auth.LogoutRequest req = Auth.LogoutRequest.newBuilder().setRefreshToken(refreshToken).build();
        call(basic, c, s -> auth(s).logout(req));
    }

    @Override
    public Introspection introspect(String token, ClientMeta c) {
        Auth.IntrospectResponse r = call(basic, c,
                s -> auth(s).introspect(Auth.IntrospectRequest.newBuilder().setToken(token).build()));
        if (!r.getActive()) {
            return new Introspection(false, "", "", List.of(), List.of(), "");
        }
        if (r.getSubject().isEmpty()) {
            throw ChabiError.upstream("introspection without subject");
        }
        return new Introspection(true, r.getSubject(), r.getEmail(), List.copyOf(r.getRolesList()),
                List.copyOf(r.getPermissionsList()), r.getSessionId());
    }

    // User calls.

    @Override
    public Profile me(String access, ClientMeta c) {
        Account.GetMeResponse r = call("Bearer " + access, c,
                s -> account(s).getMe(Account.GetMeRequest.getDefaultInstance()));
        if (r.getUser().getId().isEmpty()) {
            throw ChabiError.upstream("profile without id");
        }
        return new Profile(r.getUser().getId(), r.getUser().getEmail(), r.getUser().getName(),
                List.copyOf(r.getRolesList()), List.copyOf(r.getPermissionsList()));
    }

    @Override
    public List<Session> sessions(String access, ClientMeta c) {
        Account.ListMySessionsResponse r = call("Bearer " + access, c,
                s -> account(s).listMySessions(Account.ListMySessionsRequest.newBuilder().setLimit(100).build()));
        return r.getSessionsList().stream().map(s -> {
            if (s.getId().isEmpty() || !s.hasCreatedAt()) {
                throw ChabiError.upstream("a session lacks its id or time");
            }
            Timestamp t = s.getCreatedAt();
            return new Session(s.getId(), s.getIp(), s.getUserAgent(), Instant.ofEpochSecond(t.getSeconds(), t.getNanos()));
        }).toList();
    }

    @Override
    public void revokeSession(String access, String id, ClientMeta c) {
        call("Bearer " + access, c,
                s -> account(s).revokeMySession(Account.RevokeMySessionRequest.newBuilder().setSessionId(id).build()));
    }

    @Override
    public MfaStatus mfa(String access, ClientMeta c) {
        Account.GetMyMFAResponse r = call("Bearer " + access, c,
                s -> account(s).getMyMFA(Account.GetMyMFARequest.getDefaultInstance()));
        return new MfaStatus(r.getEnabled(), r.getRecoveryCodesLeft());
    }

    @Override
    public TotpSetup beginTotp(String access, String password, ClientMeta c) {
        Account.BeginTOTPResponse r = call("Bearer " + access, c,
                s -> account(s).beginTOTP(Account.BeginTOTPRequest.newBuilder().setPassword(password).build()));
        if (r.getSecret().isEmpty() || r.getOtpauthUri().isEmpty()) {
            throw ChabiError.upstream("TOTP setup without secret");
        }
        return new TotpSetup(r.getSecret(), r.getOtpauthUri());
    }

    @Override
    public List<String> confirmTotp(String access, String code, ClientMeta c) {
        Account.ConfirmTOTPResponse r = call("Bearer " + access, c,
                s -> account(s).confirmTOTP(Account.ConfirmTOTPRequest.newBuilder().setMfaCode(code).build()));
        return List.copyOf(r.getRecoveryCodesList());
    }

    // gRPC.

    /** What a call runs against: a channel that sends the metadata and ends after 5 seconds. */
    private static AuthServiceGrpc.AuthServiceBlockingStub auth(io.grpc.Channel ch) {
        return AuthServiceGrpc.newBlockingStub(ch);
    }

    private static AccountServiceGrpc.AccountServiceBlockingStub account(io.grpc.Channel ch) {
        return AccountServiceGrpc.newBlockingStub(ch);
    }

    private <T> T call(String authorization, ClientMeta c, Function<io.grpc.Channel, T> rpc) {
        Metadata md = new Metadata();
        md.put(AUTHORIZATION, authorization);
        if (c != null && !c.forwardedFor().isEmpty()) {
            md.put(FORWARDED_FOR, c.forwardedFor());
        }
        io.grpc.Channel withMeta = io.grpc.ClientInterceptors.intercept(channel,
                MetadataUtils.newAttachHeadersInterceptor(md), new Deadline());
        try {
            return rpc.apply(withMeta);
        } catch (StatusRuntimeException e) {
            throw error(e);
        }
    }

    /** Every call ends after {@link ChabiClient#TIMEOUT}. */
    private static final class Deadline implements io.grpc.ClientInterceptor {
        @Override
        public <Q, R> io.grpc.ClientCall<Q, R> interceptCall(io.grpc.MethodDescriptor<Q, R> method,
                io.grpc.CallOptions options, io.grpc.Channel next) {
            return next.newCall(method, options.withDeadlineAfter(TIMEOUT.toMillis(), TimeUnit.MILLISECONDS));
        }
    }

    /** Section 8.4: the {@code google.rpc.ErrorInfo} detail whose domain is {@code chabi}. */
    static ChabiError error(StatusRuntimeException e) {
        com.google.rpc.Status st = StatusProto.fromThrowable(e);
        if (st != null) {
            for (Any any : st.getDetailsList()) {
                if (!any.is(ErrorInfo.class)) {
                    continue;
                }
                try {
                    ErrorInfo info = any.unpack(ErrorInfo.class);
                    if (DOMAIN.equals(info.getDomain())) {
                        Map<String, String> details = new HashMap<>(info.getMetadataMap());
                        details.remove("request_id");
                        return ChabiError.fromChabi(info.getReason(), st.getMessage(), details);
                    }
                } catch (InvalidProtocolBufferException ignored) {
                    // not Chabi's error
                }
            }
        }
        Status.Code code = e.getStatus().getCode();
        if (code == Status.Code.UNAVAILABLE || code == Status.Code.DEADLINE_EXCEEDED) {
            return ChabiError.unavailable("Chabi did not answer");
        }
        return ChabiError.upstream("Chabi answered with an unexpected error");
    }

    static Tokens tokens(Types.Tokens t) {
        if (t.getAccessToken().isEmpty() || t.getExpiresIn() <= 0 || t.getRefreshToken().isEmpty()) {
            throw ChabiError.upstream("incomplete tokens");
        }
        return new Tokens(t.getAccessToken(), t.getExpiresIn(), t.getRefreshToken(), t.getRefreshExpiresIn(),
                t.getSessionId());
    }
}
