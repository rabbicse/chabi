package com.example.chabi.fullstack.chabi;

import chabi.v1.Account;
import chabi.v1.AccountServiceGrpc;
import chabi.v1.Auth;
import chabi.v1.AuthServiceGrpc;
import chabi.v1.Types;
import com.google.protobuf.Any;
import com.google.protobuf.Timestamp;
import com.google.rpc.ErrorInfo;
import io.grpc.Context;
import io.grpc.Deadline;
import io.grpc.ManagedChannel;
import io.grpc.Metadata;
import io.grpc.Server;
import io.grpc.ServerCall;
import io.grpc.ServerCallHandler;
import io.grpc.ServerInterceptor;
import io.grpc.ServerInterceptors;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.grpc.inprocess.InProcessServerBuilder;
import io.grpc.protobuf.StatusProto;
import io.grpc.stub.StreamObserver;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/** An in-process gRPC Chabi: AuthService and AccountService answering from fixed values or a programmed failure. */
final class FakeGrpcChabi implements AutoCloseable {

    final Server server;
    final ManagedChannel channel;
    final AtomicReference<Metadata> lastMetadata = new AtomicReference<>();
    final AtomicReference<Deadline> lastDeadline = new AtomicReference<>();
    final List<String> methods = new ArrayList<>();
    final AtomicReference<com.google.rpc.Status> failure = new AtomicReference<>();
    final AtomicReference<Object> lastRequest = new AtomicReference<>();

    FakeGrpcChabi() throws IOException {
        String name = "chabi-fake-" + System.nanoTime();
        ServerInterceptor capture = new ServerInterceptor() {
            @Override
            public <Q, R> ServerCall.Listener<Q> interceptCall(ServerCall<Q, R> call, Metadata headers,
                    ServerCallHandler<Q, R> next) {
                lastMetadata.set(headers);
                lastDeadline.set(Context.current().getDeadline());
                methods.add(call.getMethodDescriptor().getFullMethodName());
                return next.startCall(call, headers);
            }
        };
        server = InProcessServerBuilder.forName(name).directExecutor()
                .addService(ServerInterceptors.intercept(new Auth(), capture))
                .addService(ServerInterceptors.intercept(new Acct(), capture))
                .build().start();
        channel = InProcessChannelBuilder.forName(name).directExecutor().build();
    }

    /** The next call fails with this status and an ErrorInfo of domain chabi. */
    void fail(int grpcCode, String reason, Map<String, String> metadata) {
        failure.set(com.google.rpc.Status.newBuilder().setCode(grpcCode).setMessage("failed: " + reason)
                .addDetails(Any.pack(ErrorInfo.newBuilder().setDomain("chabi").setReason(reason)
                        .putAllMetadata(metadata).build()))
                .build());
    }

    private <T> boolean failed(StreamObserver<T> out) {
        com.google.rpc.Status f = failure.getAndSet(null);
        if (f == null) {
            return false;
        }
        out.onError(StatusProto.toStatusRuntimeException(f));
        return true;
    }

    static Types.Tokens tokens() {
        return Types.Tokens.newBuilder().setAccessToken("at").setExpiresIn(900).setRefreshToken("rt")
                .setRefreshExpiresIn(86400).setSessionId("sid-1").build();
    }

    final class Auth extends AuthServiceGrpc.AuthServiceImplBase {
        @Override
        public void register(chabi.v1.Auth.RegisterRequest r, StreamObserver<chabi.v1.Auth.RegisterResponse> out) {
            lastRequest.set(r);
            if (!failed(out)) {
                out.onNext(chabi.v1.Auth.RegisterResponse.newBuilder().build());
                out.onCompleted();
            }
        }

        @Override
        public void login(chabi.v1.Auth.LoginRequest r, StreamObserver<chabi.v1.Auth.LoginResponse> out) {
            lastRequest.set(r);
            if (!failed(out)) {
                out.onNext(chabi.v1.Auth.LoginResponse.newBuilder().setTokens(tokens()).build());
                out.onCompleted();
            }
        }

        @Override
        public void loginMFA(chabi.v1.Auth.LoginMFARequest r, StreamObserver<chabi.v1.Auth.LoginMFAResponse> out) {
            lastRequest.set(r);
            if (!failed(out)) {
                out.onNext(chabi.v1.Auth.LoginMFAResponse.newBuilder().setTokens(tokens()).build());
                out.onCompleted();
            }
        }

        @Override
        public void refresh(chabi.v1.Auth.RefreshRequest r, StreamObserver<chabi.v1.Auth.RefreshResponse> out) {
            lastRequest.set(r);
            if (!failed(out)) {
                out.onNext(chabi.v1.Auth.RefreshResponse.newBuilder().setTokens(tokens()).build());
                out.onCompleted();
            }
        }

        @Override
        public void logout(chabi.v1.Auth.LogoutRequest r, StreamObserver<chabi.v1.Auth.LogoutResponse> out) {
            lastRequest.set(r);
            if (!failed(out)) {
                out.onNext(chabi.v1.Auth.LogoutResponse.newBuilder().build());
                out.onCompleted();
            }
        }

        @Override
        public void introspect(chabi.v1.Auth.IntrospectRequest r, StreamObserver<chabi.v1.Auth.IntrospectResponse> out) {
            lastRequest.set(r);
            if (!failed(out)) {
                out.onNext(chabi.v1.Auth.IntrospectResponse.newBuilder().setActive(true).setSubject("u1")
                        .setEmail("a@example.com").addRoles("r").addPermissions("p").setSessionId("sid-1").build());
                out.onCompleted();
            }
        }
    }

    final class Acct extends AccountServiceGrpc.AccountServiceImplBase {
        @Override
        public void getMe(Account.GetMeRequest r, StreamObserver<Account.GetMeResponse> out) {
            if (!failed(out)) {
                out.onNext(Account.GetMeResponse.newBuilder()
                        .setUser(Types.User.newBuilder().setId("u1").setEmail("a@example.com").setName("Ada"))
                        .addRoles("editor").addPermissions("notes:read").build());
                out.onCompleted();
            }
        }

        @Override
        public void listMySessions(Account.ListMySessionsRequest r, StreamObserver<Account.ListMySessionsResponse> out) {
            lastRequest.set(r);
            if (!failed(out)) {
                out.onNext(Account.ListMySessionsResponse.newBuilder().addSessions(Types.Session.newBuilder()
                        .setId("s1").setIp("10.0.0.1").setUserAgent("UA")
                        .setCreatedAt(Timestamp.newBuilder().setSeconds(1796811072).setNanos(123456000))).build());
                out.onCompleted();
            }
        }

        @Override
        public void revokeMySession(Account.RevokeMySessionRequest r, StreamObserver<Account.RevokeMySessionResponse> out) {
            lastRequest.set(r);
            if (!failed(out)) {
                out.onNext(Account.RevokeMySessionResponse.newBuilder().build());
                out.onCompleted();
            }
        }

        @Override
        public void getMyMFA(Account.GetMyMFARequest r, StreamObserver<Account.GetMyMFAResponse> out) {
            if (!failed(out)) {
                out.onNext(Account.GetMyMFAResponse.newBuilder().setEnabled(true).setRecoveryCodesLeft(7).build());
                out.onCompleted();
            }
        }

        @Override
        public void beginTOTP(Account.BeginTOTPRequest r, StreamObserver<Account.BeginTOTPResponse> out) {
            lastRequest.set(r);
            if (!failed(out)) {
                out.onNext(Account.BeginTOTPResponse.newBuilder().setSecret("S").setOtpauthUri("otpauth://x").build());
                out.onCompleted();
            }
        }

        @Override
        public void confirmTOTP(Account.ConfirmTOTPRequest r, StreamObserver<Account.ConfirmTOTPResponse> out) {
            lastRequest.set(r);
            if (!failed(out)) {
                out.onNext(Account.ConfirmTOTPResponse.newBuilder().addRecoveryCodes("A").addRecoveryCodes("B").build());
                out.onCompleted();
            }
        }
    }

    @Override
    public void close() throws InterruptedException {
        channel.shutdownNow();
        server.shutdownNow();
        server.awaitTermination(2, TimeUnit.SECONDS);
    }
}
