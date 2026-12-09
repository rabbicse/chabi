package com.example.chabi.fullstack;

import com.example.chabi.fullstack.chabi.ChabiClient;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.function.Supplier;

/** A Chabi that answers what each test sets, and records what it was asked. */
final class FakeChabi implements ChabiClient {

    /** Calls in order, as "operation argument" strings (no secrets are real here). */
    final List<String> calls = Collections.synchronizedList(new ArrayList<>());
    final List<ClientMeta> metas = Collections.synchronizedList(new ArrayList<>());
    final AtomicInteger refreshCalls = new AtomicInteger();

    Supplier<User> onRegister = () -> new User("user-1", "ada@example.com", "Ada");
    Supplier<Tokens> onLogin = () -> { throw new IllegalStateException("login not set"); };
    Supplier<Tokens> onLoginMfa = () -> { throw new IllegalStateException("loginMfa not set"); };
    Function<String, Tokens> onRefresh = rt -> { throw new IllegalStateException("refresh not set"); };
    long refreshDelayMillis = 0;
    Runnable onLogout = () -> {};
    Function<String, Introspection> onIntrospect = t -> new Introspection(true, "user-1", "ada@example.com",
            List.of("reader"), List.of("notes:read"), "sess-1");
    Supplier<Profile> onMe = () -> new Profile("user-1", "ada@example.com", "Ada", List.of("reader"), List.of("notes:read"));
    Supplier<List<Session>> onSessions = List::of;
    Runnable onRevoke = () -> {};
    Supplier<MfaStatus> onMfa = () -> new MfaStatus(false, 0);
    Supplier<TotpSetup> onBeginTotp = () -> new TotpSetup("SECRETSECRET", "otpauth://totp/x");
    Supplier<List<String>> onConfirmTotp = () -> List.of("AAAA-BBBB-CCCC-DDDD");

    private void record(String call, ClientMeta c) {
        calls.add(call);
        metas.add(c);
    }

    @Override
    public String name() {
        return "rest";
    }

    @Override
    public User register(Registration r, ClientMeta c) {
        record("register " + r.email(), c);
        return onRegister.get();
    }

    @Override
    public Tokens login(String email, String password, ClientMeta c) {
        record("login " + email, c);
        return onLogin.get();
    }

    @Override
    public Tokens loginMfa(String mfaToken, String code, ClientMeta c) {
        record("loginMfa " + mfaToken + " " + code, c);
        return onLoginMfa.get();
    }

    @Override
    public Tokens refresh(String refreshToken, ClientMeta c) {
        refreshCalls.incrementAndGet();
        record("refresh " + refreshToken, c);
        if (refreshDelayMillis > 0) {
            try {
                Thread.sleep(refreshDelayMillis);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        return onRefresh.apply(refreshToken);
    }

    @Override
    public void logout(String refreshToken, ClientMeta c) {
        record("logout " + refreshToken, c);
        onLogout.run();
    }

    @Override
    public Introspection introspect(String token, ClientMeta c) {
        record("introspect", c);
        return onIntrospect.apply(token);
    }

    @Override
    public Profile me(String access, ClientMeta c) {
        record("me", c);
        return onMe.get();
    }

    @Override
    public List<Session> sessions(String access, ClientMeta c) {
        record("sessions", c);
        return onSessions.get();
    }

    @Override
    public void revokeSession(String access, String id, ClientMeta c) {
        record("revoke " + id, c);
        onRevoke.run();
    }

    @Override
    public MfaStatus mfa(String access, ClientMeta c) {
        record("mfa", c);
        return onMfa.get();
    }

    @Override
    public TotpSetup beginTotp(String access, String password, ClientMeta c) {
        record("beginTotp", c);
        return onBeginTotp.get();
    }

    @Override
    public List<String> confirmTotp(String access, String code, ClientMeta c) {
        record("confirmTotp " + code, c);
        return onConfirmTotp.get();
    }

    long count(String prefix) {
        synchronized (calls) {
            return calls.stream().filter(s -> s.startsWith(prefix)).count();
        }
    }
}
