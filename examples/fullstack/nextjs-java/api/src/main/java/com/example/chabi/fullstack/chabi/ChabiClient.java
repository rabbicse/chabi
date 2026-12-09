package com.example.chabi.fullstack.chabi;

import java.time.Duration;
import java.time.Instant;
import java.util.List;

/**
 * The backend's one view of Chabi: the operations the full-stack examples use (CONTRACT.md
 * section 10), with one implementation per transport. The rest of the backend never knows which
 * transport is in use.
 *
 * <p>App calls authenticate with the application's client ID and secret, user calls with the
 * user's access token. Every call carries the browser's address and user agent ({@link
 * ClientMeta}, section 4.4). Every failure is a {@link ChabiError}.
 */
public interface ChabiClient {

    /** Bounds every call to Chabi, on every transport (section 4.8). */
    Duration TIMEOUT = Duration.ofSeconds(5);

    /** The transport: {@code rest}, {@code graphql} or {@code grpc}. */
    String name();

    // App calls.

    User register(Registration r, ClientMeta c);

    /**
     * Signs in. Fails with code {@code mfa_required} when the user has two-step sign-in on; its
     * details hold {@code mfa_token} and {@code expires_in}.
     */
    Tokens login(String email, String password, ClientMeta c);

    Tokens loginMfa(String mfaToken, String code, ClientMeta c);

    Tokens refresh(String refreshToken, ClientMeta c);

    void logout(String refreshToken, ClientMeta c);

    Introspection introspect(String token, ClientMeta c);

    // User calls.

    Profile me(String access, ClientMeta c);

    List<Session> sessions(String access, ClientMeta c);

    void revokeSession(String access, String id, ClientMeta c);

    MfaStatus mfa(String access, ClientMeta c);

    TotpSetup beginTotp(String access, String password, ClientMeta c);

    List<String> confirmTotp(String access, String code, ClientMeta c);

    /**
     * The browser a call is made for, so Chabi records the browser rather than the backend.
     *
     * @param userAgent the browser's User-Agent, at most 512 bytes ({@code ""} for none)
     * @param forwardedFor one IP address, sent as X-Forwarded-For ({@code ""} for none)
     */
    record ClientMeta(String userAgent, String forwardedFor) {
        public static final ClientMeta NONE = new ClientMeta("", "");
    }

    /** Register's input; {@code name} is omitted when empty. */
    record Registration(String email, String password, String name) {}

    record User(String id, String email, String name) {}

    /** What sign-in, the MFA step and refresh return. {@code refreshExpiresIn} is 0 when Chabi sent none. */
    record Tokens(String accessToken, long expiresIn, String refreshToken, long refreshExpiresIn, String sessionId) {}

    record Introspection(boolean active, String sub, String email, List<String> roles, List<String> permissions,
            String sessionId) {}

    record Profile(String sub, String email, String name, List<String> roles, List<String> permissions) {}

    record Session(String id, String ip, String userAgent, Instant createdAt) {}

    record MfaStatus(boolean enabled, int recoveryCodesLeft) {}

    record TotpSetup(String secret, String otpauthUri) {}
}
