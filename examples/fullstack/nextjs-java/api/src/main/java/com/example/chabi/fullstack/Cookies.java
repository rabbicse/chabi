package com.example.chabi.fullstack;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/**
 * The session and MFA cookies (CONTRACT.md section 3): names, payloads, sealing and the exact
 * Set-Cookie lines. Tokens live only inside these sealed, httpOnly cookies.
 */
public final class Cookies {

    /** Max-Age of the session cookie when Chabi sent no refresh lifetime. */
    public static final long DEFAULT_SESSION_AGE = 2_592_000;
    public static final long MFA_AGE = 300;

    /** The session cookie's payload; {@code expiresAt} is the access token's expiry in epoch seconds. */
    public record SessionCookie(String accessToken, String refreshToken, long expiresAt, String sessionId) {
        @Override
        public String toString() {
            return "SessionCookie[expiresAt=" + expiresAt + ", sessionId=" + sessionId + "]";
        }
    }

    /** The MFA step's payload. */
    public record MfaCookie(String mfaToken, long expiresAt) {
        @Override
        public String toString() {
            return "MfaCookie[expiresAt=" + expiresAt + "]";
        }
    }

    private final Clock clock;
    private final boolean secure;
    private final String sessionName;
    private final String mfaName;
    private final Sealer session;
    private final Sealer mfa;

    public Cookies(Config cfg, Clock clock) {
        this.clock = clock;
        this.secure = cfg.https();
        this.sessionName = (secure ? "__Host-" : "") + cfg.sessionCookie();
        this.mfaName = sessionName + "-mfa";
        this.session = new Sealer(cfg.sessionSecret(), Sealer.SESSION_INFO);
        this.mfa = new Sealer(cfg.sessionSecret(), Sealer.MFA_INFO);
    }

    public String sessionName() {
        return sessionName;
    }

    public String mfaName() {
        return mfaName;
    }

    Sealer sessionSealer() {
        return session;
    }

    public String sealSession(SessionCookie s) {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("access_token", s.accessToken());
        p.put("refresh_token", s.refreshToken());
        p.put("expires_at", s.expiresAt());
        p.put("session_id", s.sessionId());
        return session.seal(sessionName, Json.write(p));
    }

    public String sealMfa(MfaCookie m) {
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("mfa_token", m.mfaToken());
        p.put("expires_at", m.expiresAt());
        return mfa.seal(mfaName, Json.write(p));
    }

    public Optional<SessionCookie> openSession(String value) {
        return session.open(sessionName, value).flatMap(Json::object).flatMap(n -> {
            String at = Json.string(n, "access_token");
            String rt = Json.string(n, "refresh_token");
            Long exp = Json.integer(n, "expires_at");
            String sid = Json.string(n, "session_id");
            if (at == null || rt == null || exp == null || sid == null) {
                return Optional.empty();
            }
            return Optional.of(new SessionCookie(at, rt, exp, sid));
        });
    }

    public Optional<MfaCookie> openMfa(String value) {
        return mfa.open(mfaName, value).flatMap(Json::object).flatMap(n -> {
            String token = Json.string(n, "mfa_token");
            Long exp = Json.integer(n, "expires_at");
            if (token == null || exp == null || clock.instant().getEpochSecond() >= exp) {
                return Optional.empty();
            }
            return Optional.of(new MfaCookie(token, exp));
        });
    }

    /** The exact Set-Cookie value for a name (section 3.1). */
    public String setHeader(String name, String value, long maxAge) {
        return name + "=" + value + "; Path=/; Max-Age=" + maxAge + "; HttpOnly; SameSite=Lax" + (secure ? "; Secure" : "");
    }

    /** The raw value of the request's cookie with this name, if it sent one. */
    public static Optional<String> read(HttpServletRequest req, String name) {
        Cookie[] all = req.getCookies();
        if (all != null) {
            for (Cookie c : all) {
                if (c.getName().equals(name)) {
                    return Optional.of(c.getValue());
                }
            }
        }
        return Optional.empty();
    }

    /** Cookie changes of one response, written once just before the response is. */
    public final class Jar {
        private final Map<String, String> pending = new LinkedHashMap<>();
        private boolean written;

        public void setSession(SessionCookie s, long maxAge) {
            pending.put(sessionName, setHeader(sessionName, sealSession(s), maxAge));
        }

        public void setMfa(MfaCookie m) {
            pending.put(mfaName, setHeader(mfaName, sealMfa(m), MFA_AGE));
        }

        public void clearSession() {
            pending.put(sessionName, setHeader(sessionName, "", 0));
        }

        public void clearMfa() {
            pending.put(mfaName, setHeader(mfaName, "", 0));
        }

        public void writeTo(HttpServletResponse res) {
            if (written) {
                return;
            }
            written = true;
            pending.values().forEach(v -> res.addHeader("Set-Cookie", v));
        }
    }

    private static final String JAR = Cookies.class.getName() + ".jar";

    /** The jar of this request, created on first use. */
    public Jar jar(HttpServletRequest req) {
        Object j = req.getAttribute(JAR);
        if (j instanceof Jar jar) {
            return jar;
        }
        Jar jar = new Jar();
        req.setAttribute(JAR, jar);
        return jar;
    }

    /** Writes the request's pending cookies, if it has any (used for error responses too). */
    public static void flush(HttpServletRequest req, HttpServletResponse res) {
        if (req.getAttribute(JAR) instanceof Jar jar) {
            jar.writeTo(res);
        }
    }
}
