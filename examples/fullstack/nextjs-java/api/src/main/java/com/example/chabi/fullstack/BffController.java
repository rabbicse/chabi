package com.example.chabi.fullstack;

import com.example.chabi.fullstack.TokenVerifier.Claims;
import com.example.chabi.fullstack.chabi.ChabiClient;
import com.example.chabi.fullstack.chabi.ChabiClient.ClientMeta;
import com.example.chabi.fullstack.chabi.ChabiClient.Introspection;
import com.example.chabi.fullstack.chabi.ChabiClient.Profile;
import com.example.chabi.fullstack.chabi.ChabiClient.Registration;
import com.example.chabi.fullstack.chabi.ChabiClient.Session;
import com.example.chabi.fullstack.chabi.ChabiClient.Tokens;
import com.example.chabi.fullstack.chabi.ChabiError;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Clock;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.JsonNode;

/**
 * The browser API (CONTRACT.md section 5): JSON in and out, the user's tokens only inside the
 * sealed session cookie. The cross-site check (section 4.1) has already run in {@link CsrfFilter}.
 */
@RestController
public class BffController {

    private static final Logger log = LoggerFactory.getLogger(BffController.class);
    private static final Pattern SESSION_ID = Pattern.compile("[A-Za-z0-9-]{1,64}");
    private static final Set<String> SIGNUP_CHECK_EMAIL =
            Set.of("invalid_credentials", "email_not_verified", ChabiError.MFA_REQUIRED, "account_locked");

    private final Config cfg;
    private final ChabiClient chabi;
    private final Cookies cookies;
    private final Refresher refresher;
    private final TokenVerifier verifier;
    private final Notes notes;
    private final Clock clock;

    public BffController(Config cfg, ChabiClient chabi, Cookies cookies, Refresher refresher, TokenVerifier verifier,
            Notes notes, Clock clock) {
        this.cfg = cfg;
        this.chabi = chabi;
        this.cookies = cookies;
        this.refresher = refresher;
        this.verifier = verifier;
        this.notes = notes;
        this.clock = clock;
    }

    /** A signed-in request: the cookie as used (maybe refreshed) and its verified claims. */
    private record Signed(Cookies.SessionCookie cookie, Claims claims) {}

    private long now() {
        return clock.instant().getEpochSecond();
    }

    private ClientMeta meta(HttpServletRequest req) {
        return Web.meta(req, cfg.trustProxyHeaders());
    }

    private ResponseEntity<byte[]> respond(HttpServletRequest req, HttpServletResponse res, ResponseEntity<byte[]> r) {
        Cookies.flush(req, res);
        return r;
    }

    private Cookies.SessionCookie fromTokens(Tokens t, String oldSessionId) {
        String sid = t.sessionId() == null || t.sessionId().isEmpty() ? oldSessionId : t.sessionId();
        if (sid == null || sid.isEmpty()) {
            throw ChabiError.upstream("Chabi's answer has no session_id");
        }
        return new Cookies.SessionCookie(t.accessToken(), t.refreshToken(), now() + t.expiresIn(), sid);
    }

    private static long sessionAge(Tokens t) {
        return t.refreshExpiresIn() > 0 ? t.refreshExpiresIn() : Cookies.DEFAULT_SESSION_AGE;
    }

    private void signIn(Cookies.Jar jar, Tokens t) {
        jar.setSession(fromTokens(t, ""), sessionAge(t));
    }

    /**
     * Section 5 "session": the cookie must open, section 4.2 refreshes it when it is about to
     * expire, and section 4.3 verifies its access token.
     */
    private Signed session(HttpServletRequest req, Cookies.Jar jar) {
        Optional<String> raw = Cookies.read(req, cookies.sessionName());
        Optional<Cookies.SessionCookie> opened = raw.flatMap(cookies::openSession);
        if (opened.isEmpty()) {
            if (raw.isPresent()) {
                jar.clearSession();
            }
            throw new ChabiError(401, "missing_session", "sign in first");
        }
        Cookies.SessionCookie c = opened.get();
        if (c.expiresAt() - now() < cfg.refreshLeewaySeconds()) {
            try {
                Tokens t = refresher.refresh(c.refreshToken(), c.sessionId(), meta(req));
                c = fromTokens(t, "");
                jar.setSession(c, sessionAge(t));
            } catch (ChabiError e) {
                if (Refresher.refused(e)) {
                    jar.clearSession();
                    throw e;
                }
                if (now() >= c.expiresAt()) {
                    throw e;
                }
                // Not now: the access token is still valid, so the request goes on with it.
            }
        }
        try {
            return new Signed(c, verifier.forSession(c.accessToken()));
        } catch (ChabiError e) {
            if (e.status() == 401) {
                jar.clearSession();
            }
            throw e;
        }
    }

    /** A user call: Chabi refusing the access token ends the session (section 3.4). */
    private static <T> T userCall(Cookies.Jar jar, Supplier<T> call) {
        try {
            return call.get();
        } catch (ChabiError e) {
            if ("invalid_token".equals(e.code()) || "unauthenticated".equals(e.code())) {
                jar.clearSession();
            }
            throw e;
        }
    }

    private static void need(boolean ok) {
        if (!ok) {
            throw new ChabiError(403, "forbidden", "you do not have permission to do that");
        }
    }

    // 5.1
    @GetMapping("/bff/info")
    public ResponseEntity<byte[]> info() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("stack", Config.STACK);
        m.put("backend", Config.BACKEND);
        m.put("transport", chabi.name());
        return Web.json(200, m);
    }

    // 5.2
    @PostMapping("/bff/signup")
    public ResponseEntity<byte[]> signup(HttpServletRequest req, HttpServletResponse res) {
        JsonNode b = Web.body(req);
        String name = Web.string(b, "name");
        String email = Web.string(b, "email");
        String password = Web.string(b, "password");
        Cookies.Jar jar = cookies.jar(req);
        ClientMeta m = meta(req);
        chabi.register(new Registration(email, password, name), m);
        Tokens t;
        try {
            t = chabi.login(email, password, m);
        } catch (ChabiError e) {
            if (SIGNUP_CHECK_EMAIL.contains(e.code())) {
                return respond(req, res, Web.json(202, Map.of("status", "check_email")));
            }
            throw e;
        }
        signIn(jar, t);
        if (Cookies.read(req, cookies.mfaName()).isPresent()) {
            jar.clearMfa();
        }
        return respond(req, res, Web.json(201, Map.of("status", "signed_in")));
    }

    // 5.3
    @PostMapping("/bff/signin")
    public ResponseEntity<byte[]> signin(HttpServletRequest req, HttpServletResponse res) {
        JsonNode b = Web.body(req);
        String email = Web.string(b, "email");
        String password = Web.string(b, "password");
        Cookies.Jar jar = cookies.jar(req);
        try {
            Tokens t = chabi.login(email, password, meta(req));
            signIn(jar, t);
            if (Cookies.read(req, cookies.mfaName()).isPresent()) {
                jar.clearMfa();
            }
            return respond(req, res, Web.json(200, Map.of("status", "signed_in")));
        } catch (ChabiError e) {
            if (!ChabiError.MFA_REQUIRED.equals(e.code())) {
                throw e;
            }
            String token = e.details().get("mfa_token");
            if (token == null || token.isEmpty()) {
                throw ChabiError.upstream("mfa_required without an MFA token");
            }
            long lifetime = 300;
            String exp = e.details().get("expires_in");
            if (exp != null) {
                java.math.BigDecimal n;
                try {
                    n = new java.math.BigDecimal(exp);
                } catch (NumberFormatException bad) {
                    throw ChabiError.upstream("mfa_required with an invalid expires_in");
                }
                // 300.0 is a whole number of seconds; 1.5 is not.
                if (n.signum() <= 0 || n.stripTrailingZeros().scale() > 0) {
                    throw ChabiError.upstream("mfa_required with an invalid expires_in");
                }
                lifetime = n.min(java.math.BigDecimal.valueOf(300)).longValue();
            }
            jar.setMfa(new Cookies.MfaCookie(token, now() + lifetime));
            return respond(req, res, Web.json(200, Map.of("status", "mfa_required")));
        }
    }

    // 5.4
    @PostMapping("/bff/signin/mfa")
    public ResponseEntity<byte[]> signinMfa(HttpServletRequest req, HttpServletResponse res) {
        JsonNode b = Web.body(req);
        String code = Web.string(b, "code");
        Cookies.Jar jar = cookies.jar(req);
        Optional<Cookies.MfaCookie> mfa = Cookies.read(req, cookies.mfaName()).flatMap(cookies::openMfa);
        if (mfa.isEmpty()) {
            jar.clearMfa();
            throw new ChabiError(401, "invalid_mfa_token", "the sign-in took too long; sign in again");
        }
        try {
            Tokens t = chabi.loginMfa(mfa.get().mfaToken(), code, meta(req));
            signIn(jar, t);
            jar.clearMfa();
            return respond(req, res, Web.json(200, Map.of("status", "signed_in")));
        } catch (ChabiError e) {
            if ("invalid_mfa_token".equals(e.code()) || "account_locked".equals(e.code())) {
                jar.clearMfa();
            }
            throw e;
        }
    }

    // 5.5
    @PostMapping("/bff/signout")
    public ResponseEntity<byte[]> signout(HttpServletRequest req, HttpServletResponse res) {
        Cookies.Jar jar = cookies.jar(req);
        Cookies.read(req, cookies.sessionName()).flatMap(cookies::openSession).ifPresent(c -> {
            String newest = refresher.newest(c.refreshToken());
            refresher.forget(c.sessionId());
            try {
                chabi.logout(newest, meta(req));
            } catch (ChabiError e) {
                log.warn("sign-out: Chabi's logout failed with {}", e.code());
            } catch (RuntimeException e) {
                log.warn("sign-out: Chabi's logout failed ({})", e.getClass().getSimpleName());
            }
        });
        jar.clearSession();
        jar.clearMfa();
        return respond(req, res, Web.noContent());
    }

    // 5.6
    @GetMapping("/bff/me")
    public ResponseEntity<byte[]> me(HttpServletRequest req, HttpServletResponse res) {
        Cookies.Jar jar = cookies.jar(req);
        Signed s = session(req, jar);
        Profile p = userCall(jar, () -> chabi.me(s.cookie().accessToken(), meta(req)));
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("sub", p.sub());
        m.put("email", p.email());
        m.put("name", p.name());
        m.put("roles", p.roles());
        m.put("permissions", p.permissions());
        m.put("session_id", s.cookie().sessionId());
        return respond(req, res, Web.json(200, m));
    }

    // 5.7
    @GetMapping("/bff/me/live")
    public ResponseEntity<byte[]> live(HttpServletRequest req, HttpServletResponse res) {
        Cookies.Jar jar = cookies.jar(req);
        Signed s = session(req, jar);
        Introspection i = chabi.introspect(s.cookie().accessToken(), meta(req));
        if (!i.active()) {
            jar.clearSession();
            throw new ChabiError(401, "invalid_token", "the session has ended");
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("active", true);
        m.put("sub", i.sub());
        m.put("email", i.email());
        m.put("roles", i.roles());
        m.put("permissions", i.permissions());
        m.put("session_id", i.sessionId());
        return respond(req, res, Web.json(200, m));
    }

    // 5.8
    @GetMapping("/bff/sessions")
    public ResponseEntity<byte[]> sessions(HttpServletRequest req, HttpServletResponse res) {
        Cookies.Jar jar = cookies.jar(req);
        Signed s = session(req, jar);
        List<Session> list = userCall(jar, () -> chabi.sessions(s.cookie().accessToken(), meta(req)));
        List<Map<String, Object>> items = new ArrayList<>();
        for (Session x : list) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", x.id());
            m.put("ip", x.ip());
            m.put("user_agent", x.userAgent());
            m.put("created_at", Web.time(x.createdAt()));
            m.put("current", x.id().equals(s.cookie().sessionId()));
            items.add(m);
        }
        return respond(req, res, Web.json(200, Map.of("items", items)));
    }

    // 5.9
    @DeleteMapping("/bff/sessions/{id}")
    public ResponseEntity<byte[]> revoke(@PathVariable("id") String id, HttpServletRequest req, HttpServletResponse res) {
        if (!SESSION_ID.matcher(id).matches()) {
            throw new ChabiError(404, "not_found", "no such session");
        }
        Cookies.Jar jar = cookies.jar(req);
        Signed s = session(req, jar);
        userCall(jar, () -> {
            chabi.revokeSession(s.cookie().accessToken(), id, meta(req));
            return null;
        });
        if (id.equals(s.cookie().sessionId())) {
            refresher.forget(id);
            jar.clearSession();
        }
        return respond(req, res, Web.noContent());
    }

    // 5.10
    @GetMapping("/bff/mfa")
    public ResponseEntity<byte[]> mfa(HttpServletRequest req, HttpServletResponse res) {
        Cookies.Jar jar = cookies.jar(req);
        Signed s = session(req, jar);
        var st = userCall(jar, () -> chabi.mfa(s.cookie().accessToken(), meta(req)));
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("enabled", st.enabled());
        m.put("recovery_codes_left", st.recoveryCodesLeft());
        return respond(req, res, Web.json(200, m));
    }

    // 5.11: answers the authenticator secret, once, to its owner.
    @PostMapping("/bff/mfa/totp")
    public ResponseEntity<byte[]> beginTotp(HttpServletRequest req, HttpServletResponse res) {
        Cookies.Jar jar = cookies.jar(req);
        Signed s = session(req, jar);
        String password = Web.string(Web.body(req), "password");
        var setup = userCall(jar, () -> chabi.beginTotp(s.cookie().accessToken(), password, meta(req)));
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("secret", setup.secret());
        m.put("otpauth_uri", setup.otpauthUri());
        return respond(req, res, Web.json(200, m));
    }

    // 5.12: answers the recovery codes, once, to their owner.
    @PostMapping("/bff/mfa/totp/confirm")
    public ResponseEntity<byte[]> confirmTotp(HttpServletRequest req, HttpServletResponse res) {
        Cookies.Jar jar = cookies.jar(req);
        Signed s = session(req, jar);
        String code = Web.string(Web.body(req), "code");
        List<String> codes = userCall(jar, () -> chabi.confirmTotp(s.cookie().accessToken(), code, meta(req)));
        return respond(req, res, Web.json(200, Map.of("recovery_codes", codes)));
    }

    // 5.13
    @GetMapping("/bff/notes")
    public ResponseEntity<byte[]> listNotes(HttpServletRequest req, HttpServletResponse res) {
        Signed s = session(req, cookies.jar(req));
        return respond(req, res, ResourceController.list(notes, s.claims()));
    }

    // 5.14
    @PostMapping("/bff/notes")
    public ResponseEntity<byte[]> addNote(HttpServletRequest req, HttpServletResponse res) {
        Signed s = session(req, cookies.jar(req));
        return respond(req, res, ResourceController.add(notes, s.claims(), req));
    }

    // 5.15
    @DeleteMapping("/bff/notes/{id}")
    public ResponseEntity<byte[]> deleteNote(@PathVariable("id") String id, HttpServletRequest req, HttpServletResponse res) {
        Signed s = session(req, cookies.jar(req));
        return respond(req, res, ResourceController.delete(notes, s.claims(), id));
    }

    // 5.16
    @GetMapping("/bff/reports")
    public ResponseEntity<byte[]> reports(HttpServletRequest req, HttpServletResponse res) {
        Signed s = session(req, cookies.jar(req));
        return respond(req, res, ResourceController.reports(notes, s.claims()));
    }

    static void requirePermission(Claims c, String permission) {
        need(c.can(permission));
    }

    static void requireRole(Claims c, String role) {
        need(c.is(role));
    }
}
