package com.example.chabi.fullstack;

import com.example.chabi.fullstack.chabi.ChabiClient.Tokens;
import jakarta.servlet.http.Cookie;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;

/** The whole backend wired with fakes: a fake Chabi, a test key set and a clock tests move. */
final class Stack {

    static final String ORIGIN = "http://localhost:3001";

    final MutableClock clock = new MutableClock(Instant.parse("2026-12-09T10:00:00Z"));
    final TestKeys keys = new TestKeys(clock);
    final FakeChabi chabi = new FakeChabi();
    final Config cfg;
    final Jwks jwks;
    final TokenVerifier verifier;
    final Cookies cookies;
    final Refresher refresher;
    final Notes notes;
    final MockMvc mvc;

    Stack() {
        this(Map.of());
    }

    Stack(Map<String, String> overrides) {
        Map<String, String> s = settings();
        s.putAll(overrides);
        cfg = Config.from(s);
        jwks = new Jwks(keys::jwks, clock, cfg.alg());
        verifier = new TokenVerifier(cfg, jwks, clock);
        cookies = new Cookies(cfg, clock);
        refresher = new Refresher(chabi, clock);
        notes = new Notes(clock);
        mvc = MockMvcBuilders
                .standaloneSetup(new BffController(cfg, chabi, cookies, refresher, verifier, notes, clock),
                        new ResourceController(verifier, notes))
                .setControllerAdvice(new ErrorAdvice())
                .addFilters(new SecurityHeaders(cfg), new CsrfFilter(cfg))
                .build();
    }

    /** Settings of a backend under test; the secrets are random per run. */
    static Map<String, String> settings() {
        Map<String, String> s = new LinkedHashMap<>();
        s.put("CHABI_URL", TestKeys.ISSUER);
        s.put("CHABI_CLIENT_ID", TestKeys.CLIENT_ID);
        s.put("CHABI_CLIENT_SECRET", random());
        s.put("API_AUDIENCES", TestKeys.CLIENT_ID + "," + TestKeys.MOBILE_CLIENT_ID);
        s.put("SESSION_SECRET", random());
        return s;
    }

    static String random() {
        byte[] b = new byte[24];
        new SecureRandom().nextBytes(b);
        return HexFormat.of().formatHex(b);
    }

    long now() {
        return clock.instant().getEpochSecond();
    }

    /** A session cookie for a token with these claims changed, expiring in 15 minutes. */
    Cookie session(Object... claims) {
        return session(keys.tokenWith(claims), "rt-1", now() + 900, "sess-1");
    }

    Cookie session(String access, String refresh, long expiresAt, String sid) {
        return new Cookie(cookies.sessionName(),
                cookies.sealSession(new Cookies.SessionCookie(access, refresh, expiresAt, sid)));
    }

    Cookie mfa(String mfaToken, long expiresAt) {
        return new Cookie(cookies.mfaName(), cookies.sealMfa(new Cookies.MfaCookie(mfaToken, expiresAt)));
    }

    /** Fresh tokens as Chabi would issue them. */
    Tokens tokens(String refresh, Object... claims) {
        return new Tokens(keys.tokenWith(claims), 900, refresh, 86400, "sess-1");
    }

    /**
     * The Set-Cookie lines of a response. MockHttpServletResponse re-renders the lines the backend
     * wrote and adds an Expires attribute matching Max-Age (which the contract allows); it is
     * taken out here so tests compare the lines the backend wrote.
     */
    static List<String> setCookies(MvcResult r) {
        return r.getResponse().getHeaders("Set-Cookie").stream()
                .map(h -> h.replaceAll("; Expires=[^;]*", ""))
                .toList();
    }

    /** The Set-Cookie line for a name, if the response has one. */
    static Optional<String> setCookie(MvcResult r, String name) {
        return setCookies(r).stream().filter(h -> h.startsWith(name + "=")).findFirst();
    }

    /** The value a Set-Cookie line sets. */
    static String value(String setCookie) {
        String first = setCookie.split(";", 2)[0];
        return first.substring(first.indexOf('=') + 1);
    }
}
