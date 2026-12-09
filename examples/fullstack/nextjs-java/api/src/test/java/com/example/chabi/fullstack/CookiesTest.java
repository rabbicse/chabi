package com.example.chabi.fullstack;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Cookie names, payloads and attributes (CONTRACT.md sections 3.1 to 3.3). */
class CookiesTest {

    static Map<String, String> with(String k, String v) {
        Map<String, String> s = Stack.settings();
        s.put(k, v);
        return s;
    }

    @Test
    void namesFollowTheSetting() {
        Cookies c = new Cookies(Config.from(Stack.settings()), new MutableClock(Instant.EPOCH));
        assertThat(c.sessionName()).isEqualTo("chabi-nextjs-java");
        assertThat(c.mfaName()).isEqualTo("chabi-nextjs-java-mfa");
    }

    @Test
    void httpsPrefixesHostAndAddsSecure() {
        Cookies c = new Cookies(Config.from(with("APP_ORIGIN", "https://notes.example.com")), new MutableClock(Instant.EPOCH));
        assertThat(c.sessionName()).isEqualTo("__Host-chabi-nextjs-java");
        assertThat(c.mfaName()).isEqualTo("__Host-chabi-nextjs-java-mfa");
        assertThat(c.setHeader(c.sessionName(), "v", 60))
                .isEqualTo("__Host-chabi-nextjs-java=v; Path=/; Max-Age=60; HttpOnly; SameSite=Lax; Secure");
    }

    @Test
    void attributesOnHttp() {
        Cookies c = new Cookies(Config.from(Stack.settings()), new MutableClock(Instant.EPOCH));
        assertThat(c.setHeader("chabi-nextjs-java", "v", 2592000))
                .isEqualTo("chabi-nextjs-java=v; Path=/; Max-Age=2592000; HttpOnly; SameSite=Lax");
        assertThat(c.setHeader("chabi-nextjs-java", "", 0))
                .isEqualTo("chabi-nextjs-java=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax");
    }

    @Test
    void sessionPayloadRoundTripsAndNeedsEveryMember() {
        Cookies c = new Cookies(Config.from(Stack.settings()), new MutableClock(Instant.EPOCH));
        var s = new Cookies.SessionCookie("a", "r", 1700000000L, "s");
        assertThat(c.openSession(c.sealSession(s))).contains(s);

        Sealer raw = c.sessionSealer();
        String name = c.sessionName();
        assertThat(c.openSession(raw.seal(name, bytes("{\"access_token\":\"a\",\"refresh_token\":\"r\",\"expires_at\":1,\"session_id\":\"s\",\"extra\":true}"))))
                .isPresent();
        assertThat(c.openSession(raw.seal(name, bytes("{\"access_token\":\"a\",\"refresh_token\":\"r\",\"expires_at\":1}")))).isEmpty();
        assertThat(c.openSession(raw.seal(name, bytes("{\"access_token\":1,\"refresh_token\":\"r\",\"expires_at\":1,\"session_id\":\"s\"}")))).isEmpty();
        assertThat(c.openSession(raw.seal(name, bytes("{\"access_token\":\"a\",\"refresh_token\":\"r\",\"expires_at\":\"1\",\"session_id\":\"s\"}")))).isEmpty();
        assertThat(c.openSession(raw.seal(name, bytes("{\"access_token\":\"a\",\"refresh_token\":\"r\",\"expires_at\":1.5,\"session_id\":\"s\"}")))).isEmpty();
        assertThat(c.openSession(raw.seal(name, bytes("[1,2]")))).isEmpty();
        assertThat(c.openSession(raw.seal(name, bytes("not json")))).isEmpty();
    }

    @Test
    void mfaCookieOpensOnlyBeforeItExpires() {
        MutableClock clock = new MutableClock(Instant.ofEpochSecond(1700000000L));
        Cookies c = new Cookies(Config.from(Stack.settings()), clock);
        String v = c.sealMfa(new Cookies.MfaCookie("m", 1700000300L));
        assertThat(c.openMfa(v)).contains(new Cookies.MfaCookie("m", 1700000300L));
        clock.set(Instant.ofEpochSecond(1700000300L));
        assertThat(c.openMfa(v)).isEmpty();
    }

    @Test
    void theContractVectorsOpenAsPayloads() {
        // The vectors are sealed under the names of the vite-go stack.
        MutableClock clock = new MutableClock(Instant.ofEpochSecond(1700000000L));
        Map<String, String> s = Stack.settings();
        s.put("SESSION_SECRET", SealerTest.VECTOR_SECRET);
        s.put("SESSION_COOKIE", "chabi-vite-go");
        Cookies c = new Cookies(Config.from(s), clock);
        assertThat(c.openSession(SealerTest.SESSION_VECTOR)).contains(new Cookies.SessionCookie("a", "r", 1700000000L, "s"));
        assertThat(c.openMfa(SealerTest.MFA_VECTOR)).contains(new Cookies.MfaCookie("m", 1700000300L));
        assertThat(c.openSession(SealerTest.MFA_VECTOR)).isEmpty();
        assertThat(c.openMfa(SealerTest.SESSION_VECTOR)).isEmpty();
    }

    static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }
}
