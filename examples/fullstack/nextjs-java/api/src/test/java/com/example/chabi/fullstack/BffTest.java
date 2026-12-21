package com.example.chabi.fullstack;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.example.chabi.fullstack.chabi.ChabiClient.Session;
import com.example.chabi.fullstack.chabi.ChabiClient.Tokens;
import com.example.chabi.fullstack.chabi.ChabiError;
import jakarta.servlet.http.Cookie;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** The browser API (CONTRACT.md section 5), errors (section 8) and the cookie lifecycle (3.4). */
class BffTest {

    final Stack st = new Stack();

    static MockHttpServletRequestBuilder send(MockHttpServletRequestBuilder r, String body) {
        return r.header("Origin", Stack.ORIGIN).contentType("application/json")
                .content(body.getBytes(StandardCharsets.UTF_8));
    }

    ResultActions signin(Cookie... cookies) throws Exception {
        var r = send(post("/bff/signin"), "{\"email\":\"ada@example.com\",\"password\":\"pw\"}");
        if (cookies.length > 0) {
            r.cookie(cookies);
        }
        return st.mvc.perform(r);
    }

    static ChabiError mfaRequired() {
        return ChabiError.fromChabi("mfa_required", "two-step sign-in required",
                Map.of("mfa_token", "mfa-secret-token", "expires_in", "600"));
    }

    String cleared(String name) {
        return name + "=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax";
    }

    @Test
    void info() throws Exception {
        st.mvc.perform(get("/bff/info")).andExpect(status().isOk())
                .andExpect(content().json("{\"stack\":\"nextjs-java\",\"backend\":\"java\",\"transport\":\"rest\"}", true));
    }

    @Test
    void signinSetsTheSessionCookie() throws Exception {
        st.chabi.onLogin = () -> st.tokens("rt-1");
        MvcResult r = signin(st.mfa("old", st.now() + 100)).andExpect(status().isOk())
                .andExpect(content().json("{\"status\":\"signed_in\"}", true)).andReturn();
        String set = Stack.setCookie(r, "chabi-nextjs-java").orElseThrow();
        assertThat(set).matches("chabi-nextjs-java=[A-Za-z0-9_-]+; Path=/; Max-Age=86400; HttpOnly; SameSite=Lax");
        Cookies.SessionCookie s = st.cookies.openSession(Stack.value(set)).orElseThrow();
        assertThat(s.refreshToken()).isEqualTo("rt-1");
        assertThat(s.sessionId()).isEqualTo("sess-1");
        assertThat(s.expiresAt()).isEqualTo(st.now() + 900);
        assertThat(Stack.setCookies(r)).contains(cleared("chabi-nextjs-java-mfa"));
        // Tokens never reach the body.
        assertThat(r.getResponse().getContentAsString()).doesNotContain("rt-1");
    }

    @Test
    void signinWithoutMfaCookieDoesNotClearIt() throws Exception {
        st.chabi.onLogin = () -> st.tokens("rt-1");
        MvcResult r = signin().andExpect(status().isOk()).andReturn();
        assertThat(Stack.setCookies(r)).hasSize(1);
    }

    @Test
    void mfaRequiredSetsTheMfaCookieAndHidesTheToken() throws Exception {
        st.chabi.onLogin = () -> { throw mfaRequired(); };
        MvcResult r = signin().andExpect(status().isOk())
                .andExpect(content().json("{\"status\":\"mfa_required\"}", true)).andReturn();
        assertThat(r.getResponse().getContentAsString()).doesNotContain("mfa-secret-token");
        String set = Stack.setCookie(r, "chabi-nextjs-java-mfa").orElseThrow();
        assertThat(set).matches("chabi-nextjs-java-mfa=[A-Za-z0-9_-]+; Path=/; Max-Age=300; HttpOnly; SameSite=Lax");
        Cookies.MfaCookie m = st.cookies.openMfa(Stack.value(set)).orElseThrow();
        assertThat(m.mfaToken()).isEqualTo("mfa-secret-token");
        assertThat(m.expiresAt()).isEqualTo(st.now() + 300);
        assertThat(Stack.setCookie(r, "chabi-nextjs-java")).isEmpty();
    }

    @Test
    void mfaCookieLifetimeFollowsChabiWhenShorter() throws Exception {
        st.chabi.onLogin = () -> { throw ChabiError.fromChabi("mfa_required", "", Map.of("mfa_token", "m", "expires_in", "120")); };
        MvcResult r = signin().andReturn();
        assertThat(st.cookies.openMfa(Stack.value(Stack.setCookie(r, "chabi-nextjs-java-mfa").orElseThrow()))
                .orElseThrow().expiresAt()).isEqualTo(st.now() + 120);
        st.chabi.onLogin = () -> { throw ChabiError.fromChabi("mfa_required", "", Map.of("mfa_token", "m", "expires_in", "900")); };
        r = signin().andReturn();
        assertThat(st.cookies.openMfa(Stack.value(Stack.setCookie(r, "chabi-nextjs-java-mfa").orElseThrow()))
                .orElseThrow().expiresAt()).isEqualTo(st.now() + 300);
    }

    @Test
    void mfaStep() throws Exception {
        st.chabi.onLoginMfa = () -> st.tokens("rt-9");
        MvcResult r = st.mvc.perform(send(post("/bff/signin/mfa"), "{\"code\":\"123456\"}").cookie(st.mfa("m-1", st.now() + 200)))
                .andExpect(status().isOk()).andExpect(content().json("{\"status\":\"signed_in\"}", true)).andReturn();
        assertThat(st.chabi.calls).contains("loginMfa m-1 123456");
        assertThat(Stack.setCookie(r, "chabi-nextjs-java")).isPresent();
        assertThat(Stack.setCookies(r)).contains(cleared("chabi-nextjs-java-mfa"));
    }

    @Test
    void mfaStepWithoutCookie() throws Exception {
        MvcResult r = st.mvc.perform(send(post("/bff/signin/mfa"), "{\"code\":\"123456\"}"))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error.code").value("invalid_mfa_token")).andReturn();
        assertThat(Stack.setCookies(r)).contains(cleared("chabi-nextjs-java-mfa"));
        r = st.mvc.perform(send(post("/bff/signin/mfa"), "{\"code\":\"1\"}").cookie(st.mfa("m", st.now() - 1)))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error.code").value("invalid_mfa_token")).andReturn();
        assertThat(Stack.setCookies(r)).contains(cleared("chabi-nextjs-java-mfa"));
        assertThat(st.chabi.calls).isEmpty();
    }

    @Test
    void mfaStepFailures() throws Exception {
        Cookie m = st.mfa("m", st.now() + 200);
        st.chabi.onLoginMfa = () -> { throw ChabiError.fromChabi("invalid_mfa_code", "wrong", null); };
        MvcResult r = st.mvc.perform(send(post("/bff/signin/mfa"), "{\"code\":\"1\"}").cookie(m))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error.code").value("invalid_mfa_code")).andReturn();
        assertThat(Stack.setCookies(r)).isEmpty();
        for (String code : new String[] {"invalid_mfa_token", "account_locked"}) {
            st.chabi.onLoginMfa = () -> { throw ChabiError.fromChabi(code, "", null); };
            r = st.mvc.perform(send(post("/bff/signin/mfa"), "{\"code\":\"1\"}").cookie(m))
                    .andExpect(jsonPath("$.error.code").value(code)).andReturn();
            assertThat(Stack.setCookies(r)).containsExactly(cleared("chabi-nextjs-java-mfa"));
        }
        st.chabi.onLoginMfa = () -> { throw ChabiError.fromChabi("rate_limited", "", Map.of("retry_after_seconds", "7")); };
        r = st.mvc.perform(send(post("/bff/signin/mfa"), "{\"code\":\"1\"}").cookie(m))
                .andExpect(status().isTooManyRequests()).andExpect(header().string("Retry-After", "7")).andReturn();
        assertThat(Stack.setCookies(r)).isEmpty();
    }

    @Test
    void errorsPassThroughWithoutDetails() throws Exception {
        Object[][] cases = {
                {"invalid_credentials", 401}, {"account_locked", 423}, {"rate_limited", 429}, {"email_not_verified", 403},
                {"account_disabled", 403}, {"invalid_client", 401}, {"internal_error", 502}, {"invalid_query", 502},
                {"something_new", 502}};
        for (Object[] c : cases) {
            String code = (String) c[0];
            st.chabi.onLogin = () -> { throw ChabiError.fromChabi(code, "chabi says", Map.of("mfa_token", "leak", "x", "y")); };
            String body = signin().andExpect(status().is((Integer) c[1]))
                    .andExpect(jsonPath("$.error.code").value(((Integer) c[1]) == 502 ? "upstream_error" : code))
                    .andExpect(jsonPath("$.error.message").isString())
                    .andExpect(jsonPath("$.error.details").doesNotExist())
                    .andReturn().getResponse().getContentAsString();
            assertThat(body).doesNotContain("leak");
        }
        st.chabi.onLogin = () -> { throw ChabiError.unavailable("down"); };
        signin().andExpect(status().isServiceUnavailable()).andExpect(jsonPath("$.error.code").value("chabi_unavailable"));
    }

    @Test
    void unexpectedFailuresAreInternalErrorsInJson() throws Exception {
        st.chabi.onLogin = () -> { throw new IllegalStateException("secret detail rt-xyz"); };
        String body = signin().andExpect(status().isInternalServerError())
                .andExpect(content().contentTypeCompatibleWith("application/json"))
                .andExpect(content().json("{\"error\":{\"code\":\"internal_error\"}}"))
                .andReturn().getResponse().getContentAsString();
        assertThat(body).doesNotContain("rt-xyz");
    }

    @Test
    void retryAfterOnLockedAndRateLimited() throws Exception {
        st.chabi.onLogin = () -> { throw ChabiError.fromChabi("account_locked", "", Map.of("retry_after_seconds", "60")); };
        signin().andExpect(status().is(423)).andExpect(header().string("Retry-After", "60"));
        st.chabi.onLogin = () -> { throw ChabiError.fromChabi("invalid_credentials", "", Map.of("retry_after_seconds", "60")); };
        signin().andExpect(status().is(401)).andExpect(header().doesNotExist("Retry-After"));
    }

    @Test
    void validationDetailsPassThrough() throws Exception {
        st.chabi.onLogin = () -> { throw ChabiError.fromChabi("validation_failed", "bad", Map.of("email", "must be an email")); };
        signin().andExpect(status().isBadRequest())
                .andExpect(content().json("{\"error\":{\"code\":\"validation_failed\",\"details\":{\"email\":\"must be an email\"}}}"));
    }

    @Test
    void signup() throws Exception {
        st.chabi.onLogin = () -> st.tokens("rt-1");
        MvcResult r = st.mvc.perform(send(post("/bff/signup"), "{\"name\":\"\",\"email\":\"ada@example.com\",\"password\":\"pw\"}"))
                .andExpect(status().isCreated()).andExpect(content().json("{\"status\":\"signed_in\"}", true)).andReturn();
        assertThat(Stack.setCookie(r, "chabi-nextjs-java")).isPresent();
        assertThat(st.chabi.calls).containsExactly("register ada@example.com", "login ada@example.com");
        for (ChabiError e : new ChabiError[] {mfaRequired(), ChabiError.fromChabi("invalid_credentials", "", null),
                ChabiError.fromChabi("email_not_verified", "", null), ChabiError.fromChabi("account_locked", "", null)}) {
            st.chabi.onLogin = () -> { throw e; };
            r = st.mvc.perform(send(post("/bff/signup"), "{\"email\":\"ada@example.com\",\"password\":\"pw\"}"))
                    .andExpect(status().isAccepted()).andExpect(content().json("{\"status\":\"check_email\"}", true)).andReturn();
            assertThat(Stack.setCookies(r)).isEmpty();
        }
        st.chabi.onRegister = () -> { throw ChabiError.fromChabi("email_taken", "", null); };
        st.mvc.perform(send(post("/bff/signup"), "{\"email\":\"ada@example.com\",\"password\":\"pw\"}"))
                .andExpect(status().isConflict()).andExpect(jsonPath("$.error.code").value("email_taken"));
    }

    @Test
    void bodies() throws Exception {
        st.mvc.perform(send(post("/bff/signin"), "[]")).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("invalid_json"));
        st.mvc.perform(send(post("/bff/signin"), "")).andExpect(jsonPath("$.error.code").value("invalid_json"));
        st.mvc.perform(send(post("/bff/signin"), "{\"email\":")).andExpect(jsonPath("$.error.code").value("invalid_json"));
        st.mvc.perform(send(post("/bff/signin"), "{} {}")).andExpect(jsonPath("$.error.code").value("invalid_json"));
        st.mvc.perform(send(post("/bff/signin"), "{\"email\":1,\"password\":\"p\"}")).andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("validation_failed"))
                .andExpect(jsonPath("$.error.details.email").exists());
        st.mvc.perform(send(post("/bff/signin"), "{\"pad\":\"" + "x".repeat(16384) + "\"}"))
                .andExpect(status().isPayloadTooLarge()).andExpect(jsonPath("$.error.code").value("payload_too_large"));
        assertThat(st.chabi.calls).isEmpty();
        // A missing string counts as "".
        st.chabi.onLogin = () -> { throw ChabiError.fromChabi("invalid_credentials", "", null); };
        st.mvc.perform(send(post("/bff/signin"), "{}")).andExpect(status().isUnauthorized());
        assertThat(st.chabi.calls).containsExactly("login ");
    }

    @Test
    void signoutAlwaysClearsBoth() throws Exception {
        MvcResult r = st.mvc.perform(send(post("/bff/signout"), "")).andExpect(status().isNoContent()).andReturn();
        assertThat(Stack.setCookies(r)).containsExactlyInAnyOrder(cleared("chabi-nextjs-java"), cleared("chabi-nextjs-java-mfa"));
        assertThat(st.chabi.calls).isEmpty();
        st.chabi.onLogout = () -> { throw ChabiError.unavailable("down"); };
        r = st.mvc.perform(send(post("/bff/signout"), "").cookie(st.session())).andExpect(status().isNoContent()).andReturn();
        assertThat(st.chabi.calls).containsExactly("logout rt-1");
        assertThat(Stack.setCookies(r)).containsExactlyInAnyOrder(cleared("chabi-nextjs-java"), cleared("chabi-nextjs-java-mfa"));
    }

    @Test
    void sessionEndpointsNeedASession() throws Exception {
        for (String path : new String[] {"/bff/me", "/bff/me/live", "/bff/sessions", "/bff/mfa", "/bff/notes", "/bff/reports"}) {
            st.mvc.perform(get(path)).andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error.code").value("missing_session"));
        }
        assertThat(st.chabi.calls).isEmpty();
    }

    @Test
    void tamperedCookieIsClearedAndCountsAsSignedOut() throws Exception {
        Cookie good = st.session();
        String v = good.getValue();
        char last = v.charAt(v.length() - 2);
        Cookie bad = new Cookie(good.getName(), v.substring(0, v.length() - 2) + (last == 'A' ? 'B' : 'A') + v.charAt(v.length() - 1));
        MvcResult r = st.mvc.perform(get("/bff/me").cookie(bad)).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("missing_session")).andReturn();
        assertThat(Stack.setCookies(r)).containsExactly(cleared("chabi-nextjs-java"));
        // A session cookie sealed under the MFA name does not open either.
        Cookie swapped = new Cookie("chabi-nextjs-java", st.mfa("m", st.now() + 100).getValue());
        st.mvc.perform(get("/bff/me").cookie(swapped)).andExpect(jsonPath("$.error.code").value("missing_session"));
        assertThat(st.chabi.calls).isEmpty();
    }

    @Test
    void cookieWithABadAccessTokenIsCleared() throws Exception {
        MvcResult r = st.mvc.perform(get("/bff/me").cookie(st.session("aud", TestKeys.MOBILE_CLIENT_ID)))
                .andExpect(status().isUnauthorized()).andExpect(jsonPath("$.error.code").value("invalid_token")).andReturn();
        assertThat(Stack.setCookies(r)).containsExactly(cleared("chabi-nextjs-java"));
    }

    @Test
    void me() throws Exception {
        st.chabi.onMe = () -> new com.example.chabi.fullstack.chabi.ChabiClient.Profile("user-1", "ada@example.com", "Ada",
                List.of("editor"), List.of("notes:read", "notes:write"));
        st.mvc.perform(get("/bff/me").cookie(st.session())).andExpect(status().isOk())
                .andExpect(content().json("{\"sub\":\"user-1\",\"email\":\"ada@example.com\",\"name\":\"Ada\",\"roles\":[\"editor\"],"
                        + "\"permissions\":[\"notes:read\",\"notes:write\"],\"session_id\":\"sess-1\"}", true));
    }

    @Test
    void userCallRefusedByChabiClearsTheCookie() throws Exception {
        for (String code : new String[] {"invalid_token", "unauthenticated"}) {
            st.chabi.onMe = () -> { throw ChabiError.fromChabi(code, "", null); };
            MvcResult r = st.mvc.perform(get("/bff/me").cookie(st.session())).andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.error.code").value(code)).andReturn();
            assertThat(Stack.setCookies(r)).containsExactly(cleared("chabi-nextjs-java"));
        }
        st.chabi.onMe = () -> { throw ChabiError.fromChabi("rate_limited", "", null); };
        MvcResult r = st.mvc.perform(get("/bff/me").cookie(st.session())).andExpect(status().isTooManyRequests()).andReturn();
        assertThat(Stack.setCookies(r)).isEmpty();
    }

    @Test
    void live() throws Exception {
        st.mvc.perform(get("/bff/me/live").cookie(st.session())).andExpect(status().isOk())
                .andExpect(content().json("{\"active\":true,\"sub\":\"user-1\",\"email\":\"ada@example.com\",\"roles\":[\"reader\"],"
                        + "\"permissions\":[\"notes:read\"],\"session_id\":\"sess-1\"}", true));
        st.chabi.onIntrospect = t -> new com.example.chabi.fullstack.chabi.ChabiClient.Introspection(false, "", "", List.of(), List.of(), "");
        MvcResult r = st.mvc.perform(get("/bff/me/live").cookie(st.session())).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("invalid_token")).andReturn();
        assertThat(Stack.setCookies(r)).containsExactly(cleared("chabi-nextjs-java"));
    }

    @Test
    void sessions() throws Exception {
        st.chabi.onSessions = () -> List.of(
                new Session("sess-2", "10.0.0.2", "Other", Instant.parse("2026-12-09T09:00:00.987Z")),
                new Session("sess-1", "10.0.0.1", "Mine", Instant.parse("2026-12-08T09:00:00Z")));
        st.mvc.perform(get("/bff/sessions").cookie(st.session())).andExpect(status().isOk())
                .andExpect(content().json("{\"items\":["
                        + "{\"id\":\"sess-2\",\"ip\":\"10.0.0.2\",\"user_agent\":\"Other\",\"created_at\":\"2026-12-09T09:00:00Z\",\"current\":false},"
                        + "{\"id\":\"sess-1\",\"ip\":\"10.0.0.1\",\"user_agent\":\"Mine\",\"created_at\":\"2026-12-08T09:00:00Z\",\"current\":true}]}", true));
    }

    @Test
    void revokeSession() throws Exception {
        MvcResult r = st.mvc.perform(send(delete("/bff/sessions/sess-2"), "").cookie(st.session())).andExpect(status().isNoContent()).andReturn();
        assertThat(st.chabi.calls).containsExactly("revoke sess-2");
        assertThat(Stack.setCookies(r)).isEmpty();
        r = st.mvc.perform(send(delete("/bff/sessions/sess-1"), "").cookie(st.session())).andExpect(status().isNoContent()).andReturn();
        assertThat(Stack.setCookies(r)).containsExactly(cleared("chabi-nextjs-java"));
        st.chabi.onRevoke = () -> { throw ChabiError.fromChabi("not_found", "", null); };
        st.mvc.perform(send(delete("/bff/sessions/sess-9"), "").cookie(st.session())).andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error.code").value("not_found"));
    }

    @Test
    void revokeSessionChecksTheIdFormat() throws Exception {
        for (String id : new String[] {"a_b", "a.b", "x".repeat(65), "%20"}) {
            st.mvc.perform(send(delete("/bff/sessions/" + id), "").cookie(st.session())).andExpect(status().isNotFound())
                    .andExpect(jsonPath("$.error.code").value("not_found"));
        }
        assertThat(st.chabi.calls).isEmpty();
    }

    @Test
    void mfaEndpoints() throws Exception {
        st.mvc.perform(get("/bff/mfa").cookie(st.session())).andExpect(content().json("{\"enabled\":false,\"recovery_codes_left\":0}", true));
        st.mvc.perform(send(post("/bff/mfa/totp"), "{\"password\":\"pw\"}").cookie(st.session())).andExpect(status().isOk())
                .andExpect(content().json("{\"secret\":\"SECRETSECRET\",\"otpauth_uri\":\"otpauth://totp/x\"}", true));
        st.mvc.perform(send(post("/bff/mfa/totp/confirm"), "{\"code\":\"123456\"}").cookie(st.session())).andExpect(status().isOk())
                .andExpect(content().json("{\"recovery_codes\":[\"AAAA-BBBB-CCCC-DDDD\"]}", true));
        assertThat(st.chabi.calls).contains("confirmTotp 123456");
        st.chabi.onBeginTotp = () -> { throw ChabiError.fromChabi("mfa_already_enabled", "", null); };
        st.mvc.perform(send(post("/bff/mfa/totp"), "{\"password\":\"pw\"}").cookie(st.session())).andExpect(status().isConflict())
                .andExpect(jsonPath("$.error.code").value("mfa_already_enabled"));
    }

    @Test
    void unknownPathAndMethod() throws Exception {
        st.mvc.perform(get("/bff/nowhere")).andExpect(status().isNotFound())
                .andExpect(content().json("{\"error\":{\"code\":\"not_found\"}}"));
        st.mvc.perform(get("/bff/signin")).andExpect(status().isMethodNotAllowed())
                .andExpect(jsonPath("$.error.code").value("method_not_allowed"))
                .andExpect(header().string("Allow", org.hamcrest.Matchers.containsString("POST")));
        st.mvc.perform(send(put("/bff/notes"), "{}")).andExpect(status().isMethodNotAllowed());
    }

    @Test
    void browserAddressAndAgentAreForwarded() throws Exception {
        st.chabi.onLogin = () -> st.tokens("rt-1");
        st.mvc.perform(send(post("/bff/signin"), "{}").header("User-Agent", "Browser/1.0 " + "x".repeat(600))
                .header("X-Forwarded-For", "203.0.113.9").with(req -> { req.setRemoteAddr("192.0.2.1"); return req; }));
        var meta = st.chabi.metas.get(0);
        assertThat(meta.forwardedFor()).isEqualTo("192.0.2.1");
        assertThat(meta.userAgent()).startsWith("Browser/1.0 ").hasSize(512);
    }

    @Test
    void forwardedForIsTrustedOnlyWhenConfigured() throws Exception {
        Stack trusting = new Stack(Map.of("TRUST_PROXY_HEADERS", "true"));
        trusting.chabi.onLogin = () -> trusting.tokens("rt-1");
        trusting.mvc.perform(send(post("/bff/signin"), "{}").header("X-Forwarded-For", "198.51.100.1, 203.0.113.1")
                .header("X-Forwarded-For", "198.51.100.2, 203.0.113.9 ")
                .with(req -> { req.setRemoteAddr("192.0.2.1"); return req; }));
        trusting.mvc.perform(send(post("/bff/signin"), "{}").header("X-Forwarded-For", "203.0.113.1, not-an-ip")
                .with(req -> { req.setRemoteAddr("192.0.2.1"); return req; }));
        trusting.mvc.perform(send(post("/bff/signin"), "{}").header("X-Forwarded-For", "2001:db8::1")
                .with(req -> { req.setRemoteAddr("192.0.2.1"); return req; }));
        assertThat(trusting.chabi.metas).extracting(m -> m.forwardedFor()).containsExactly("203.0.113.9", "192.0.2.1", "2001:db8::1");
    }

    @Test
    void cookiesAreNotSentOnPublicEndpoints() throws Exception {
        MvcResult r = st.mvc.perform(get("/bff/info").cookie(st.session())).andReturn();
        assertThat(Stack.setCookies(r)).isEmpty();
    }

    @Test
    void refreshedTokensAreUsedForTheCall() throws Exception {
        Tokens fresh = st.tokens("rt-new", "permissions", List.of("notes:read", "notes:write"));
        st.chabi.onRefresh = rt -> fresh;
        Cookie c = st.session(st.keys.tokenWith("exp", st.now() + 5), "rt-old", st.now() + 5, "sess-1");
        st.mvc.perform(send(post("/bff/notes"), "{\"text\":\"after refresh\"}").cookie(c)).andExpect(status().isCreated());
    }

    @Test
    void signupClearsTheMfaCookie() throws Exception {
        st.chabi.onLogin = () -> st.tokens("rt-1");
        MvcResult r = st.mvc.perform(send(post("/bff/signup"), "{\"email\":\"ada@example.com\",\"password\":\"pw\"}")
                .cookie(st.mfa("old", st.now() + 100))).andExpect(status().isCreated()).andReturn();
        assertThat(Stack.setCookies(r)).contains(cleared("chabi-nextjs-java-mfa"));
    }

    @Test
    void malformedSessionIdIsNotFoundBeforeAnything_noCookieNeeded() throws Exception {
        // With no cookie the answer is still 404 (the id is checked first), and Chabi is never called.
        st.mvc.perform(send(delete("/bff/sessions/a_b"), "")).andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error.code").value("not_found"));
        // An expiring cookie would refresh first if the session were resolved first.
        st.mvc.perform(send(delete("/bff/sessions/a.b"), "")
                .cookie(st.session(st.keys.tokenWith(), "rt-1", st.now() + 1, "sess-1")))
                .andExpect(status().isNotFound());
        assertThat(st.chabi.calls).isEmpty();
    }

    @Test
    void tokensWithoutSessionIdAreUpstreamError() throws Exception {
        st.chabi.onLogin = () -> new Tokens(st.keys.tokenWith(), 900, "rt-1", 86400, "");
        MvcResult r = signin().andExpect(status().isBadGateway())
                .andExpect(jsonPath("$.error.code").value("upstream_error")).andReturn();
        assertThat(Stack.setCookies(r)).isEmpty();
        st.chabi.onLogin = () -> new Tokens(st.keys.tokenWith(), 900, "rt-1", 86400, null);
        r = signin().andExpect(status().isBadGateway()).andReturn();
        assertThat(Stack.setCookies(r)).isEmpty();
    }

    @Test
    void mfaRequiredWithBadExpiresInIsUpstreamError() throws Exception {
        for (String bad : new String[] {"0", "-5", "abc", "", "1.5", "0.0"}) {
            st.chabi.onLogin = () -> { throw ChabiError.fromChabi("mfa_required", "x",
                    Map.of("mfa_token", "t", "expires_in", bad)); };
            MvcResult r = signin().andExpect(status().isBadGateway())
                    .andExpect(jsonPath("$.error.code").value("upstream_error")).andReturn();
            assertThat(Stack.setCookies(r)).isEmpty();
        }
    }

    @Test
    void mfaRequiredWholeNumberWithDecimalPointIsAccepted() throws Exception {
        st.chabi.onLogin = () -> { throw ChabiError.fromChabi("mfa_required", "", Map.of("mfa_token", "m", "expires_in", "120.0")); };
        MvcResult r = signin().andExpect(status().isOk()).andReturn();
        assertThat(st.cookies.openMfa(Stack.value(Stack.setCookie(r, "chabi-nextjs-java-mfa").orElseThrow()))
                .orElseThrow().expiresAt()).isEqualTo(st.now() + 120);
    }
}
