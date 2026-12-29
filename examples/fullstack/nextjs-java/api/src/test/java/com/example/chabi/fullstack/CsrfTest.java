package com.example.chabi.fullstack;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.example.chabi.fullstack.chabi.ChabiError;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** The cross-site request check (CONTRACT.md section 4.1). */
class CsrfTest {

    final Stack st = new Stack();

    MockHttpServletRequestBuilder signin() {
        st.chabi.onLogin = () -> { throw ChabiError.fromChabi("invalid_credentials", "x", null); };
        return post("/bff/signin").content("{\"email\":\"a@example.com\",\"password\":\"p\"}");
    }

    void refused(MockHttpServletRequestBuilder req) throws Exception {
        MvcResult r = st.mvc.perform(req.cookie(st.session()))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error.code").value("forbidden_origin"))
                .andReturn();
        assertThat(Stack.setCookies(r)).isEmpty();
        assertThat(st.chabi.calls).isEmpty();
    }

    @Test
    void missingOrigin() throws Exception {
        refused(signin().contentType("application/json"));
    }

    @Test
    void moreThanOneOriginHeaderIsRefused() throws Exception {
        refused(signin().contentType("application/json").header("Origin", Stack.ORIGIN, Stack.ORIGIN));
        refused(signin().contentType("application/json").header("Origin", Stack.ORIGIN, "http://evil.example"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"null", "http://evil.example", "https://localhost:3001", "http://localhost:3002",
            "http://localhost:3001/", "http://localhost:3001.evil.example", "http://localhost", "HTTP://LOCALHOST:3001",
            "http://localhost:3001 ", ""})
    void foreignOrLookAlikeOrigin(String origin) throws Exception {
        refused(signin().contentType("application/json").header("Origin", origin));
    }

    @ParameterizedTest
    @ValueSource(strings = {"text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x",
            "application/jsonx", "application/json-patch+json"})
    void wrongContentType(String type) throws Exception {
        refused(signin().header("Origin", Stack.ORIGIN).contentType(type));
    }

    @Test
    void missingContentType() throws Exception {
        refused(signin().header("Origin", Stack.ORIGIN));
    }

    @Test
    void bodilessRequestsNeedTheHeadersToo() throws Exception {
        refused(post("/bff/signout").header("Origin", Stack.ORIGIN));
        refused(delete("/bff/sessions/sess-2").header("Origin", Stack.ORIGIN));
        refused(delete("/bff/notes/0011223344556677").contentType("application/json"));
    }

    @Test
    void unknownPathsUnderBffAreCheckedFirst() throws Exception {
        refused(post("/bff/nowhere").contentType("text/plain").header("Origin", Stack.ORIGIN));
    }

    @ParameterizedTest
    @ValueSource(strings = {"application/json", "application/json; charset=utf-8", "Application/JSON"})
    void sameOriginJsonPasses(String type) throws Exception {
        st.mvc.perform(signin().contentType(type).header("Origin", Stack.ORIGIN))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("invalid_credentials"));
    }

    @Test
    void readsAreNotChecked() throws Exception {
        st.mvc.perform(get("/bff/info")).andExpect(status().isOk());
    }

    @Test
    void apiIsNotChecked() throws Exception {
        st.mvc.perform(post("/api/notes").contentType("text/plain").header("Origin", "http://evil.example")
                        .header("Authorization", "Bearer " + st.keys.tokenWith("permissions", java.util.List.of("notes:write")))
                        .content("{\"text\":\"hi\"}"))
                .andExpect(status().isCreated());
    }

    org.springframework.test.web.servlet.request.RequestPostProcessor uriOf(String raw) {
        return r -> { ((org.springframework.mock.web.MockHttpServletRequest) r).setRequestURI(raw); return r; };
    }

    void neverReaches(MockHttpServletRequestBuilder req) throws Exception {
        MvcResult r = st.mvc.perform(req).andReturn();
        assertThat(r.getResponse().getStatus()).isIn(403, 404, 405);
        assertThat(Stack.setCookies(r)).isEmpty();
        assertThat(st.chabi.calls).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"/%62ff/signin", "/bff/%73ignin", "/%62ff/%73ignin", "/bff/./signin", "/x/../bff/signin",
            "/bff/signin;x", "/bff;a=b/signin", "/bff/signin/", "/BFF/signin", "//bff/signin", "/bff//signin",
            "/./bff/signin", "/bff/%zz"})
    void validOriginSpellingsNeverReachSignin(String path) throws Exception {
        st.chabi.onLogin = () -> st.tokens("rt-1");
        String body = "{\"email\":\"a@example.com\",\"password\":\"p\"}";
        // The request URI is set as sent, whatever the URI parser would make of it.
        neverReaches(post("/bff/signin").with(uriOf(path)).content(body).contentType("application/json")
                .header("Origin", Stack.ORIGIN));
        neverReaches(post("/bff/signin").with(uriOf(path)).content(body).contentType("application/json")
                .header("Origin", "http://evil.example"));
        neverReaches(post("/bff/signin").with(uriOf(path)).content(body).contentType("text/plain")
                .header("Origin", Stack.ORIGIN));
    }

    @ParameterizedTest
    @ValueSource(strings = {"/BFF/me", "/%62ff/me", "/bff/./me", "/bff/me/", "//bff/me"})
    void readsBySpellingNeverSucceed(String path) throws Exception {
        MvcResult r = st.mvc.perform(get("/bff/me").with(uriOf(path)).cookie(st.session())).andReturn();
        assertThat(r.getResponse().getStatus()).isIn(404, 405);
        assertThat(st.chabi.calls).isEmpty();
    }
}
