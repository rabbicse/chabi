package com.example.chabi.fullstack;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** Response headers (CONTRACT.md section 4.5). */
class HeadersTest {

    static final String CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            + "font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; "
            + "frame-ancestors 'none'";

    MockHttpServletResponse run(Stack st, MockHttpServletRequestBuilder req) throws Exception {
        return st.mvc.perform(req.header("Origin", "http://evil.example")).andReturn().getResponse();
    }

    void plain(MockHttpServletResponse r, int status) {
        assertThat(r.getStatus()).isEqualTo(status);
        assertThat(r.getHeader("Content-Security-Policy")).isEqualTo(CSP);
        assertThat(r.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
        assertThat(r.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
        assertThat(r.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(r.getHeader("Strict-Transport-Security")).isNull();
        assertThat(r.getHeaderNames()).noneMatch(h -> h.toLowerCase().startsWith("access-control-"));
    }

    @Test
    void onSuccess() throws Exception {
        plain(run(new Stack(), get("/bff/info")), 200);
    }

    @Test
    void onNotFound() throws Exception {
        Stack st = new Stack();
        plain(run(st, get("/bff/nowhere")), 404);
        plain(run(st, get("/api/nowhere")), 404);
    }

    @Test
    void onErrors() throws Exception {
        Stack st = new Stack();
        plain(run(st, post("/bff/signin")), 403);
        plain(run(st, get("/api/me")), 401);
        plain(run(st, get("/bff/me")), 401);
        plain(run(st, post("/bff/info").contentType("application/json")), 403);
    }

    @Test
    void httpsAddsHstsAndUpgrade() throws Exception {
        Stack st = new Stack(Map.of("APP_ORIGIN", "https://notes.example.com"));
        for (MockHttpServletResponse r : new MockHttpServletResponse[] {run(st, get("/bff/info")), run(st, get("/bff/x"))}) {
            assertThat(r.getHeader("Content-Security-Policy")).isEqualTo(CSP + "; upgrade-insecure-requests");
            assertThat(r.getHeader("Strict-Transport-Security")).isEqualTo("max-age=63072000; includeSubDomains");
        }
    }

    @Test
    void encodedPathsStillGetNoStoreAndWwwAuthenticate() throws Exception {
        Stack st = new Stack();
        MockHttpServletResponse r = run(st, get(java.net.URI.create("/%62ff/info")));
        assertThat(r.getStatus()).isEqualTo(200);
        assertThat(r.getHeader("Cache-Control")).isEqualTo("no-store");
        r = run(st, get(java.net.URI.create("/%61pi/me")));
        assertThat(r.getStatus()).isEqualTo(401);
        assertThat(r.getHeader("Cache-Control")).isEqualTo("no-store");
        assertThat(r.getHeader("WWW-Authenticate")).startsWith("Bearer");
        r = run(st, get(java.net.URI.create("/api//nowhere;x=y")));
        assertThat(r.getHeader("Cache-Control")).isEqualTo("no-store");
    }
}
