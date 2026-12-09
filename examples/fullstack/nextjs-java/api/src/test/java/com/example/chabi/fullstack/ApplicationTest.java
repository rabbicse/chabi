package com.example.chabi.fullstack;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.ApplicationContextInitializer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.ContextConfiguration;
import org.springframework.test.web.servlet.MockMvc;

/**
 * The real application context: Spring Security, the filters and the error handling as they run
 * in production, with a Chabi nobody listens for (no test here calls it).
 */
@SpringBootTest(classes = Application.class)
@ContextConfiguration(initializers = ApplicationTest.Settings.class)
@AutoConfigureMockMvc
class ApplicationTest {

    static class Settings implements ApplicationContextInitializer<ConfigurableApplicationContext> {
        @Override
        public void initialize(ConfigurableApplicationContext c) {
            var s = Stack.settings();
            s.put("CHABI_URL", "http://127.0.0.1:9");
            c.getBeanFactory().registerSingleton("config", Config.from(s));
        }
    }

    @Autowired
    MockMvc mvc;

    void contractHeaders(MockHttpServletResponse r) {
        assertThat(r.getHeader("Content-Security-Policy")).isEqualTo(HeadersTest.CSP);
        assertThat(r.getHeader("X-Content-Type-Options")).isEqualTo("nosniff");
        assertThat(r.getHeader("Referrer-Policy")).isEqualTo("no-referrer");
        assertThat(r.getHeaders("Cache-Control")).containsExactly("no-store");
        assertThat(r.getHeaderNames()).noneMatch(h -> h.toLowerCase().startsWith("access-control-"));
        assertThat(r.getHeader("Set-Cookie")).isNull();
        assertThat(r.getHeader("X-Frame-Options")).isNull();
    }

    @Test
    void info() throws Exception {
        MockHttpServletResponse r = mvc.perform(get("/bff/info")).andExpect(status().isOk())
                .andExpect(content().json("{\"stack\":\"nextjs-java\",\"backend\":\"java\",\"transport\":\"rest\"}", true))
                .andReturn().getResponse();
        contractHeaders(r);
        assertThat(r.getContentType()).startsWith("application/json");
    }

    @Test
    void csrfRunsInTheRealFilterChain() throws Exception {
        contractHeaders(mvc.perform(post("/bff/signin").header("Origin", "http://evil.example").contentType("application/json")
                        .content("{}"))
                .andExpect(status().isForbidden()).andExpect(jsonPath("$.error.code").value("forbidden_origin"))
                .andReturn().getResponse());
    }

    @Test
    void notFoundAndMethodNotAllowed() throws Exception {
        contractHeaders(mvc.perform(get("/bff/nowhere")).andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error.code").value("not_found")).andReturn().getResponse());
        contractHeaders(mvc.perform(get("/api/nowhere")).andExpect(status().isNotFound())
                .andExpect(jsonPath("$.error.code").value("not_found")).andReturn().getResponse());
        mvc.perform(get("/bff/signout")).andExpect(status().isMethodNotAllowed())
                .andExpect(jsonPath("$.error.code").value("method_not_allowed")).andExpect(header().exists("Allow"));
    }

    @Test
    void bearerApiNeedsAToken() throws Exception {
        contractHeaders(mvc.perform(get("/api/me")).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("missing_token"))
                .andExpect(header().string("WWW-Authenticate", "Bearer error=\"missing_token\""))
                .andReturn().getResponse());
    }

    @Test
    void noCorsPreflight() throws Exception {
        MockHttpServletResponse r = mvc.perform(options("/api/me").header("Origin", "http://evil.example")
                .header("Access-Control-Request-Method", "GET")).andReturn().getResponse();
        assertThat(r.getHeaderNames()).noneMatch(h -> h.toLowerCase().startsWith("access-control-"));
    }

    @Test
    void sessionEndpointWithoutCookie() throws Exception {
        contractHeaders(mvc.perform(get("/bff/me")).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("missing_session")).andReturn().getResponse());
    }
}
