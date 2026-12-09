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

import java.util.List;
import org.junit.jupiter.api.Test;

/** The Bearer API (CONTRACT.md section 6). */
class ResourceTest {

    final Stack st = new Stack();

    String writer() {
        return st.keys.tokenWith("aud", TestKeys.MOBILE_CLIENT_ID, "roles", List.of("writer"),
                "permissions", List.of("notes:read", "notes:write"));
    }

    @Test
    void meFromTheClaims() throws Exception {
        st.mvc.perform(get("/api/me").header("Authorization", "Bearer " + st.keys.tokenWith()))
                .andExpect(status().isOk())
                .andExpect(content().json("{\"sub\":\"user-1\",\"email\":\"ada@example.com\",\"roles\":[\"reader\"],"
                        + "\"permissions\":[\"notes:read\"],\"session_id\":\"sess-1\"}", true));
        assertThat(st.chabi.calls).isEmpty();
    }

    @Test
    void schemeIsCaseInsensitive() throws Exception {
        st.mvc.perform(get("/api/me").header("Authorization", "bEaReR " + st.keys.tokenWith())).andExpect(status().isOk());
    }

    @Test
    void missingToken() throws Exception {
        for (String h : new String[] {null, "", "Bearer", "Bearer ", "Basic abc", "Token x", "Bearerx y"}) {
            var req = get("/api/me");
            if (h != null) {
                req.header("Authorization", h);
            }
            st.mvc.perform(req).andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.error.code").value("missing_token"))
                    .andExpect(header().string("WWW-Authenticate", "Bearer error=\"missing_token\""));
        }
    }

    @Test
    void cookiesAreIgnored() throws Exception {
        st.mvc.perform(get("/api/me").cookie(st.session())).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("missing_token"));
    }

    @Test
    void badTokens() throws Exception {
        st.mvc.perform(get("/api/me").header("Authorization", "Bearer " + st.keys.tokenWith("aud", "client-other")))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("invalid_token"))
                .andExpect(header().string("WWW-Authenticate", "Bearer error=\"invalid_token\""));
        st.mvc.perform(get("/api/me").header("Authorization", "Bearer " + st.keys.tokenWith("exp", st.now() - 60)))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error.code").value("token_expired"))
                .andExpect(header().string("WWW-Authenticate", "Bearer error=\"token_expired\""));
    }

    @Test
    void notesThroughTheApiShareTheStore() throws Exception {
        String w = writer();
        st.mvc.perform(post("/api/notes").header("Authorization", "Bearer " + w).content("{\"text\":\"from mobile\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.author").value("ada@example.com"));
        String id = st.notes.list().get(0).id();
        st.mvc.perform(get("/bff/notes").cookie(st.session("permissions", List.of("notes:read"))))
                .andExpect(jsonPath("$.items[0].text").value("from mobile"));
        st.mvc.perform(get("/api/notes").header("Authorization", "Bearer " + w))
                .andExpect(jsonPath("$.items[0].id").value(id));
        st.mvc.perform(get("/api/reports").header("Authorization", "Bearer " + w)).andExpect(status().isForbidden());
        st.mvc.perform(delete("/api/notes/" + id).header("Authorization", "Bearer " + st.keys.tokenWith()))
                .andExpect(status().isForbidden());
        st.mvc.perform(delete("/api/notes/" + id).header("Authorization", "Bearer " + w)).andExpect(status().isNoContent());
        st.mvc.perform(get("/api/reports").header("Authorization", "Bearer " + st.keys.tokenWith("roles", List.of("editor"))))
                .andExpect(status().isOk()).andExpect(content().json("{\"notes\":0,\"authors\":[]}", true));
    }

    @Test
    void unknownPathAndMethod() throws Exception {
        st.mvc.perform(get("/api/nowhere")).andExpect(status().isNotFound())
                .andExpect(content().json("{\"error\":{\"code\":\"not_found\"}}"));
        st.mvc.perform(put("/api/notes")).andExpect(status().isMethodNotAllowed())
                .andExpect(jsonPath("$.error.code").value("method_not_allowed"))
                .andExpect(header().string("Allow", org.hamcrest.Matchers.allOf(
                        org.hamcrest.Matchers.containsString("GET"), org.hamcrest.Matchers.containsString("POST"))));
    }
}
