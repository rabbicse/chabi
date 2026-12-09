package com.example.chabi.fullstack;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import jakarta.servlet.http.Cookie;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.test.web.servlet.ResultActions;

/** Note rules (CONTRACT.md sections 5.13 to 5.16, 6 and 7). */
class NotesTest {

    final Stack st = new Stack();

    Cookie reader() {
        return st.session("sub", "u-reader", "email", "reader@example.com", "roles", List.of("reader"),
                "permissions", List.of("notes:read"));
    }

    Cookie writer(String sub, String email) {
        return st.session("sub", sub, "email", email, "roles", List.of("writer"),
                "permissions", List.of("notes:read", "notes:write"));
    }

    Cookie editor() {
        return st.session("sub", "u-editor", "email", "editor@example.com", "roles", List.of("editor"),
                "permissions", List.of("notes:read", "notes:write"));
    }

    Cookie nobody() {
        return st.session("roles", List.of(), "permissions", List.of());
    }

    ResultActions add(Cookie who, String body) throws Exception {
        return st.mvc.perform(post("/bff/notes").cookie(who).header("Origin", Stack.ORIGIN)
                .contentType("application/json").content(body.getBytes(StandardCharsets.UTF_8)));
    }

    ResultActions remove(Cookie who, String id) throws Exception {
        return st.mvc.perform(delete("/bff/notes/" + id).cookie(who).header("Origin", Stack.ORIGIN)
                .contentType("application/json"));
    }

    String addOk(Cookie who, String text) throws Exception {
        String body = add(who, "{\"text\":" + json(text) + "}").andExpect(status().isCreated())
                .andReturn().getResponse().getContentAsString(StandardCharsets.UTF_8);
        return body.replaceAll(".*\"id\":\"([0-9a-f]{16})\".*", "$1");
    }

    static String json(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\' || c < 0x20 || Character.isSurrogate(c)) {
                b.append(String.format("\\u%04x", (int) c));
            } else {
                b.append(c);
            }
        }
        return b.append('"').toString();
    }

    @Test
    void withoutARoleNothing() throws Exception {
        st.mvc.perform(get("/bff/notes").cookie(nobody())).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error.code").value("forbidden"));
    }

    @Test
    void readerReadsButDoesNotWrite() throws Exception {
        st.mvc.perform(get("/bff/notes").cookie(reader())).andExpect(status().isOk())
                .andExpect(content().json("{\"items\":[]}", true));
        add(reader(), "{\"text\":\"hi\"}").andExpect(status().isForbidden()).andExpect(jsonPath("$.error.code").value("forbidden"));
        assertThat(st.notes.list()).isEmpty();
    }

    @Test
    void writerAddsAndDeletesOnlyOwnNotes() throws Exception {
        Cookie ada = writer("u-ada", "ada@example.com");
        Cookie bob = writer("u-bob", "bob@example.com");
        st.clock.set(java.time.Instant.parse("2026-12-09T10:11:12.345Z"));
        add(ada, "{\"text\":\"Hello\",\"ignored\":1}").andExpect(status().isCreated())
                .andExpect(jsonPath("$.id").value(org.hamcrest.Matchers.matchesPattern("[0-9a-f]{16}")))
                .andExpect(jsonPath("$.text").value("Hello"))
                .andExpect(jsonPath("$.author").value("ada@example.com"))
                .andExpect(jsonPath("$.created_at").value("2026-12-09T10:11:12Z"))
                .andExpect(jsonPath("$.can_delete").value(true));
        String adas = st.notes.list().get(0).id();
        st.clock.advance(Duration.ofSeconds(1));
        String bobs = addOk(bob, "From Bob");

        // Newest first; can_delete is per viewer.
        st.mvc.perform(get("/bff/notes").cookie(ada)).andExpect(status().isOk())
                .andExpect(jsonPath("$.items[0].id").value(bobs))
                .andExpect(jsonPath("$.items[0].can_delete").value(false))
                .andExpect(jsonPath("$.items[1].id").value(adas))
                .andExpect(jsonPath("$.items[1].can_delete").value(true));

        remove(ada, bobs).andExpect(status().isForbidden()).andExpect(jsonPath("$.error.code").value("forbidden"));
        remove(ada, adas).andExpect(status().isNoContent());
        remove(ada, adas).andExpect(status().isNotFound()).andExpect(jsonPath("$.error.code").value("not_found"));
        assertThat(st.notes.list()).extracting(Notes.Note::id).containsExactly(bobs);
    }

    @Test
    void authorshipIsBySubNotEmail() throws Exception {
        String id = addOk(writer("u-ada", "ada@example.com"), "mine");
        remove(writer("u-impostor", "ada@example.com"), id).andExpect(status().isForbidden());
    }

    @Test
    void editorDeletesAnyNoteAndReaderCannotDelete() throws Exception {
        String id = addOk(writer("u-ada", "ada@example.com"), "x");
        remove(reader(), id).andExpect(status().isForbidden());
        st.mvc.perform(get("/bff/notes").cookie(editor())).andExpect(jsonPath("$.items[0].can_delete").value(true));
        st.mvc.perform(get("/bff/notes").cookie(reader())).andExpect(jsonPath("$.items[0].can_delete").value(false));
        remove(editor(), id).andExpect(status().isNoContent());
    }

    @Test
    void reportsAreForEditors() throws Exception {
        Cookie ada = writer("u-ada", "ada@example.com");
        Cookie bob = writer("u-bob", "bob@example.com");
        Cookie cy = writer("u-cy", "cy@example.com");
        addOk(bob, "1");
        addOk(ada, "2");
        addOk(ada, "3");
        addOk(cy, "4");
        st.mvc.perform(get("/bff/reports").cookie(ada)).andExpect(status().isForbidden())
                .andExpect(jsonPath("$.error.code").value("forbidden"));
        st.mvc.perform(get("/bff/reports").cookie(editor())).andExpect(status().isOk())
                .andExpect(content().json("{\"notes\":4,\"authors\":[{\"email\":\"ada@example.com\",\"count\":2},"
                        + "{\"email\":\"bob@example.com\",\"count\":1},{\"email\":\"cy@example.com\",\"count\":1}]}", true));
    }

    @Test
    void textIsStoredExactly() throws Exception {
        Cookie ada = writer("u-ada", "ada@example.com");
        String text = "  <b>&amp;</b> \"x\"\n😀 ";
        add(ada, "{\"text\":" + json(text) + "}").andExpect(status().isCreated()).andExpect(jsonPath("$.text").value(text));
        assertThat(st.notes.list().get(0).text()).isEqualTo(text);
        addOk(ada, "😀".repeat(500));
    }

    @Test
    void textRules() throws Exception {
        Cookie ada = writer("u-ada", "ada@example.com");
        for (String bad : new String[] {"", " ", "\n \n", "a\u0000", "a\tb", "a\rb", "a\u007f", "a�", "a\uD800b",
                "\uDC00", "x".repeat(501), "😀".repeat(501)}) {
            add(ada, "{\"text\":" + json(bad) + "}").andExpect(status().isBadRequest())
                    .andExpect(content().json("{\"error\":{\"code\":\"validation_failed\",\"details\":"
                            + "{\"text\":\"must be 1 to 500 characters without control characters\"}}}"));
        }
        add(ada, "{\"text\":5}").andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error.code").value("validation_failed"))
                .andExpect(jsonPath("$.error.details.text").exists());
        add(ada, "{}").andExpect(status().isBadRequest()).andExpect(jsonPath("$.error.code").value("validation_failed"));
        assertThat(st.notes.list()).isEmpty();
    }

    @Test
    void validTextHelper() {
        assertThat(Notes.validText("a")).isTrue();
        assertThat(Notes.validText("x".repeat(500))).isTrue();
        assertThat(Notes.validText("line\nline")).isTrue();
        assertThat(Notes.validText("x".repeat(501))).isFalse();
        assertThat(Notes.validText("\u0085")).isTrue();
    }
}
