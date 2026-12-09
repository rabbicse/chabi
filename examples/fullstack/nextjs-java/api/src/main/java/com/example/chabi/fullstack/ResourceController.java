package com.example.chabi.fullstack;

import com.example.chabi.fullstack.TokenVerifier.Claims;
import com.example.chabi.fullstack.chabi.ChabiError;
import jakarta.servlet.http.HttpServletRequest;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * The Bearer API for mobile apps and tests (CONTRACT.md section 6): an access token verified
 * against API_AUDIENCES, cookies ignored, no cross-site check, no Chabi call except the key set.
 * The note handlers are shared with the browser API.
 */
@RestController
public class ResourceController {

    private static final Pattern BEARER = Pattern.compile("(?i)bearer +([^ ]+) *");

    private final TokenVerifier verifier;
    private final Notes notes;

    public ResourceController(TokenVerifier verifier, Notes notes) {
        this.verifier = verifier;
        this.notes = notes;
    }

    private Claims caller(HttpServletRequest req) {
        String h = req.getHeader(HttpHeaders.AUTHORIZATION);
        Matcher m = h == null ? null : BEARER.matcher(h);
        if (m == null || !m.matches()) {
            throw new ChabiError(401, "missing_token", "an Authorization: Bearer header is required");
        }
        return verifier.forApi(m.group(1));
    }

    @GetMapping("/api/me")
    public ResponseEntity<byte[]> me(HttpServletRequest req) {
        Claims c = caller(req);
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("sub", c.sub());
        m.put("email", c.email());
        m.put("roles", c.roles());
        m.put("permissions", c.permissions());
        m.put("session_id", c.sid());
        return Web.json(200, m);
    }

    @GetMapping("/api/notes")
    public ResponseEntity<byte[]> listNotes(HttpServletRequest req) {
        return list(notes, caller(req));
    }

    @PostMapping("/api/notes")
    public ResponseEntity<byte[]> addNote(HttpServletRequest req) {
        return add(notes, caller(req), req);
    }

    @DeleteMapping("/api/notes/{id}")
    public ResponseEntity<byte[]> deleteNote(@PathVariable("id") String id, HttpServletRequest req) {
        return delete(notes, caller(req), id);
    }

    @GetMapping("/api/reports")
    public ResponseEntity<byte[]> reports(HttpServletRequest req) {
        return reports(notes, caller(req));
    }

    // Shared by /bff and /api (sections 5.13 to 5.16).

    static ResponseEntity<byte[]> list(Notes notes, Claims c) {
        BffController.requirePermission(c, Notes.READ);
        List<Map<String, Object>> items = notes.list().stream().map(n -> Notes.view(n, c)).toList();
        return Web.json(200, Map.of("items", items));
    }

    static ResponseEntity<byte[]> add(Notes notes, Claims c, HttpServletRequest req) {
        BffController.requirePermission(c, Notes.WRITE);
        var body = Web.body(req);
        var v = body.get("text");
        if (v != null && !v.isString()) {
            throw new ChabiError(400, "validation_failed", "invalid note", Map.of("text", Notes.TEXT_RULE));
        }
        String text = v == null ? "" : v.stringValue();
        if (!Notes.validText(text)) {
            throw new ChabiError(400, "validation_failed", "invalid note", Map.of("text", Notes.TEXT_RULE));
        }
        return Web.json(201, Notes.view(notes.add(text, c), c));
    }

    static ResponseEntity<byte[]> delete(Notes notes, Claims c, String id) {
        BffController.requirePermission(c, Notes.WRITE);
        notes.delete(id, c);
        return Web.noContent();
    }

    static ResponseEntity<byte[]> reports(Notes notes, Claims c) {
        BffController.requireRole(c, Notes.EDITOR);
        return Web.json(200, notes.report());
    }
}
