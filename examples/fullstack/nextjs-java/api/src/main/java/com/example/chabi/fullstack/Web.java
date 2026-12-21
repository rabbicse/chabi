package com.example.chabi.fullstack;

import com.example.chabi.fullstack.chabi.ChabiClient.ClientMeta;
import com.example.chabi.fullstack.chabi.ChabiError;
import com.example.chabi.fullstack.chabi.RestChabiClient;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import tools.jackson.databind.JsonNode;

/** Request and response helpers shared by /bff and /api. */
public final class Web {

    public static final int MAX_BODY = 16 * 1024;

    private static final Pattern IPV4 = Pattern.compile(
            "((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)");
    private static final Pattern IPV6_CHARS = Pattern.compile("[0-9A-Fa-f:.]+");
    private static final Pattern DIGITS = Pattern.compile("\\d{1,9}");

    private Web() {}

    /** RFC 3339 in UTC with whole seconds (section 7.3). */
    public static String time(Instant t) {
        return DateTimeFormatter.ISO_INSTANT.format(t.truncatedTo(ChronoUnit.SECONDS));
    }

    public static ResponseEntity<byte[]> json(int status, Object body) {
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON).body(Json.write(body));
    }

    public static ResponseEntity<byte[]> noContent() {
        return ResponseEntity.noContent().build();
    }

    /**
     * An error in the shape of section 8.1. Details only for validation_failed; Retry-After for
     * 429 and 423 when Chabi said how long; WWW-Authenticate on 401 answers of /api.
     */
    public static ResponseEntity<byte[]> error(HttpServletRequest req, ChabiError e) {
        String code = e.code();
        int status = e.status();
        String message = e.getMessage();
        if (ChabiError.MFA_REQUIRED.equals(code)) {
            // Only sign-in turns mfa_required into a status; anywhere else it is unexpected.
            code = ChabiError.UPSTREAM;
            status = 502;
            message = "Chabi answered with an unexpected error";
        }
        Map<String, Object> err = new LinkedHashMap<>();
        err.put("code", code);
        err.put("message", message);
        if ("validation_failed".equals(code) && !e.details().isEmpty()) {
            err.put("details", e.details());
        }
        ResponseEntity.BodyBuilder b = ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON);
        String retry = e.details().get("retry_after_seconds");
        if ((status == 429 || status == 423) && retry != null && DIGITS.matcher(retry).matches()) {
            b.header(HttpHeaders.RETRY_AFTER, retry);
        }
        if (status == 401 && isApi(req)) {
            b.header(HttpHeaders.WWW_AUTHENTICATE, "Bearer error=\"" + code + "\"");
        }
        return b.body(Json.write(Map.of("error", err)));
    }

    public static boolean isApi(HttpServletRequest req) {
        String p = path(req);
        return p.equals("/api") || p.startsWith("/api/");
    }

    public static boolean isBff(HttpServletRequest req) {
        String p = path(req);
        return p.equals("/bff") || p.startsWith("/bff/");
    }

    /**
     * The path as the router will see it, for every security decision: ";params" cut from each
     * segment, percent-decoded, empty and "." segments dropped, ".." resolved. Deciding on the raw
     * request URI would let /%62ff/signin route to /bff/signin without being treated as /bff.
     */
    static String path(HttpServletRequest req) {
        String raw = rawPath(req);
        String n = normalize(raw);
        return n == null ? raw : n;
    }

    /** The request URI without the context path, exactly as sent. */
    static String rawPath(HttpServletRequest req) {
        String uri = req.getRequestURI();
        String ctx = req.getContextPath();
        return ctx != null && !ctx.isEmpty() && uri.startsWith(ctx) ? uri.substring(ctx.length()) : uri;
    }

    /**
     * The canonical form of a path, or null when a percent escape cannot be decoded. Each segment
     * is cut at ';' and percent-decoded on its own (as Spring does), then empty and "." segments
     * are dropped and ".." is resolved.
     */
    static String normalize(String raw) {
        java.util.ArrayDeque<String> out = new java.util.ArrayDeque<>();
        for (String seg : raw.split("/", -1)) {
            int semi = seg.indexOf(';');
            String part = semi < 0 ? seg : seg.substring(0, semi);
            String decoded;
            try {
                decoded = java.net.URLDecoder.decode(part.replace("+", "%2B"), java.nio.charset.StandardCharsets.UTF_8);
            } catch (IllegalArgumentException e) {
                return null;
            }
            for (String d : decoded.split("/")) {
                if (d.isEmpty() || d.equals(".")) {
                    continue;
                }
                if (d.equals("..")) {
                    out.pollLast();
                } else {
                    out.addLast(d);
                }
            }
        }
        return "/" + String.join("/", out);
    }

    /** True for /bff and /api paths (any case), however spelled. */
    static boolean guarded(String p) {
        String l = p.toLowerCase(java.util.Locale.ROOT);
        return l.equals("/bff") || l.startsWith("/bff/") || l.equals("/api") || l.startsWith("/api/");
    }

    /** The request body as a JSON object of at most 16 KiB (section 5). */
    public static JsonNode body(HttpServletRequest req) {
        byte[] b;
        try {
            b = req.getInputStream().readNBytes(MAX_BODY + 1);
        } catch (IOException e) {
            throw new ChabiError(400, "invalid_json", "the body could not be read");
        }
        if (b.length > MAX_BODY) {
            throw new ChabiError(413, "payload_too_large", "the body is larger than 16 KiB");
        }
        return Json.object(b).orElseThrow(() -> new ChabiError(400, "invalid_json", "the body must be a JSON object"));
    }

    /** A string member: {@code ""} when missing, validation_failed when of another type. */
    public static String string(JsonNode body, String name) {
        JsonNode v = body.get(name);
        if (v == null) {
            return "";
        }
        if (!v.isString()) {
            throw new ChabiError(400, "validation_failed", "invalid request", Map.of(name, "must be a string"));
        }
        return v.stringValue();
    }

    /** The browser's address and user agent, as Chabi should see them (section 4.4). */
    public static ClientMeta meta(HttpServletRequest req, boolean trustProxyHeaders) {
        String addr = req.getRemoteAddr();
        if (trustProxyHeaders) {
            String last = null;
            Enumeration<String> lines = req.getHeaders("X-Forwarded-For");
            while (lines != null && lines.hasMoreElements()) {
                last = lines.nextElement();
            }
            if (last != null) {
                String[] entries = last.split(",", -1);
                String candidate = entries[entries.length - 1].strip();
                if (isIp(candidate)) {
                    addr = candidate;
                }
            }
        }
        String ua = req.getHeader(HttpHeaders.USER_AGENT);
        return new ClientMeta(ua == null ? "" : RestChabiClient.cut(ua, 512), addr == null ? "" : addr);
    }

    /** An IPv4 or IPv6 literal; never resolves a name. */
    static boolean isIp(String s) {
        if (IPV4.matcher(s).matches()) {
            return true;
        }
        if (!s.contains(":") || !IPV6_CHARS.matcher(s).matches()) {
            return false;
        }
        try {
            // With a ':' and only hex digits, ':' and '.', this is parsed as a literal, never looked up.
            return InetAddress.getByName(s) != null;
        } catch (UnknownHostException e) {
            return false;
        }
    }
}
