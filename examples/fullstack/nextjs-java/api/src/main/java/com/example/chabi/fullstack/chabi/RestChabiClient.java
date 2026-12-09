package com.example.chabi.fullstack.chabi;

import com.example.chabi.fullstack.Config;
import com.example.chabi.fullstack.Json;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.client.JdkClientHttpRequestFactory;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import org.springframework.web.util.UriUtils;
import tools.jackson.databind.JsonNode;

/**
 * Chabi over REST (CONTRACT.md section 10): {@code CHABI_URL/api/v1/…} with {@link RestClient}.
 * App calls send {@code Authorization: Basic}, user calls {@code Authorization: Bearer}, never
 * both; every call forwards the browser's address and user agent. No redirects are followed and
 * every call has a 5-second timeout.
 */
public final class RestChabiClient implements ChabiClient {

    private final RestClient http;
    private final String base;
    private final String basic;

    /** A client on its own builder; tests bind the builder to a MockRestServiceServer. */
    public RestChabiClient(RestClient.Builder builder, String baseUrl, String clientId, String clientSecret) {
        this.http = builder.build();
        this.base = baseUrl;
        this.basic = "Basic " + Base64.getEncoder()
                .encodeToString((clientId + ":" + clientSecret).getBytes(StandardCharsets.UTF_8));
    }

    /** The production client: JDK HttpClient, 5-second timeouts, redirects never followed. */
    public static RestChabiClient create(Config cfg) {
        return new RestChabiClient(RestClient.builder().requestFactory(requestFactory()), cfg.chabiUrl(),
                cfg.clientId(), cfg.clientSecret());
    }

    /** The request factory every HTTP call to Chabi uses (REST and the key set). */
    public static JdkClientHttpRequestFactory requestFactory() {
        HttpClient hc = HttpClient.newBuilder()
                .connectTimeout(TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        JdkClientHttpRequestFactory f = new JdkClientHttpRequestFactory(hc);
        f.setReadTimeout(TIMEOUT);
        return f;
    }

    @Override
    public String name() {
        return "rest";
    }

    // App calls.

    @Override
    public User register(Registration r, ClientMeta c) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("email", r.email());
        body.put("password", r.password());
        if (r.name() != null && !r.name().isEmpty()) {
            body.put("name", r.name());
        }
        JsonNode d = data(app(HttpMethod.POST, "/api/v1/auth/register", body, c));
        return new User(opt(d, "id"), opt(d, "email"), opt(d, "name"));
    }

    @Override
    public Tokens login(String email, String password, ClientMeta c) {
        return tokens(app(HttpMethod.POST, "/api/v1/auth/login", Map.of("email", email, "password", password), c));
    }

    @Override
    public Tokens loginMfa(String mfaToken, String code, ClientMeta c) {
        return tokens(app(HttpMethod.POST, "/api/v1/auth/login/mfa", Map.of("mfa_token", mfaToken, "mfa_code", code), c));
    }

    @Override
    public Tokens refresh(String refreshToken, ClientMeta c) {
        return tokens(app(HttpMethod.POST, "/api/v1/auth/refresh", Map.of("refresh_token", refreshToken), c));
    }

    @Override
    public void logout(String refreshToken, ClientMeta c) {
        app(HttpMethod.POST, "/api/v1/auth/logout", Map.of("refresh_token", refreshToken), c);
    }

    @Override
    public Introspection introspect(String token, ClientMeta c) {
        JsonNode d = data(app(HttpMethod.POST, "/api/v1/auth/introspect", Map.of("token", token), c));
        JsonNode active = d.get("active");
        if (active == null || !active.isBoolean()) {
            throw ChabiError.upstream("introspection without active");
        }
        return new Introspection(active.booleanValue(), opt(d, "sub"), opt(d, "email"),
                Json.strings(d, "roles"), Json.strings(d, "permissions"), opt(d, "sid"));
    }

    // User calls.

    @Override
    public Profile me(String access, ClientMeta c) {
        JsonNode d = data(user(HttpMethod.GET, "/api/v1/users/me", null, access, c));
        return new Profile(req(d, "id"), opt(d, "email"), opt(d, "name"), Json.strings(d, "roles"),
                Json.strings(d, "permissions"));
    }

    @Override
    public List<Session> sessions(String access, ClientMeta c) {
        JsonNode root = user(HttpMethod.GET, "/api/v1/users/me/sessions?limit=100", null, access, c);
        JsonNode d = root == null ? null : root.get("data");
        if (d == null || !d.isArray()) {
            throw ChabiError.upstream("sessions without data");
        }
        List<Session> out = new ArrayList<>();
        for (int i = 0; i < d.size(); i++) {
            JsonNode s = d.get(i);
            if (!s.isObject()) {
                throw ChabiError.upstream("a session is not an object");
            }
            out.add(new Session(req(s, "id"), opt(s, "ip"), opt(s, "user_agent"), time(req(s, "created_at"))));
        }
        return List.copyOf(out);
    }

    @Override
    public void revokeSession(String access, String id, ClientMeta c) {
        user(HttpMethod.DELETE, "/api/v1/users/me/sessions/" + UriUtils.encodePathSegment(id, StandardCharsets.UTF_8),
                null, access, c);
    }

    @Override
    public MfaStatus mfa(String access, ClientMeta c) {
        JsonNode d = data(user(HttpMethod.GET, "/api/v1/users/me/mfa", null, access, c));
        JsonNode enabled = d.get("enabled");
        Long left = Json.integer(d, "recovery_codes_left");
        if (enabled == null || !enabled.isBoolean()) {
            throw ChabiError.upstream("MFA status without enabled");
        }
        return new MfaStatus(enabled.booleanValue(), left == null ? 0 : left.intValue());
    }

    @Override
    public TotpSetup beginTotp(String access, String password, ClientMeta c) {
        JsonNode d = data(user(HttpMethod.POST, "/api/v1/users/me/mfa/totp", Map.of("password", password), access, c));
        return new TotpSetup(req(d, "secret"), req(d, "otpauth_uri"));
    }

    @Override
    public List<String> confirmTotp(String access, String code, ClientMeta c) {
        JsonNode d = data(user(HttpMethod.POST, "/api/v1/users/me/mfa/totp/confirm", Map.of("mfa_code", code), access, c));
        JsonNode codes = d.get("recovery_codes");
        if (codes == null || !codes.isArray()) {
            throw ChabiError.upstream("confirmation without recovery codes");
        }
        return Json.strings(d, "recovery_codes");
    }

    // HTTP.

    private JsonNode app(HttpMethod m, String path, Object body, ClientMeta c) {
        return call(m, path, body, basic, c);
    }

    private JsonNode user(HttpMethod m, String path, Object body, String access, ClientMeta c) {
        return call(m, path, body, "Bearer " + access, c);
    }

    private JsonNode call(HttpMethod m, String path, Object body, String authorization, ClientMeta c) {
        RestClient.RequestBodySpec spec = http.method(m).uri(URI.create(base + path)).headers(h -> {
            h.set(HttpHeaders.AUTHORIZATION, authorization);
            h.setAccept(List.of(MediaType.APPLICATION_JSON));
            if (c != null && !c.forwardedFor().isEmpty()) {
                h.set("X-Forwarded-For", c.forwardedFor());
            }
            if (c != null && !c.userAgent().isEmpty()) {
                h.set(HttpHeaders.USER_AGENT, cut(c.userAgent(), 512));
            }
        });
        if (body != null) {
            spec.contentType(MediaType.APPLICATION_JSON).body(Json.write(body));
        }
        try {
            return spec.exchange((request, response) -> answer(response.getStatusCode().value(), readAll(response.getBody())));
        } catch (ChabiError e) {
            throw e;
        } catch (ResourceAccessException e) {
            throw ChabiError.unavailable("Chabi did not answer");
        } catch (RestClientException e) {
            if (e.getCause() instanceof ChabiError ce) {
                throw ce;
            }
            throw ChabiError.upstream("Chabi's answer could not be read");
        }
    }

    private static byte[] readAll(java.io.InputStream in) throws IOException {
        return in == null ? new byte[0] : in.readAllBytes();
    }

    /** A success's JSON (null for an empty body), or the error the answer carries (section 8.4). */
    static JsonNode answer(int status, byte[] body) {
        if (status >= 200 && status < 300) {
            if (body.length == 0) {
                return null;
            }
            return Json.object(body).orElseThrow(() -> ChabiError.upstream("Chabi's answer is not a JSON object"));
        }
        Optional<JsonNode> err = Json.object(body).map(n -> n.get("error")).filter(JsonNode::isObject);
        String code = err.map(e -> Json.string(e, "code")).orElse(null);
        if (code != null && !code.isEmpty()) {
            JsonNode e = err.get();
            String message = Json.string(e, "message");
            return thrown(ChabiError.fromChabi(code, message == null ? "" : message, details(e.get("details"))));
        }
        if (status == 502 || status == 503 || status == 504) {
            throw ChabiError.unavailable("Chabi is unavailable");
        }
        throw ChabiError.upstream("Chabi answered " + status + " without an error body");
    }

    private static JsonNode thrown(ChabiError e) {
        throw e;
    }

    private static Map<String, String> details(JsonNode d) {
        Map<String, String> out = new HashMap<>();
        if (d != null && d.isObject()) {
            for (Map.Entry<String, JsonNode> e : d.properties()) {
                JsonNode v = e.getValue();
                if (v.isString()) {
                    out.put(e.getKey(), v.stringValue());
                } else if (v.isNumber() || v.isBoolean()) {
                    out.put(e.getKey(), v.asString());
                }
            }
        }
        return out;
    }

    private static JsonNode data(JsonNode root) {
        JsonNode d = root == null ? null : root.get("data");
        if (d == null || !d.isObject()) {
            throw ChabiError.upstream("Chabi's answer has no data");
        }
        return d;
    }

    private static Tokens tokens(JsonNode root) {
        JsonNode d = data(root);
        Long expiresIn = Json.integer(d, "expires_in");
        Long refreshExpiresIn = Json.integer(d, "refresh_expires_in");
        if (expiresIn == null) {
            throw ChabiError.upstream("tokens without expires_in");
        }
        return new Tokens(req(d, "access_token"), expiresIn, req(d, "refresh_token"),
                refreshExpiresIn == null ? 0 : refreshExpiresIn, opt(d, "session_id"));
    }

    private static String req(JsonNode n, String name) {
        String v = Json.string(n, name);
        if (v == null || v.isEmpty()) {
            throw ChabiError.upstream("Chabi's answer has no " + name);
        }
        return v;
    }

    private static String opt(JsonNode n, String name) {
        String v = Json.string(n, name);
        return v == null ? "" : v;
    }

    private static Instant time(String s) {
        try {
            return OffsetDateTime.parse(s).toInstant();
        } catch (DateTimeParseException e) {
            throw ChabiError.upstream("a time Chabi sent cannot be read");
        }
    }

    /** At most {@code max} UTF-8 bytes of s, cut between characters. */
    public static String cut(String s, int max) {
        if (s.getBytes(StandardCharsets.UTF_8).length <= max) {
            return s;
        }
        int bytes = 0;
        int i = 0;
        while (i < s.length()) {
            int cp = s.codePointAt(i);
            int n = new String(Character.toChars(cp)).getBytes(StandardCharsets.UTF_8).length;
            if (bytes + n > max) {
                break;
            }
            bytes += n;
            i += Character.charCount(cp);
        }
        return s.substring(0, i);
    }
}
