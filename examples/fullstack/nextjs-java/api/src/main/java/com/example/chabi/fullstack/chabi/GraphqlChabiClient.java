package com.example.chabi.fullstack.chabi;

import com.example.chabi.fullstack.Config;
import com.example.chabi.fullstack.Json;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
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
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;
import tools.jackson.databind.JsonNode;

/**
 * Chabi over GraphQL (CONTRACT.md section 10): {@code POST CHABI_URL/graphql} with the documents of
 * {@code src/main/resources/graphql} (a test compares them with the contract). Credentials, the
 * browser's address and user agent travel as HTTP headers, never as arguments. No redirects are
 * followed and every call has a 5-second timeout.
 */
public final class GraphqlChabiClient implements ChabiClient {

    private static final List<String> OPERATIONS = List.of("Register", "Login", "LoginMfa", "Refresh", "Logout",
            "IntrospectToken", "Me", "MySessions", "RevokeMySession", "MyMfa", "BeginTotp", "ConfirmTotp");

    private final RestClient http;
    private final URI url;
    private final String basic;
    private final Map<String, String> documents = new HashMap<>();

    public GraphqlChabiClient(RestClient.Builder builder, String baseUrl, String clientId, String clientSecret) {
        this.http = builder.build();
        this.url = URI.create(baseUrl + "/graphql");
        this.basic = "Basic " + Base64.getEncoder()
                .encodeToString((clientId + ":" + clientSecret).getBytes(StandardCharsets.UTF_8));
        for (String op : OPERATIONS) {
            documents.put(op, document(op));
        }
    }

    public static GraphqlChabiClient create(Config cfg) {
        return new GraphqlChabiClient(RestClient.builder().requestFactory(RestChabiClient.requestFactory()),
                cfg.chabiUrl(), cfg.clientId(), cfg.clientSecret());
    }

    private static String document(String op) {
        try (InputStream in = GraphqlChabiClient.class.getResourceAsStream("/graphql/" + op + ".graphql")) {
            if (in == null) {
                throw new IllegalStateException("missing GraphQL document " + op);
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8).strip();
        } catch (IOException e) {
            throw new IllegalStateException("cannot read GraphQL document " + op, e);
        }
    }

    @Override
    public String name() {
        return "graphql";
    }

    // App calls.

    @Override
    public User register(Registration r, ClientMeta c) {
        Map<String, Object> v = new LinkedHashMap<>();
        v.put("email", r.email());
        v.put("password", r.password());
        v.put("name", r.name() == null || r.name().isEmpty() ? null : r.name());
        JsonNode d = call("Register", "register", basic, c, v);
        return new User(opt(d, "id"), "", "");
    }

    @Override
    public Tokens login(String email, String password, ClientMeta c) {
        return tokens(object(call("Login", "login", basic, c, Map.of("email", email, "password", password)), "tokens"));
    }

    @Override
    public Tokens loginMfa(String mfaToken, String code, ClientMeta c) {
        return tokens(object(call("LoginMfa", "loginMfa", basic, c, Map.of("mfaToken", mfaToken, "mfaCode", code)), "tokens"));
    }

    @Override
    public Tokens refresh(String refreshToken, ClientMeta c) {
        return tokens(call("Refresh", "refresh", basic, c, Map.of("refreshToken", refreshToken)));
    }

    @Override
    public void logout(String refreshToken, ClientMeta c) {
        requireTrue(call("Logout", "logout", basic, c, Map.of("refreshToken", refreshToken)));
    }

    @Override
    public Introspection introspect(String token, ClientMeta c) {
        JsonNode d = call("IntrospectToken", "introspectToken", basic, c, Map.of("token", token));
        JsonNode active = d.get("active");
        if (active == null || !active.isBoolean()) {
            throw ChabiError.upstream("introspection without active");
        }
        return new Introspection(active.booleanValue(), opt(d, "subject"), opt(d, "email"),
                Json.strings(d, "roles"), Json.strings(d, "permissions"), opt(d, "sessionId"));
    }

    // User calls.

    @Override
    public Profile me(String access, ClientMeta c) {
        JsonNode d = call("Me", "me", "Bearer " + access, c, Map.of());
        JsonNode u = object(d, "user");
        return new Profile(req(u, "id"), opt(u, "email"), opt(u, "name"), Json.strings(d, "roles"),
                Json.strings(d, "permissions"));
    }

    @Override
    public List<Session> sessions(String access, ClientMeta c) {
        JsonNode d = call("MySessions", "mySessions", "Bearer " + access, c, Map.of());
        JsonNode items = d.get("items");
        if (items == null || !items.isArray()) {
            throw ChabiError.upstream("sessions without items");
        }
        List<Session> out = new ArrayList<>();
        for (int i = 0; i < items.size(); i++) {
            JsonNode s = items.get(i);
            if (!s.isObject()) {
                throw ChabiError.upstream("a session is not an object");
            }
            out.add(new Session(req(s, "id"), opt(s, "ip"), opt(s, "userAgent"), time(req(s, "createdAt"))));
        }
        return List.copyOf(out);
    }

    @Override
    public void revokeSession(String access, String id, ClientMeta c) {
        requireTrue(call("RevokeMySession", "revokeMySession", "Bearer " + access, c, Map.of("sessionId", id)));
    }

    @Override
    public MfaStatus mfa(String access, ClientMeta c) {
        JsonNode d = call("MyMfa", "myMfa", "Bearer " + access, c, Map.of());
        JsonNode enabled = d.get("enabled");
        Long left = Json.integer(d, "recoveryCodesLeft");
        if (enabled == null || !enabled.isBoolean()) {
            throw ChabiError.upstream("MFA status without enabled");
        }
        return new MfaStatus(enabled.booleanValue(), left == null ? 0 : left.intValue());
    }

    @Override
    public TotpSetup beginTotp(String access, String password, ClientMeta c) {
        JsonNode d = call("BeginTotp", "beginTotp", "Bearer " + access, c, Map.of("password", password));
        return new TotpSetup(req(d, "secret"), req(d, "otpauthUri"));
    }

    @Override
    public List<String> confirmTotp(String access, String code, ClientMeta c) {
        JsonNode d = call("ConfirmTotp", "confirmTotp", "Bearer " + access, c, Map.of("mfaCode", code));
        if (!d.isArray()) {
            throw ChabiError.upstream("confirmation without recovery codes");
        }
        List<String> out = new ArrayList<>();
        for (int i = 0; i < d.size(); i++) {
            if (!d.get(i).isString()) {
                throw ChabiError.upstream("a recovery code is not a string");
            }
            out.add(d.get(i).stringValue());
        }
        return List.copyOf(out);
    }

    // HTTP.

    /** The field's value, or the error the answer carries (section 8.4). Never null. */
    private JsonNode call(String op, String field, String authorization, ClientMeta c, Map<String, Object> variables) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("query", documents.get(op));
        body.put("operationName", op);
        body.put("variables", variables);
        try {
            return http.post().uri(url).headers(h -> {
                h.set(HttpHeaders.AUTHORIZATION, authorization);
                h.setAccept(List.of(MediaType.APPLICATION_JSON));
                if (c != null && !c.forwardedFor().isEmpty()) {
                    h.set("X-Forwarded-For", c.forwardedFor());
                }
                if (c != null && !c.userAgent().isEmpty()) {
                    h.set(HttpHeaders.USER_AGENT, RestChabiClient.cut(c.userAgent(), 512));
                }
            }).contentType(MediaType.APPLICATION_JSON).body(Json.write(body))
                    .exchange((request, response) -> answer(response.getStatusCode().value(), readAll(response.getBody()), field));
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

    private static byte[] readAll(InputStream in) throws IOException {
        return in == null ? new byte[0] : in.readAllBytes();
    }

    static JsonNode answer(int status, byte[] body, String field) {
        JsonNode root = Json.object(body).orElse(null);
        JsonNode errors = root == null ? null : root.get("errors");
        if (errors != null && errors.isArray() && !errors.isEmpty()) {
            JsonNode first = errors.get(0);
            JsonNode ext = first.isObject() ? first.get("extensions") : null;
            String code = ext != null && ext.isObject() ? Json.string(ext, "code") : null;
            if (code == null || code.isEmpty()) {
                throw ChabiError.upstream("Chabi's error has no code");
            }
            String message = first.isObject() ? Json.string(first, "message") : null;
            throw ChabiError.fromChabi(code, message == null ? "" : message, details(ext.get("details")));
        }
        if (status == 502 || status == 503 || status == 504) {
            throw ChabiError.unavailable("Chabi is unavailable");
        }
        if (status != 200 || root == null) {
            throw ChabiError.upstream("Chabi answered " + status + " without a usable body");
        }
        JsonNode data = root.get("data");
        JsonNode value = data == null || !data.isObject() ? null : data.get(field);
        if (value == null || value.isNull()) {
            throw ChabiError.upstream("Chabi's answer has no " + field);
        }
        return value;
    }

    /** String details only; the request ID is Chabi's own bookkeeping, not the caller's. */
    private static Map<String, String> details(JsonNode d) {
        Map<String, String> out = new HashMap<>();
        if (d != null && d.isObject()) {
            for (Map.Entry<String, JsonNode> e : d.properties()) {
                if (e.getValue().isString() && !"request_id".equals(e.getKey())) {
                    out.put(e.getKey(), e.getValue().stringValue());
                }
            }
        }
        return out;
    }

    private static void requireTrue(JsonNode v) {
        if (!v.isBoolean() || !v.booleanValue()) {
            throw ChabiError.upstream("Chabi did not confirm");
        }
    }

    private static JsonNode object(JsonNode parent, String name) {
        JsonNode v = parent.get(name);
        if (v == null || !v.isObject()) {
            throw ChabiError.upstream("Chabi's answer has no " + name);
        }
        return v;
    }

    private static Tokens tokens(JsonNode t) {
        Long expiresIn = Json.integer(t, "expiresIn");
        Long refreshExpiresIn = Json.integer(t, "refreshExpiresIn");
        if (expiresIn == null) {
            throw ChabiError.upstream("tokens without expiresIn");
        }
        return new Tokens(req(t, "accessToken"), expiresIn, req(t, "refreshToken"),
                refreshExpiresIn == null ? 0 : refreshExpiresIn, opt(t, "sessionId"));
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
}
