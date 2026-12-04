// Chabi quick start in Java 17 or newer (a JDK, not only a JRE). Standard library only, nothing to install.
//
//   export CHABI_ADMIN_KEY=...   # the key Chabi was started with
//   java QuickStart.java
//
// It creates a tenant and an application, signs a user up and in, and asks
// Chabi who the access token belongs to. Every run uses new names, so you can
// run it as often as you like.

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class QuickStart {
    static final String CHABI_URL = envOr("CHABI_URL", "http://localhost:8080").replaceAll("/+$", "");
    static final HttpClient HTTP = HttpClient.newHttpClient();

    public static void main(String[] args) {
        String adminKey = System.getenv("CHABI_ADMIN_KEY");
        if (adminKey == null || adminKey.isEmpty()) {
            fail("CHABI_ADMIN_KEY is not set. Set it to the admin key you started Chabi with.");
        }

        // A short random suffix keeps names unique, so reruns never clash.
        String suffix = String.format("%06x", new SecureRandom().nextInt(0x1000000));
        String admin = "Bearer " + adminKey;

        // Step 1. As the administrator, create a tenant (an isolated set of users)
        // and an application in it. A "confidential" application runs on a server
        // and has a secret; your backend would keep these values in its configuration.
        Map<String, Object> tenant = call("POST", "/api/v1/tenants", admin,
                Map.of("slug", "quickstart-" + suffix, "name", "Quick start " + suffix));
        Map<String, Object> app = call("POST", "/api/v1/tenants/" + tenant.get("id") + "/applications", admin,
                Map.of("name", "quickstart-app", "type", "confidential"));
        String clientId = (String) app.get("client_id");
        String clientSecret = (String) app.get("client_secret");
        System.out.println("1. Created tenant \"quickstart-" + suffix + "\" and application " + clientId);

        // The application proves who it is with its client ID and secret (HTTP Basic).
        String client = "Basic " + Base64.getEncoder()
                .encodeToString((clientId + ":" + clientSecret).getBytes(StandardCharsets.UTF_8));

        // Step 2. Sign a user up: the request your own sign-up form would send.
        String email = "ada-" + suffix + "@example.com";
        Map<String, String> creds = Map.of("email", email, "password", "purple otter lamp 42");
        call("POST", "/api/v1/auth/register", client, creds);
        System.out.println("2. Signed up " + email);

        // Step 3. Sign in with the same email and password. Chabi returns an
        // access token: a short-lived, signed proof of who the user is.
        Map<String, Object> login = call("POST", "/api/v1/auth/login", client, creds);
        String token = (String) login.get("access_token");
        System.out.println("3. Signed in and got an access token (" + token.substring(0, 8) + "..., "
                + token.length() + " characters)");

        // Step 4. Use the token like your app would, and ask Chabi whose it is.
        Map<String, Object> me = call("GET", "/api/v1/users/me", "Bearer " + token, null);
        System.out.println("4. The token belongs to " + me.get("email") + " (status: " + me.get("status") + ")");

        // Step 5. Done.
        System.out.println("5. Chabi works! Next:\n"
                + "   - Full examples in your language: https://github.com/rabbicse/chabi/tree/master/examples\n"
                + "   - Check tokens in your own API:   https://github.com/rabbicse/chabi#protecting-your-api\n"
                + "   - The full getting-started guide: https://github.com/rabbicse/chabi/blob/master/docs/getting-started.md");
    }

    // Sends one request. Chabi answers with JSON: {"data": ...} when it works,
    // and {"error": {"code": ..., "message": ...}} when it does not.
    @SuppressWarnings("unchecked")
    static Map<String, Object> call(String method, String path, String auth, Map<String, String> body) {
        HttpRequest request = HttpRequest.newBuilder(URI.create(CHABI_URL + path))
                .header("Authorization", auth)
                .header("Content-Type", "application/json")
                .method(method, body == null ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(toJson(body)))
                .build();
        HttpResponse<String> response;
        try {
            response = HTTP.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (IOException | InterruptedException e) {
            fail("Chabi is not reachable at " + CHABI_URL + ". Is it running?");
            return null;
        }
        Map<String, Object> answer;
        try {
            answer = (Map<String, Object>) new Json(response.body()).value();
        } catch (RuntimeException e) {
            answer = Map.of();
        }
        if (response.statusCode() >= 300) {
            Object error = answer.get("error");
            Map<String, Object> e = error instanceof Map ? (Map<String, Object>) error : Map.of();
            fail(method + " " + path + " failed (HTTP " + response.statusCode() + "): "
                    + e.getOrDefault("code", "unknown_error") + ": " + e.getOrDefault("message", ""));
        }
        return (Map<String, Object>) answer.get("data");
    }

    static String toJson(Map<String, String> fields) {
        StringBuilder out = new StringBuilder("{");
        for (Map.Entry<String, String> f : fields.entrySet()) {
            if (out.length() > 1) out.append(',');
            out.append(quote(f.getKey())).append(':').append(quote(f.getValue()));
        }
        return out.append('}').toString();
    }

    static String quote(String s) {
        StringBuilder out = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') out.append('\\').append(c);
            else if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
            else out.append(c);
        }
        return out.append('"').toString();
    }

    static String envOr(String name, String fallback) {
        String v = System.getenv(name);
        return v == null || v.isEmpty() ? fallback : v;
    }

    static void fail(String message) {
        System.err.println("Error: " + message);
        System.exit(1);
    }

    // A small, complete JSON reader (objects, arrays, strings, numbers, true,
    // false, null), so this file needs no library. You can skip reading it.
    static class Json {
        final String s;
        int i;

        Json(String s) { this.s = s; }

        Object value() {
            skip();
            char c = s.charAt(i);
            if (c == '{') {
                Map<String, Object> map = new LinkedHashMap<>();
                i++; skip();
                if (s.charAt(i) == '}') { i++; return map; }
                do {
                    skip(); String key = string(); skip(); expect(':');
                    map.put(key, value()); skip();
                } while (s.charAt(i++) == ',');
                if (s.charAt(i - 1) != '}') throw new IllegalArgumentException("bad JSON object");
                return map;
            }
            if (c == '[') {
                List<Object> list = new ArrayList<>();
                i++; skip();
                if (s.charAt(i) == ']') { i++; return list; }
                do { list.add(value()); skip(); } while (s.charAt(i++) == ',');
                if (s.charAt(i - 1) != ']') throw new IllegalArgumentException("bad JSON array");
                return list;
            }
            if (c == '"') return string();
            if (s.startsWith("true", i)) { i += 4; return Boolean.TRUE; }
            if (s.startsWith("false", i)) { i += 5; return Boolean.FALSE; }
            if (s.startsWith("null", i)) { i += 4; return null; }
            int start = i;
            while (i < s.length() && "+-0123456789.eE".indexOf(s.charAt(i)) >= 0) i++;
            if (start == i) throw new IllegalArgumentException("bad JSON value");
            return Double.parseDouble(s.substring(start, i));
        }

        String string() {
            expect('"');
            StringBuilder out = new StringBuilder();
            for (char c = s.charAt(i++); c != '"'; c = s.charAt(i++)) {
                if (c != '\\') { out.append(c); continue; }
                char e = s.charAt(i++);
                switch (e) {
                    case 'b': out.append('\b'); break;
                    case 'f': out.append('\f'); break;
                    case 'n': out.append('\n'); break;
                    case 'r': out.append('\r'); break;
                    case 't': out.append('\t'); break;
                    case 'u': out.append((char) Integer.parseInt(s.substring(i, i + 4), 16)); i += 4; break;
                    default: out.append(e); // \" \\ \/
                }
            }
            return out.toString();
        }

        void skip() { while (i < s.length() && Character.isWhitespace(s.charAt(i))) i++; }

        void expect(char c) {
            if (s.charAt(i++) != c) throw new IllegalArgumentException("expected " + c);
        }
    }
}
