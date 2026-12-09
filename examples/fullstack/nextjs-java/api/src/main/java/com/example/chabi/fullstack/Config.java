package com.example.chabi.fullstack;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The backend's settings (CONTRACT.md section 2.2), read once at start. An invalid value stops
 * the start with a message that names the setting, never its value.
 */
public final class Config {

    /** Thrown for a missing or invalid setting. The message names the setting only. */
    public static final class Invalid extends RuntimeException {
        Invalid(String message) {
            super(message, null, false, false);
        }
    }

    public static final String STACK = "nextjs-java";
    public static final String BACKEND = "java";

    private static final Set<String> ALGS = Set.of("RS256", "RS384", "RS512");
    private static final Set<String> TRANSPORTS = Set.of("rest", "graphql", "grpc");
    private static final Pattern COOKIE = Pattern.compile("[a-z0-9-]{1,40}");

    private final String chabiUrl;
    private final String issuer;
    private final String alg;
    private final String clientId;
    private final String clientSecret;
    private final String transport;
    private final String grpcTarget;
    private final List<String> apiAudiences;
    private final String appOrigin;
    private final boolean https;
    private final String sessionSecret;
    private final String sessionCookie;
    private final int refreshLeewaySeconds;
    private final String listenHost;
    private final int listenPort;
    private final boolean trustProxyHeaders;

    private Config(Map<String, String> s) {
        chabiUrl = httpUrl("CHABI_URL", get(s, "CHABI_URL", "http://localhost:8080"));
        issuer = stripSlash(get(s, "CHABI_ISSUER", chabiUrl));
        alg = oneOf("CHABI_ACCESS_TOKEN_ALG", get(s, "CHABI_ACCESS_TOKEN_ALG", "RS512"), ALGS);
        clientId = required(s, "CHABI_CLIENT_ID");
        clientSecret = required(s, "CHABI_CLIENT_SECRET");
        transport = oneOf("CHABI_TRANSPORT", get(s, "CHABI_TRANSPORT", "rest"), TRANSPORTS);
        grpcTarget = get(s, "CHABI_GRPC_TARGET", "127.0.0.1:9090");
        hostPort("CHABI_GRPC_TARGET", grpcTarget);
        apiAudiences = audiences(get(s, "API_AUDIENCES", clientId));
        appOrigin = origin(get(s, "APP_ORIGIN", "http://localhost:3001"));
        https = appOrigin.startsWith("https://");
        sessionSecret = required(s, "SESSION_SECRET");
        if (sessionSecret.getBytes(StandardCharsets.UTF_8).length < 32) {
            throw new Invalid("SESSION_SECRET must be at least 32 bytes");
        }
        sessionCookie = get(s, "SESSION_COOKIE", "chabi-" + STACK);
        if (!COOKIE.matcher(sessionCookie).matches()) {
            throw new Invalid("SESSION_COOKIE must be 1 to 40 characters from a-z, 0-9 and -");
        }
        refreshLeewaySeconds = integer("SESSION_REFRESH_LEEWAY_SECONDS", get(s, "SESSION_REFRESH_LEEWAY_SECONDS", "30"), 0, 3600);
        String[] listen = hostPort("LISTEN_ADDR", get(s, "LISTEN_ADDR", "127.0.0.1:9021"));
        listenHost = listen[0];
        listenPort = Integer.parseInt(listen[1]);
        trustProxyHeaders = bool("TRUST_PROXY_HEADERS", get(s, "TRUST_PROXY_HEADERS", "false"));
    }

    /** Settings from a map (the environment, in tests a plain map). */
    public static Config from(Map<String, String> settings) {
        return new Config(settings);
    }

    /**
     * Settings from the environment, with a {@code .env} file filling in what the environment
     * does not set. A missing file is fine.
     */
    public static Config load(Map<String, String> env, Path dotenv) {
        Map<String, String> s = new HashMap<>(readDotenv(dotenv));
        env.forEach((k, v) -> {
            if (v != null && !v.isEmpty()) {
                s.put(k, v);
            }
        });
        return new Config(s);
    }

    static Map<String, String> readDotenv(Path file) {
        List<String> lines;
        try {
            lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        } catch (NoSuchFileException e) {
            return Map.of();
        } catch (IOException e) {
            throw new Invalid("cannot read " + file.getFileName());
        }
        Map<String, String> out = new HashMap<>();
        for (String raw : lines) {
            String line = raw.strip();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            if (line.startsWith("export ")) {
                line = line.substring(7).strip();
            }
            int eq = line.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String key = line.substring(0, eq).strip();
            String value = line.substring(eq + 1).strip();
            if (value.length() >= 2 && (value.startsWith("\"") && value.endsWith("\"")
                    || value.startsWith("'") && value.endsWith("'"))) {
                value = value.substring(1, value.length() - 1);
            }
            out.put(key, value);
        }
        return out;
    }

    private static String get(Map<String, String> s, String key, String fallback) {
        String v = s.get(key);
        return v == null || v.isEmpty() ? fallback : v;
    }

    private static String required(Map<String, String> s, String key) {
        String v = s.get(key);
        if (v == null || v.isEmpty()) {
            throw new Invalid(key + " is required (run configure.sh, or copy .env.example to .env and fill it in)");
        }
        return v;
    }

    private static String stripSlash(String v) {
        while (v.endsWith("/")) {
            v = v.substring(0, v.length() - 1);
        }
        return v;
    }

    private static String oneOf(String key, String v, Set<String> allowed) {
        if (!allowed.contains(v)) {
            throw new Invalid(key + " must be one of " + String.join(", ", allowed.stream().sorted().toList()));
        }
        return v;
    }

    private static String httpUrl(String key, String v) {
        v = stripSlash(v);
        try {
            URI u = new URI(v);
            if (!("http".equals(u.getScheme()) || "https".equals(u.getScheme())) || u.getHost() == null) {
                throw new Invalid(key + " must be an http or https URL");
            }
        } catch (URISyntaxException e) {
            throw new Invalid(key + " must be an http or https URL");
        }
        return v;
    }

    private static String origin(String v) {
        String problem = "APP_ORIGIN must be scheme://host[:port] with scheme http or https and no path, query or fragment";
        URI u;
        try {
            u = new URI(v);
        } catch (URISyntaxException e) {
            throw new Invalid(problem);
        }
        if (!("http".equals(u.getScheme()) || "https".equals(u.getScheme())) || u.getHost() == null
                || u.getRawUserInfo() != null || !(u.getRawPath() == null || u.getRawPath().isEmpty())
                || u.getRawQuery() != null || u.getRawFragment() != null || v.endsWith("?") || v.endsWith("#")) {
            throw new Invalid(problem);
        }
        return v;
    }

    private static List<String> audiences(String v) {
        List<String> out = new ArrayList<>();
        for (String part : v.split(",")) {
            String a = part.strip();
            if (a.equals("*")) {
                throw new Invalid("API_AUDIENCES must list client IDs, not *");
            }
            if (!a.isEmpty()) {
                out.add(a);
            }
        }
        if (out.isEmpty()) {
            throw new Invalid("API_AUDIENCES must list at least one client ID");
        }
        return List.copyOf(out);
    }

    private static int integer(String key, String v, int min, int max) {
        try {
            int n = Integer.parseInt(v);
            if (n >= min && n <= max) {
                return n;
            }
        } catch (NumberFormatException e) {
            // reported below
        }
        throw new Invalid(key + " must be an integer from " + min + " to " + max);
    }

    private static boolean bool(String key, String v) {
        return switch (v) {
            case "true" -> true;
            case "false" -> false;
            default -> throw new Invalid(key + " must be true or false");
        };
    }

    /** Splits host:port ([v6]:port allowed); the port must be 1 to 65535. */
    private static String[] hostPort(String key, String v) {
        int colon = v.lastIndexOf(':');
        String problem = key + " must be host:port";
        if (colon <= 0) {
            throw new Invalid(problem);
        }
        String host = v.substring(0, colon);
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        if (host.isEmpty()) {
            throw new Invalid(problem);
        }
        integer(key, v.substring(colon + 1), 1, 65535);
        return new String[] {host, v.substring(colon + 1)};
    }

    public String chabiUrl() { return chabiUrl; }
    public String issuer() { return issuer; }
    public String alg() { return alg; }
    public String clientId() { return clientId; }
    public String clientSecret() { return clientSecret; }
    public String transport() { return transport; }
    public String grpcTarget() { return grpcTarget; }
    public List<String> apiAudiences() { return apiAudiences; }
    public String appOrigin() { return appOrigin; }
    public boolean https() { return https; }
    public String sessionSecret() { return sessionSecret; }
    public String sessionCookie() { return sessionCookie; }
    public int refreshLeewaySeconds() { return refreshLeewaySeconds; }
    public String listenHost() { return listenHost; }
    public int listenPort() { return listenPort; }
    public boolean trustProxyHeaders() { return trustProxyHeaders; }

    /** The settings without the two secrets. */
    @Override
    public String toString() {
        return "Config[chabiUrl=" + chabiUrl + ", issuer=" + issuer + ", alg=" + alg + ", clientId=" + clientId
                + ", transport=" + transport + ", apiAudiences=" + apiAudiences + ", appOrigin=" + appOrigin
                + ", sessionCookie=" + sessionCookie + ", listen=" + listenHost + ":" + listenPort
                + ", trustProxyHeaders=" + trustProxyHeaders + "]";
    }
}
