package com.example.chabi.fullstack;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Backend settings (CONTRACT.md section 2.2). */
class ConfigTest {

    static Map<String, String> with(String... kv) {
        Map<String, String> s = Stack.settings();
        for (int i = 0; i < kv.length; i += 2) {
            if (kv[i + 1] == null) {
                s.remove(kv[i]);
            } else {
                s.put(kv[i], kv[i + 1]);
            }
        }
        return s;
    }

    @Test
    void defaults() {
        Map<String, String> s = new HashMap<>();
        s.put("CHABI_CLIENT_ID", "web");
        s.put("CHABI_CLIENT_SECRET", Stack.random());
        s.put("SESSION_SECRET", Stack.random());
        Config c = Config.from(s);
        assertThat(c.chabiUrl()).isEqualTo("http://localhost:8080");
        assertThat(c.issuer()).isEqualTo("http://localhost:8080");
        assertThat(c.alg()).isEqualTo("RS512");
        assertThat(c.transport()).isEqualTo("rest");
        assertThat(c.grpcTarget()).isEqualTo("127.0.0.1:9090");
        assertThat(c.apiAudiences()).containsExactly("web");
        assertThat(c.appOrigin()).isEqualTo("http://localhost:3001");
        assertThat(c.https()).isFalse();
        assertThat(c.sessionCookie()).isEqualTo("chabi-nextjs-java");
        assertThat(c.refreshLeewaySeconds()).isEqualTo(30);
        assertThat(c.listenHost()).isEqualTo("127.0.0.1");
        assertThat(c.listenPort()).isEqualTo(9021);
        assertThat(c.trustProxyHeaders()).isFalse();
    }

    @Test
    void trailingSlashesAndLists() {
        Config c = Config.from(with("CHABI_URL", "http://chabi:8080/", "CHABI_ISSUER", "https://id.example.com/",
                "API_AUDIENCES", " a , ,b,", "TRUST_PROXY_HEADERS", "true", "CHABI_ACCESS_TOKEN_ALG", "RS256",
                "LISTEN_ADDR", "[::1]:9100", "APP_ORIGIN", "https://notes.example.com:8443"));
        assertThat(c.chabiUrl()).isEqualTo("http://chabi:8080");
        assertThat(c.issuer()).isEqualTo("https://id.example.com");
        assertThat(c.apiAudiences()).containsExactly("a", "b");
        assertThat(c.trustProxyHeaders()).isTrue();
        assertThat(c.alg()).isEqualTo("RS256");
        assertThat(c.listenHost()).isEqualTo("::1");
        assertThat(c.listenPort()).isEqualTo(9100);
        assertThat(c.https()).isTrue();
    }

    @Test
    void invalidValuesStopTheStartNamingTheSettingOnly() {
        List<String[]> bad = List.of(
                new String[] {"CHABI_CLIENT_ID", null}, new String[] {"CHABI_CLIENT_SECRET", null},
                new String[] {"SESSION_SECRET", null}, new String[] {"SESSION_SECRET", "short-value-31-bytes-xxxxxxxxxx"},
                new String[] {"CHABI_ACCESS_TOKEN_ALG", "HS256"}, new String[] {"CHABI_ACCESS_TOKEN_ALG", "rs512"},
                new String[] {"CHABI_TRANSPORT", "REST"}, new String[] {"CHABI_TRANSPORT", "soap"},
                new String[] {"API_AUDIENCES", " , "}, new String[] {"API_AUDIENCES", "a,*"},
                new String[] {"APP_ORIGIN", "http://localhost:3001/"}, new String[] {"APP_ORIGIN", "http://localhost:3001/x"},
                new String[] {"APP_ORIGIN", "http://localhost:3001?q"}, new String[] {"APP_ORIGIN", "http://localhost:3001#f"},
                new String[] {"APP_ORIGIN", "ftp://localhost"}, new String[] {"APP_ORIGIN", "localhost:3001"},
                new String[] {"APP_ORIGIN", "http://user@localhost:3001"},
                new String[] {"SESSION_COOKIE", "Chabi"}, new String[] {"SESSION_COOKIE", "a_b"},
                new String[] {"SESSION_COOKIE", "x".repeat(41)},
                new String[] {"SESSION_REFRESH_LEEWAY_SECONDS", "-1"}, new String[] {"SESSION_REFRESH_LEEWAY_SECONDS", "3601"},
                new String[] {"SESSION_REFRESH_LEEWAY_SECONDS", "ten"},
                new String[] {"LISTEN_ADDR", "9021"}, new String[] {"LISTEN_ADDR", "127.0.0.1:99999"},
                new String[] {"TRUST_PROXY_HEADERS", "yes"}, new String[] {"CHABI_URL", "chabi:8080"},
                new String[] {"CHABI_GRPC_TARGET", "nohost"});
        for (String[] b : bad) {
            assertThatThrownBy(() -> Config.from(with(b[0], b[1])))
                    .as(b[0] + " = " + b[1])
                    .isInstanceOf(Config.Invalid.class)
                    .hasMessageContaining(b[0])
                    .satisfies(e -> {
                        if (b[1] != null && b[1].length() > 3) {
                            assertThat(e.getMessage()).doesNotContain(b[1]);
                        }
                    });
        }
    }

    @Test
    void dotEnvSuppliesSettingsAndTheEnvironmentWins(@TempDir Path dir) throws Exception {
        Path f = dir.resolve(".env");
        Files.writeString(f, "# comment\nCHABI_CLIENT_ID=from-file\nCHABI_CLIENT_SECRET=\"quoted value\"\n"
                + "SESSION_SECRET=" + Stack.random() + "\nexport SESSION_COOKIE=file-cookie\n\nAPP_ORIGIN='http://localhost:4000'\n");
        Config c = Config.load(Map.of("CHABI_CLIENT_ID", "from-env"), f);
        assertThat(c.clientId()).isEqualTo("from-env");
        assertThat(c.clientSecret()).isEqualTo("quoted value");
        assertThat(c.sessionCookie()).isEqualTo("file-cookie");
        assertThat(c.appOrigin()).isEqualTo("http://localhost:4000");
        Config.load(with(), dir.resolve("missing.env"));
    }

    @Test
    void secretsAreNotInToString() {
        Map<String, String> s = Stack.settings();
        String text = Config.from(s).toString();
        assertThat(text).doesNotContain(s.get("SESSION_SECRET")).doesNotContain(s.get("CHABI_CLIENT_SECRET"));
    }
}
