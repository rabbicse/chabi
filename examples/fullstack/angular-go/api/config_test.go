package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func baseEnv() map[string]string {
	return map[string]string{
		"CHABI_CLIENT_ID":     "app-bff",
		"CHABI_CLIENT_SECRET": "app-secret-value",
		"SESSION_SECRET":      testSecret,
	}
}

func TestConfigDefaults(t *testing.T) {
	c, err := loadConfig(envOf(baseEnv()))
	if err != nil {
		t.Fatal(err)
	}
	want := Config{ChabiURL: "http://localhost:8080", Issuer: "http://localhost:8080", Alg: "RS512", ClientID: "app-bff",
		ClientSecret: "app-secret-value", Transport: "rest", GRPCTarget: "127.0.0.1:9090", Audiences: []string{"app-bff"},
		AppOrigin: "http://localhost:3005", SessionSecret: testSecret, CookieName: "chabi-angular-go",
		RefreshLeeway: 30 * time.Second, ListenAddr: "127.0.0.1:3005", WebDist: "../web/dist"}
	if c.String() != want.String() || strings.Join(c.Audiences, ",") != "app-bff" || c.ClientSecret != want.ClientSecret ||
		c.SessionSecret != testSecret {
		t.Errorf("got  %s\nwant %s", c, want)
	}
}

func TestConfigValues(t *testing.T) {
	env := baseEnv()
	env["CHABI_URL"] = "http://127.0.0.1:8090/"
	env["CHABI_ISSUER"] = "http://localhost:8080/"
	env["API_AUDIENCES"] = " app-bff , mobile ,, "
	env["APP_ORIGIN"] = "https://app.example.com"
	env["TRUST_PROXY_HEADERS"] = "true"
	env["SESSION_REFRESH_LEEWAY_SECONDS"] = "0"
	c, err := loadConfig(envOf(env))
	if err != nil {
		t.Fatal(err)
	}
	if c.ChabiURL != "http://127.0.0.1:8090" || c.Issuer != "http://localhost:8080" ||
		strings.Join(c.Audiences, "|") != "app-bff|mobile" || !c.Secure() || !c.TrustProxyHeaders || c.RefreshLeeway != 0 {
		t.Errorf("%s", c)
	}
}

func TestConfigRefusesBadValuesNamingTheSettingNotTheValue(t *testing.T) {
	cases := map[string]map[string]string{
		"CHABI_CLIENT_ID":                 {"CHABI_CLIENT_ID": ""},
		"CHABI_CLIENT_SECRET":             {"CHABI_CLIENT_SECRET": ""},
		"SESSION_SECRET":                  {"SESSION_SECRET": "short-secret-value-under-32"},
		"CHABI_ACCESS_TOKEN_ALG":          {"CHABI_ACCESS_TOKEN_ALG": "HS256"},
		"CHABI_TRANSPORT":                 {"CHABI_TRANSPORT": "REST"},
		"API_AUDIENCES":                   {"API_AUDIENCES": " , "},
		"API_AUDIENCES ":                  {"API_AUDIENCES": "app-bff,*"},
		"APP_ORIGIN":                      {"APP_ORIGIN": "http://localhost:3005/"},
		"APP_ORIGIN ":                     {"APP_ORIGIN": "http://localhost:3005/x"},
		"APP_ORIGIN  ":                    {"APP_ORIGIN": "http://localhost:3005?q"},
		"APP_ORIGIN   ":                   {"APP_ORIGIN": "ftp://localhost"},
		"APP_ORIGIN    ":                  {"APP_ORIGIN": "http://user@localhost"},
		"SESSION_COOKIE":                  {"SESSION_COOKIE": "Chabi"},
		"SESSION_COOKIE ":                 {"SESSION_COOKIE": strings.Repeat("a", 41)},
		"SESSION_COOKIE  ":                {"SESSION_COOKIE": "a;b"},
		"SESSION_REFRESH_LEEWAY_SECONDS":  {"SESSION_REFRESH_LEEWAY_SECONDS": "3601"},
		"SESSION_REFRESH_LEEWAY_SECONDS ": {"SESSION_REFRESH_LEEWAY_SECONDS": "x"},
		"TRUST_PROXY_HEADERS":             {"TRUST_PROXY_HEADERS": "yes"},
		"LISTEN_ADDR":                     {"LISTEN_ADDR": "nope"},
		"CHABI_URL":                       {"CHABI_URL": "localhost:8080"},
	}
	for setting, change := range cases {
		env := baseEnv()
		var value string
		for k, v := range change {
			env[k] = v
			value = v
		}
		_, err := loadConfig(envOf(env))
		if err == nil {
			t.Errorf("%s=%q accepted", setting, value)
			continue
		}
		if !strings.Contains(err.Error(), strings.TrimSpace(setting)) {
			t.Errorf("%s: error %q does not name the setting", setting, err)
		}
		if len(value) > 3 && strings.Contains(err.Error(), value) {
			t.Errorf("%s: error %q holds the value", setting, err)
		}
	}
}

func TestConfigStringHidesSecrets(t *testing.T) {
	c, _ := loadConfig(envOf(baseEnv()))
	if s := c.String(); strings.Contains(s, "app-secret-value") || strings.Contains(s, testSecret) {
		t.Errorf("String() shows a secret: %s", s)
	}
}

func TestDotEnvDoesNotOverrideTheEnvironment(t *testing.T) {
	p := filepath.Join(t.TempDir(), ".env")
	os.WriteFile(p, []byte("# comment\nVITE_GO_TEST_A=from-file\nexport VITE_GO_TEST_B='quoted'\n\nVITE_GO_TEST_C=\"x\"\n"), 0o600)
	t.Setenv("VITE_GO_TEST_A", "from-env")
	os.Unsetenv("VITE_GO_TEST_B")
	if err := loadDotEnv(p); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Unsetenv("VITE_GO_TEST_B"); os.Unsetenv("VITE_GO_TEST_C") })
	if os.Getenv("VITE_GO_TEST_A") != "from-env" || os.Getenv("VITE_GO_TEST_B") != "quoted" || os.Getenv("VITE_GO_TEST_C") != "x" {
		t.Error("dotenv values wrong")
	}
	if err := loadDotEnv(filepath.Join(t.TempDir(), "missing")); err != nil {
		t.Errorf("missing file: %v", err)
	}
}
