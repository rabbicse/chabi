package config

import (
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/jwt"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestDefaults(t *testing.T) {
	c, err := load(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.HTTPAddr != ":8080" || c.DBDriver != "sqlite" || c.DBDSN != "file:./data/chabi.db" ||
		c.AccessTokenTTL != 15*time.Minute || c.PBKDF2Iterations != 600_000 || !c.AutoMigrate || c.AdminKey != "" {
		t.Fatalf("unexpected defaults: %+v", c)
	}
	// ID tokens stay on RS256, which OpenID Connect clients expect.
	if c.AccessTokenAlg != jwt.RS512 || c.IDTokenAlg != jwt.RS256 {
		t.Fatalf("unexpected default algorithms: access %q, ID %q", c.AccessTokenAlg, c.IDTokenAlg)
	}
	// GraphQL shares the HTTP listener, so it is on; gRPC needs a port of its
	// own, so it stays off until one is named.
	if !c.GraphQLEnabled || !c.GraphQLIntrospection || c.GRPCAddr != "" || !c.GRPCReflection {
		t.Fatalf("unexpected transport defaults: %+v", c)
	}
}

func TestOverrides(t *testing.T) {
	c, err := load(env(map[string]string{
		"CHABI_ISSUER": "https://id.example.com/", "CHABI_DB_DRIVER": "postgres", "CHABI_DB_DSN": "postgres://x",
		"CHABI_ACCESS_TOKEN_TTL": "5m", "CHABI_CORS_ALLOWED_ORIGINS": " https://a.test , https://b.test,",
		"CHABI_TRUST_PROXY_HEADERS": "true", "CHABI_ADMIN_KEY": strings.Repeat("k", 32),
		"CHABI_GRAPHQL_ENABLED": "false", "CHABI_GRAPHQL_INTROSPECTION": "false",
		"CHABI_GRPC_ADDR": ":9090", "CHABI_GRPC_REFLECTION": "false",
		"CHABI_ACCESS_TOKEN_ALG": "RS384", "CHABI_ID_TOKEN_ALG": "rs512",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.GraphQLEnabled || c.GraphQLIntrospection || c.GRPCAddr != ":9090" || c.GRPCReflection {
		t.Fatalf("transport overrides not applied: %+v", c)
	}
	if c.AccessTokenAlg != jwt.RS384 || c.IDTokenAlg != jwt.RS512 {
		t.Fatalf("algorithm overrides not applied: access %q, ID %q", c.AccessTokenAlg, c.IDTokenAlg)
	}
	if c.Issuer != "https://id.example.com" || c.AccessTokenTTL != 5*time.Minute || len(c.CORSAllowedOrigins) != 2 || !c.TrustProxyHeaders {
		t.Fatalf("overrides not applied: %+v", c)
	}
}

func TestValidation(t *testing.T) {
	cases := map[string]map[string]string{
		"CHABI_ADMIN_KEY":           {"CHABI_ADMIN_KEY": "short"},
		"CHABI_KEYS_ENCRYPTION_KEY": {"CHABI_KEYS_ENCRYPTION_KEY": "short"},
		"CHABI_ISSUER":              {"CHABI_ISSUER": "id.example.com"},
		"CHABI_DB_DRIVER":           {"CHABI_DB_DRIVER": "oracle"},
		"CHABI_DB_DSN":              {"CHABI_DB_DRIVER": "postgres"},
		"CHABI_PBKDF2_ITERATIONS":   {"CHABI_PBKDF2_ITERATIONS": "1000"},
		"CHABI_PASSWORD_MIN_LENGTH": {"CHABI_PASSWORD_MIN_LENGTH": "4"},
		"CHABI_RSA_BITS":            {"CHABI_RSA_BITS": "1024"},
		"CHABI_ACCESS_TOKEN_TTL":    {"CHABI_ACCESS_TOKEN_TTL": "soon"},
		"CHABI_REFRESH_TOKEN_TTL":   {"CHABI_REFRESH_TOKEN_TTL": "1m"},
		"CHABI_ACCESS_TOKEN_ALG":    {"CHABI_ACCESS_TOKEN_ALG": "HS256"},
		"CHABI_ID_TOKEN_ALG":        {"CHABI_ID_TOKEN_ALG": "none"},
		"CHABI_SMTP_HOST":           {"CHABI_MAILER": "smtp"},
		"CHABI_AUTO_MIGRATE":        {"CHABI_AUTO_MIGRATE": "maybe"},
		"{token}":                   {"CHABI_PASSWORD_RESET_URL": "https://app.test/reset"},
	}
	for want, vars := range cases {
		if _, err := load(env(vars)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: got error %v, want one mentioning %s", vars, err, want)
		}
	}
	for _, driver := range []string{"postgres", "mysql"} {
		if _, err := load(env(map[string]string{"CHABI_DB_DRIVER": driver})); err == nil || !strings.Contains(err.Error(), "CHABI_DB_DRIVER="+driver) {
			t.Errorf("%s without a DSN: got error %v", driver, err)
		}
		if _, err := load(env(map[string]string{"CHABI_DB_DRIVER": driver, "CHABI_DB_DSN": "dsn"})); err != nil {
			t.Errorf("%s with a DSN: %v", driver, err)
		}
	}
	// Every problem is reported at once, not one per restart.
	_, err := load(env(map[string]string{"CHABI_ADMIN_KEY": "short", "CHABI_RSA_BITS": "512"}))
	if err == nil || strings.Count(err.Error(), "\n") < 1 {
		t.Fatalf("expected multiple errors, got %v", err)
	}
}

// Settings named before the rename to Chabi keep working, and are reported.
func TestLegacyKeyoraVariables(t *testing.T) {
	c, err := load(env(map[string]string{
		"KEYORA_ISSUER":           "https://old.example.com",
		"KEYORA_ACCESS_TOKEN_TTL": "5m",
		"KEYORA_ADMIN_KEY":        strings.Repeat("a", 32),
		"CHABI_ADMIN_KEY":         strings.Repeat("b", 32),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Issuer != "https://old.example.com" || c.AccessTokenTTL != 5*time.Minute {
		t.Fatalf("KEYORA_ variables were not read: %+v", c)
	}
	if c.AdminKey != strings.Repeat("b", 32) {
		t.Fatal("a CHABI_ variable must win over its KEYORA_ name")
	}
	got := strings.Join(c.LegacyEnv, ",")
	if got != "KEYORA_ISSUER,KEYORA_ACCESS_TOKEN_TTL" {
		t.Fatalf("LegacyEnv = %q", got)
	}

	// An invalid legacy value is reported under the name the operator used.
	_, err = load(env(map[string]string{"KEYORA_RSA_BITS": "many"}))
	if err == nil || !strings.Contains(err.Error(), "KEYORA_RSA_BITS must be an integer") {
		t.Fatalf("want an error naming KEYORA_RSA_BITS, got %v", err)
	}

	c, err = load(env(nil))
	if err != nil || len(c.LegacyEnv) != 0 {
		t.Fatalf("no legacy variables expected: %v %v", c.LegacyEnv, err)
	}
}

// An existing keyora.db is used rather than silently starting an empty
// chabi.db next to it.
func TestLegacySQLiteFile(t *testing.T) {
	exists := map[string]bool{}
	orig := fileExists
	fileExists = func(p string) bool { return exists[p] }
	t.Cleanup(func() { fileExists = orig })

	c, err := load(env(nil))
	if err != nil || c.DBDSN != "file:./data/chabi.db" || c.LegacyDBFile != "" {
		t.Fatalf("fresh install: %q %q %v", c.DBDSN, c.LegacyDBFile, err)
	}

	exists["data/keyora.db"] = true
	c, err = load(env(nil))
	if err != nil || c.DBDSN != "file:data/keyora.db" || c.LegacyDBFile != "data/keyora.db" {
		t.Fatalf("upgrade with the default DSN: %q %q %v", c.DBDSN, c.LegacyDBFile, err)
	}

	exists["/data/keyora.db"] = true
	c, err = load(env(map[string]string{"CHABI_DB_DSN": "file:/data/chabi.db?_pragma=busy_timeout(5000)"}))
	if err != nil || c.DBDSN != "file:/data/keyora.db?_pragma=busy_timeout(5000)" {
		t.Fatalf("upgrade of the container image: %q %v", c.DBDSN, err)
	}

	// Once chabi.db exists it is always used.
	exists["/data/chabi.db"] = true
	c, err = load(env(map[string]string{"CHABI_DB_DSN": "file:/data/chabi.db"}))
	if err != nil || c.DBDSN != "file:/data/chabi.db" || c.LegacyDBFile != "" {
		t.Fatalf("after renaming: %q %q %v", c.DBDSN, c.LegacyDBFile, err)
	}

	// Other file names and drivers are left alone.
	c, _ = load(env(map[string]string{"CHABI_DB_DSN": "file:/data/other.db"}))
	if c.DBDSN != "file:/data/other.db" {
		t.Fatalf("other file: %q", c.DBDSN)
	}
}
