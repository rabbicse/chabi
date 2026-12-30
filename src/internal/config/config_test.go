package config

import (
	"bytes"
	"encoding/base64"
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
		"CHABI_MFA_KEY":             {"CHABI_MFA_KEY": "short"},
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
	for template, ok := range map[string]bool{
		"": true, "https://app.example.com/i?t={token}": true, "https://{tenant}.example.com/i?t={token}": true,
		"https://app.example.com/{tenant}/{token}#{token}": true, "myapp://invite/{token}": true, "com.example.app:/invite/{token}": true,
		"https://app.example.com/hunter2": false, "https://{tenant}.example.com/hunter2": false,
		"https://hunter2.example.com/{x}/{token}": false, "https://hunter2.example.com/{token}{": false, "https://hunter2.example.com/}{token}": false,
		"https://hunter2.example.com/{{token}}": false, "/hunter2/{token}": false, "hunter2.example.com/{token}": false, "//hunter2.example.com/{token}": false,
		"https://hunter2.example.com/my app/{token}": false, "https://hunter2.example.com/{token}\u00a0x": false, "https://:8080/hunter2/{token}": false,
		"https://{token}.example.com/hunter2": false, "myapp://{token}/hunter2": false, "http://hunter2:80{token}/": false,
		"localhost:3000/hunter2/{token}": false, "https:///hunter2/{token}": false, "https://hunter2 .example.com/{token}": false,
	} {
		c, err := load(env(map[string]string{"CHABI_INVITATION_URL": template}))
		if (err == nil) != ok || ok && c.InvitationURL != template {
			t.Errorf("invitation URL %q: got error %v", template, err)
		}
		if err != nil && (!strings.Contains(err.Error(), "CHABI_INVITATION_URL") || strings.Contains(err.Error(), "hunter2")) {
			t.Errorf("invitation URL %q: unhelpful or unsafe error %v", template, err)
		}
	}
	// 32 characters is the shortest MFA key.
	if _, err := load(env(map[string]string{"CHABI_MFA_KEY": strings.Repeat("k", 31)})); err == nil || !strings.Contains(err.Error(), "CHABI_MFA_KEY") {
		t.Errorf("a 31-character MFA key: got error %v", err)
	}
	if c, err := load(env(map[string]string{"CHABI_MFA_KEY": strings.Repeat("k", 32)})); err != nil || c.MFAKey != strings.Repeat("k", 32) {
		t.Errorf("a 32-character MFA key: got error %v", err)
	}
	for _, driver := range []string{"postgres", "mysql"} {
		if _, err := load(env(map[string]string{"CHABI_DB_DRIVER": driver})); err == nil || !strings.Contains(err.Error(), "CHABI_DB_DRIVER="+driver) {
			t.Errorf("%s without a DSN: got error %v", driver, err)
		}
		if _, err := load(env(map[string]string{"CHABI_DB_DRIVER": driver, "CHABI_DB_DSN": "dsn"})); err != nil {
			t.Errorf("%s with a DSN: %v", driver, err)
		}
	}
	for dsn, ok := range map[string]bool{
		"mongodb://a,b/chabi?replicaSet=rs0": true, "mongodb+srv://u:hunter2@a/chabi": true,
		"": false, "u:hunter2@tcp(a:3306)/chabi": false, "postgres://u:hunter2@a/chabi": false,
	} {
		_, err := load(env(map[string]string{"CHABI_DB_DRIVER": "mongodb", "CHABI_DB_DSN": dsn}))
		if (err == nil) != ok {
			t.Errorf("mongodb with DSN %q: got error %v", dsn, err)
		}
		if err != nil && (!strings.Contains(err.Error(), "CHABI_DB_DSN") || strings.Contains(err.Error(), "hunter2")) {
			t.Errorf("mongodb with DSN %q: unhelpful or unsafe error %v", dsn, err)
		}
	}
	redis := map[string]string{"CHABI_REDIS_URL": "rediss://:password-in-url@redis.example:6380/0", "CHABI_REDIS_SECRET": strings.Repeat("s", 32)}
	for _, c := range []struct{ key, value, want string }{
		{"CHABI_REDIS_URL", "http://redis.example", "CHABI_REDIS_URL"},
		{"CHABI_REDIS_URL", "redis://", "CHABI_REDIS_URL"},
		{"CHABI_REDIS_URL", "redis://:password-in-url@bad host", "CHABI_REDIS_URL"},
		{"CHABI_REDIS_SECRET", "", "CHABI_REDIS_SECRET"},
		{"CHABI_REDIS_SECRET", "short", "CHABI_REDIS_SECRET"},
		{"CHABI_CACHE_MODE", "write-behind", "CHABI_CACHE_MODE"},
		{"CHABI_CACHE_TTL", "0s", "CHABI_CACHE_TTL"},
		{"CHABI_CACHE_TTL", "10m", "CHABI_CACHE_TTL"},
		// Each server has its own in-memory data, so they cannot share copies.
		{"CHABI_DB_DRIVER", "memory", "CHABI_CACHE_MODE"},
	} {
		vars := map[string]string{"CHABI_CACHE_MODE": "cache-aside"}
		for k, v := range redis {
			vars[k] = v
		}
		vars[c.key] = c.value
		_, err := load(env(vars))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s=%q: got error %v, want one mentioning %s", c.key, c.value, err, c.want)
		} else if strings.Contains(err.Error(), "password-in-url") {
			t.Errorf("%s=%q: the error shows the password", c.key, c.value)
		}
	}
	for key, value := range map[string]string{"CHABI_CACHE_MODE": "write-through", "CHABI_RATE_LIMIT_SHARED": "true"} {
		if _, err := load(env(map[string]string{key: value})); err == nil || !strings.Contains(err.Error(), "CHABI_REDIS_URL") {
			t.Errorf("%s=%s without Redis: got error %v", key, value, err)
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

func TestRedisDefaults(t *testing.T) {
	c, err := load(env(nil))
	if err != nil || c.RedisURL != "" || c.CacheMode != "off" || c.RateLimitShared {
		t.Fatalf("without Redis: %q %q %v %v", c.RedisURL, c.CacheMode, c.RateLimitShared, err)
	}
	vars := map[string]string{"CHABI_REDIS_URL": "redis://redis:6379/0", "CHABI_REDIS_SECRET": strings.Repeat("s", 32)}
	c, err = load(env(vars))
	if err != nil || c.CacheMode != "cache-aside" || c.CacheTTL != 30*time.Second || !c.RateLimitShared {
		t.Fatalf("with Redis: %+v, %v", c, err)
	}
	vars["CHABI_DB_DRIVER"] = "memory"
	if c, err = load(env(vars)); err != nil || c.CacheMode != "off" || !c.RateLimitShared {
		t.Fatalf("with Redis and the memory store: %+v, %v", c, err)
	}
}

func TestOPAQUEKey(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i*7 + 1)
	}
	if c, err := load(env(nil)); err != nil || c.OPAQUEKey != nil {
		t.Fatalf("unset: key %v, error %v", c.OPAQUEKey, err)
	}
	for name, enc := range map[string]string{
		"std":           base64.StdEncoding.EncodeToString(raw),
		"url":           base64.URLEncoding.EncodeToString(raw),
		"std unpadded":  base64.RawStdEncoding.EncodeToString(raw),
		"url unpadded":  base64.RawURLEncoding.EncodeToString(raw),
		"url with - _":  strings.NewReplacer("+", "-", "/", "_").Replace(base64.StdEncoding.EncodeToString(raw)),
		"longer (40 B)": base64.StdEncoding.EncodeToString(append(append([]byte{}, raw...), raw[:8]...)),
	} {
		c, err := load(env(map[string]string{"CHABI_OPAQUE_KEY": enc}))
		if err != nil || len(c.OPAQUEKey) < 32 || !bytes.HasPrefix(c.OPAQUEKey, raw) {
			t.Errorf("%s: key %x, error %v", name, c.OPAQUEKey, err)
		}
	}
	short := base64.StdEncoding.EncodeToString(raw[:31])
	for name, v := range map[string]string{"31 bytes": short, "bad base64": "not*base64*but-long-enough-to-look-like-a-key!!"} {
		_, err := load(env(map[string]string{"CHABI_OPAQUE_KEY": v}))
		if err == nil || !strings.Contains(err.Error(), "CHABI_OPAQUE_KEY") || strings.Contains(err.Error(), v) {
			t.Errorf("%s: got error %v", name, err)
		}
	}
}

func TestSocialKey(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i*5 + 3)
	}
	if c, err := load(env(nil)); err != nil || c.SocialKey != nil {
		t.Fatalf("unset: key %v, error %v", c.SocialKey, err)
	}
	for name, enc := range map[string]string{
		"std":          base64.StdEncoding.EncodeToString(raw),
		"url":          base64.URLEncoding.EncodeToString(raw),
		"std unpadded": base64.RawStdEncoding.EncodeToString(raw),
		"url unpadded": base64.RawURLEncoding.EncodeToString(raw),
	} {
		c, err := load(env(map[string]string{"CHABI_SOCIAL_KEY": enc}))
		if err != nil || len(c.SocialKey) < 32 || !bytes.HasPrefix(c.SocialKey, raw) {
			t.Errorf("%s: key %x, error %v", name, c.SocialKey, err)
		}
	}
	short := base64.StdEncoding.EncodeToString(raw[:31])
	for name, v := range map[string]string{"31 bytes": short, "bad base64": "not*base64*but-long-enough-to-look-like-a-key!!"} {
		_, err := load(env(map[string]string{"CHABI_SOCIAL_KEY": v}))
		if err == nil || !strings.Contains(err.Error(), "CHABI_SOCIAL_KEY") || strings.Contains(err.Error(), v) {
			t.Errorf("%s: got error %v", name, err)
		}
	}
}

// A shared sign-in lasts 8 hours, or 1 hour without use, unless changed. The
// idle limit cannot be longer than the total.
func TestSSOLifetimes(t *testing.T) {
	c, err := load(env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if c.SSOTTL != 8*time.Hour || c.SSOIdleTTL != time.Hour {
		t.Fatalf("SSO defaults: total %v, idle %v", c.SSOTTL, c.SSOIdleTTL)
	}
	c, err = load(env(map[string]string{"CHABI_SSO_TTL": "12h", "CHABI_SSO_IDLE_TTL": "12h"}))
	if err != nil || c.SSOTTL != 12*time.Hour || c.SSOIdleTTL != 12*time.Hour {
		t.Fatalf("SSO overrides: %v, %+v", err, c)
	}
	for _, vars := range []map[string]string{
		{"CHABI_SSO_TTL": "2h", "CHABI_SSO_IDLE_TTL": "3h"},
		{"CHABI_SSO_TTL": "30m"}, // the default idle limit, 1h, is longer
		{"CHABI_SSO_IDLE_TTL": "0s"},
		{"CHABI_SSO_IDLE_TTL": "-1m"},
		{"CHABI_SSO_IDLE_TTL": "later"},
	} {
		if _, err := load(env(vars)); err == nil || !strings.Contains(err.Error(), "CHABI_SSO_IDLE_TTL") {
			t.Errorf("%v: got error %v, want one mentioning CHABI_SSO_IDLE_TTL", vars, err)
		}
	}
	for _, v := range []string{"0s", "30s", "-8h", "721h", "soon"} {
		vars := map[string]string{"CHABI_SSO_TTL": v, "CHABI_SSO_IDLE_TTL": "1m"}
		if _, err := load(env(vars)); err == nil || !strings.Contains(err.Error(), "CHABI_SSO_TTL must") {
			t.Errorf("CHABI_SSO_TTL=%s: got error %v", v, err)
		}
	}
}

func TestLegacyTutorialSunset(t *testing.T) {
	base := map[string]string{"CHABI_LEGACY_TUTORIAL_API": "true", "CHABI_LEGACY_TUTORIAL_CLIENT_ID": "app_x"}
	c, err := load(env(base))
	if err != nil || !c.LegacyTutorialSunset.IsZero() {
		t.Fatalf("unset: %v %v", c.LegacyTutorialSunset, err)
	}
	for v, want := range map[string]time.Time{
		"2027-06-30":                time.Date(2027, 6, 30, 0, 0, 0, 0, time.UTC),
		"2027-06-30T12:00:00+02:00": time.Date(2027, 6, 30, 10, 0, 0, 0, time.UTC),
	} {
		base["CHABI_LEGACY_TUTORIAL_SUNSET"] = v
		c, err := load(env(base))
		if err != nil || !c.LegacyTutorialSunset.Equal(want) {
			t.Fatalf("%s: %v %v", v, c.LegacyTutorialSunset, err)
		}
	}
	base["CHABI_LEGACY_TUTORIAL_SUNSET"] = "next summer"
	if _, err := load(env(base)); err == nil || !strings.Contains(err.Error(), "CHABI_LEGACY_TUTORIAL_SUNSET") {
		t.Fatalf("bad date accepted: %v", err)
	}
}

func TestConfigPasskeysDefaultsOff(t *testing.T) {
	c, err := load(env(nil))
	if err != nil || c.Passkeys {
		t.Fatalf("unset: %v, %v", c.Passkeys, err)
	}
	c, err = load(env(map[string]string{"CHABI_PASSKEYS": "true"}))
	if err != nil || !c.Passkeys {
		t.Fatalf("true: %v, %v", c.Passkeys, err)
	}
}

func TestWebhookKey(t *testing.T) {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(i*7 + 1)
	}
	c, err := load(env(nil))
	if err != nil || c.WebhookKey != nil || !c.WebhookWorker {
		t.Fatalf("unset: key %v, worker %v, error %v", c.WebhookKey, c.WebhookWorker, err)
	}
	c, err = load(env(map[string]string{
		"CHABI_WEBHOOK_KEY": base64.StdEncoding.EncodeToString(raw), "CHABI_WEBHOOK_WORKER": "false"}))
	if err != nil || !bytes.Equal(c.WebhookKey, raw) || c.WebhookWorker {
		t.Fatalf("set: key %x, worker %v, error %v", c.WebhookKey, c.WebhookWorker, err)
	}
	short := base64.StdEncoding.EncodeToString(raw[:31])
	for name, v := range map[string]string{"31 bytes": short, "bad base64": "not*base64*but-long-enough-to-look-like-a-key!!"} {
		_, err := load(env(map[string]string{"CHABI_WEBHOOK_KEY": v}))
		if err == nil || !strings.Contains(err.Error(), "CHABI_WEBHOOK_KEY") || strings.Contains(err.Error(), v) {
			t.Errorf("%s: got error %v", name, err)
		}
	}
}

func TestConfigSocialOIDCDefaultsOff(t *testing.T) {
	c, err := load(env(nil))
	if err != nil || c.SocialOIDC {
		t.Fatalf("unset: %v, %v", c.SocialOIDC, err)
	}
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	c, err = load(env(map[string]string{"CHABI_SOCIAL_OIDC": "true", "CHABI_SOCIAL_KEY": key}))
	if err != nil || !c.SocialOIDC {
		t.Fatalf("true: %+v, %v", c, err)
	}
}

func TestConfigSocialOIDCNeedsTheKey(t *testing.T) {
	_, err := load(env(map[string]string{"CHABI_SOCIAL_OIDC": "true"}))
	if err == nil || err.Error() != "CHABI_SOCIAL_OIDC needs CHABI_SOCIAL_KEY" {
		t.Fatalf("got %v", err)
	}
}

func TestMemoryCacheTTL(t *testing.T) {
	c, err := load(env(nil))
	if err != nil || c.MemoryCacheTTL != 0 {
		t.Fatalf("unset: %v, %v", c, err)
	}
	for value, want := range map[string]time.Duration{"0": 0, "0s": 0, "1s": time.Second, "1m": time.Minute} {
		c, err = load(env(map[string]string{"CHABI_MEMORY_CACHE_TTL": value}))
		if err != nil || c.MemoryCacheTTL != want {
			t.Errorf("%s: %v", value, err)
		}
	}
	redis := func(extra map[string]string) map[string]string {
		vars := map[string]string{"CHABI_REDIS_URL": "redis://redis:6379/0", "CHABI_REDIS_SECRET": strings.Repeat("s", 32), "CHABI_MEMORY_CACHE_TTL": "10s"}
		for k, v := range extra {
			vars[k] = v
		}
		return vars
	}
	// Redis that only shares the rate limit may run beside the memory cache.
	if c, err = load(env(redis(map[string]string{"CHABI_CACHE_MODE": "off"}))); err != nil || c.MemoryCacheTTL != 10*time.Second || !c.RateLimitShared {
		t.Errorf("with Redis and no Redis cache: %v", err)
	}
	for name, vars := range map[string]map[string]string{
		"too short":           {"CHABI_MEMORY_CACHE_TTL": "999ms"},
		"too long":            {"CHABI_MEMORY_CACHE_TTL": "61s"},
		"negative":            {"CHABI_MEMORY_CACHE_TTL": "-1s"},
		"not a duration":      {"CHABI_MEMORY_CACHE_TTL": "30"},
		"memory store":        {"CHABI_MEMORY_CACHE_TTL": "10s", "CHABI_DB_DRIVER": "memory"},
		"Redis default mode":  redis(nil),
		"Redis write-through": redis(map[string]string{"CHABI_CACHE_MODE": "write-through"}),
		"Redis cache-aside":   redis(map[string]string{"CHABI_CACHE_MODE": "cache-aside"}),
	} {
		if _, err := load(env(vars)); err == nil || !strings.Contains(err.Error(), "CHABI_MEMORY_CACHE_TTL") {
			t.Errorf("%s: got %v, want an error about CHABI_MEMORY_CACHE_TTL", name, err)
		}
	}
}
