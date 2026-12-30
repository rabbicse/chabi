// Package config loads Chabi's configuration from environment variables.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/rabbicse/chabi/src/jwt"
)

type Config struct {
	HTTPAddr          string
	Issuer            string
	DBDriver          string
	DBDSN             string
	DBMaxOpenConns    int
	DBMaxIdleConns    int
	DBConnMaxLifetime time.Duration
	DBPgBouncer       bool
	AutoMigrate       bool

	// RedisURL turns on the shared server. RedisSecret encrypts what Chabi
	// stores there, and every instance must use the same one.
	RedisURL    string
	RedisSecret string
	// CacheMode is off, cache-aside or write-through.
	CacheMode string
	CacheTTL  time.Duration
	// MemoryCacheTTL turns on the cache in this instance's memory and limits
	// how long a copy is used. Zero means off.
	MemoryCacheTTL time.Duration
	// RateLimitShared applies the rate limit across all instances.
	RateLimitShared bool

	KeysDir           string
	KeysEncryptionKey string
	// MFAKey protects MFA data. Empty means nobody can set up MFA.
	MFAKey string
	// OPAQUEKey is the decoded CHABI_OPAQUE_KEY (at least 32 bytes). Nil means
	// OPAQUE sign-in is off.
	OPAQUEKey []byte
	// Passkeys is CHABI_PASSKEYS: it turns on passwordless sign-in with
	// passkeys. It needs the WebAuthn verifier. Off by default.
	Passkeys bool
	// SocialKey is the decoded CHABI_SOCIAL_KEY (at least 32 bytes). Nil means
	// social sign-in is off.
	SocialKey []byte
	// SocialOIDC is CHABI_SOCIAL_OIDC: it lets tenants name their own OpenID
	// Connect providers, whose URLs the server then fetches. It needs
	// SocialKey. Off by default.
	SocialOIDC bool
	// WebhookKey is the decoded CHABI_WEBHOOK_KEY (at least 32 bytes). Nil
	// means webhooks are off. WebhookWorker is CHABI_WEBHOOK_WORKER: false
	// lets an instance serve the API without delivering.
	WebhookKey    []byte
	WebhookWorker bool
	RSABits       int
	AdminKey      string

	// AccessTokenAlg and IDTokenAlg sign access tokens and OpenID Connect ID
	// tokens. OpenID Connect requires RS256 for ID tokens, so it is their default.
	AccessTokenAlg jwt.Algorithm
	IDTokenAlg     jwt.Algorithm

	AccessTokenTTL           time.Duration
	RefreshTokenTTL          time.Duration
	PasswordMinLength        int
	PBKDF2Iterations         int
	MaxFailedLogins          int
	LockoutDuration          time.Duration
	RequireEmailVerification bool
	EmailVerificationURL     string
	PasswordResetURL         string
	InvitationURL            string

	// SSOTTL is how long a shared sign-in lasts after the user signed in.
	// Using it never extends that. SSOIdleTTL ends it sooner if it is not
	// used, and cannot be longer than SSOTTL.
	SSOTTL     time.Duration
	SSOIdleTTL time.Duration

	// LegacyTutorialClientID enables the tutorial-compatibility API when set.
	LegacyTutorialAPI      bool
	LegacyTutorialClientID string
	// LegacyTutorialSunset is the date the compatibility API is planned to go
	// away, sent in its Sunset header. Zero sends none.
	LegacyTutorialSunset time.Time

	RateLimitPerMinute int
	RateLimitBurst     int
	TrustProxyHeaders  bool
	CORSAllowedOrigins []string

	Mailer       string
	SMTPHost     string
	SMTPPort     string
	SMTPUsername string
	SMTPPassword string
	SMTPFrom     string

	// GraphQLEnabled serves the GraphQL API at POST /graphql on the HTTP
	// listener, in binaries that link the GraphQL transport.
	GraphQLEnabled bool
	// GraphQLIntrospection lets clients query the schema itself.
	GraphQLIntrospection bool
	// GRPCAddr is the listen address of the gRPC API, in binaries that link
	// the gRPC transport. Empty disables it.
	GRPCAddr       string
	GRPCReflection bool

	LogLevel        string
	LogFormat       string
	MetricsEnabled  bool
	ReadTimeout     time.Duration
	WriteTimeout    time.Duration
	IdleTimeout     time.Duration
	ShutdownTimeout time.Duration

	// LegacyEnv lists the KEYORA_* variables that were read because their
	// CHABI_* name was not set (the product was called Keyora before 0.3.0).
	// The server logs them so operators can rename them.
	LegacyEnv []string
	// LegacyDBFile is set when the SQLite DSN named chabi.db, that file did
	// not exist, and a keyora.db from before the rename was used instead.
	LegacyDBFile string
}

// MaxSSOTTL is the longest a shared sign-in can last.
const MaxSSOTTL = 30 * 24 * time.Hour

// legacyEnvPrefix is the variable prefix used before the rename to Chabi.
const legacyEnvPrefix = "KEYORA_"

// fileExists reports whether path names an existing file. A variable so
// tests can replace it.
var fileExists = func(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

// Load reads configuration from the environment and validates it.
func Load() (*Config, error) { return load(os.Getenv) }

// LoadFrom is Load with get in place of the environment, for a caller that
// cannot change the environment, such as tests that run in parallel.
func LoadFrom(get func(string) string) (*Config, error) { return load(get) }

func load(get func(string) string) (*Config, error) {
	l := &loader{get: get}
	c := &Config{
		HTTPAddr:          l.str("CHABI_HTTP_ADDR", ":8080"),
		Issuer:            strings.TrimRight(l.str("CHABI_ISSUER", "http://localhost:8080"), "/"),
		DBDriver:          l.str("CHABI_DB_DRIVER", "sqlite"),
		DBDSN:             l.str("CHABI_DB_DSN", ""),
		DBMaxOpenConns:    l.int("CHABI_DB_MAX_OPEN_CONNS", 20),
		DBMaxIdleConns:    l.int("CHABI_DB_MAX_IDLE_CONNS", 5),
		DBConnMaxLifetime: l.dur("CHABI_DB_CONN_MAX_LIFETIME", 30*time.Minute),
		DBPgBouncer:       l.bool("CHABI_DB_PGBOUNCER", false),
		AutoMigrate:       l.bool("CHABI_AUTO_MIGRATE", true),
		RedisURL:          l.str("CHABI_REDIS_URL", ""),
		RedisSecret:       l.str("CHABI_REDIS_SECRET", ""),
		CacheTTL:          l.dur("CHABI_CACHE_TTL", 30*time.Second),
		MemoryCacheTTL:    l.dur("CHABI_MEMORY_CACHE_TTL", 0),
		KeysDir:           l.str("CHABI_KEYS_DIR", "./data/keys"),
		KeysEncryptionKey: l.str("CHABI_KEYS_ENCRYPTION_KEY", ""),
		MFAKey:            l.str("CHABI_MFA_KEY", ""),
		RSABits:           l.int("CHABI_RSA_BITS", 3072),
		AdminKey:          l.str("CHABI_ADMIN_KEY", ""),

		AccessTokenAlg: jwt.Algorithm(strings.ToUpper(l.str("CHABI_ACCESS_TOKEN_ALG", string(jwt.DefaultAlgorithm)))),
		IDTokenAlg:     jwt.Algorithm(strings.ToUpper(l.str("CHABI_ID_TOKEN_ALG", string(jwt.RS256)))),

		AccessTokenTTL:           l.dur("CHABI_ACCESS_TOKEN_TTL", 15*time.Minute),
		RefreshTokenTTL:          l.dur("CHABI_REFRESH_TOKEN_TTL", 30*24*time.Hour),
		PasswordMinLength:        l.int("CHABI_PASSWORD_MIN_LENGTH", 8),
		PBKDF2Iterations:         l.int("CHABI_PBKDF2_ITERATIONS", 600_000),
		MaxFailedLogins:          l.int("CHABI_MAX_FAILED_LOGINS", 5),
		LockoutDuration:          l.dur("CHABI_LOCKOUT_DURATION", 15*time.Minute),
		RequireEmailVerification: l.bool("CHABI_REQUIRE_EMAIL_VERIFICATION", false),
		EmailVerificationURL:     l.str("CHABI_EMAIL_VERIFICATION_URL", ""),
		PasswordResetURL:         l.str("CHABI_PASSWORD_RESET_URL", ""),
		InvitationURL:            l.str("CHABI_INVITATION_URL", ""),
		SSOTTL:                   l.dur("CHABI_SSO_TTL", 8*time.Hour),
		SSOIdleTTL:               l.dur("CHABI_SSO_IDLE_TTL", time.Hour),

		LegacyTutorialAPI:      l.bool("CHABI_LEGACY_TUTORIAL_API", false),
		LegacyTutorialClientID: l.str("CHABI_LEGACY_TUTORIAL_CLIENT_ID", ""),
		LegacyTutorialSunset:   l.date("CHABI_LEGACY_TUTORIAL_SUNSET"),

		RateLimitPerMinute: l.int("CHABI_RATE_LIMIT_PER_MINUTE", 60),
		RateLimitBurst:     l.int("CHABI_RATE_LIMIT_BURST", 20),
		TrustProxyHeaders:  l.bool("CHABI_TRUST_PROXY_HEADERS", false),
		CORSAllowedOrigins: l.list("CHABI_CORS_ALLOWED_ORIGINS"),

		Mailer:       l.str("CHABI_MAILER", "log"),
		SMTPHost:     l.str("CHABI_SMTP_HOST", ""),
		SMTPPort:     l.str("CHABI_SMTP_PORT", "587"),
		SMTPUsername: l.str("CHABI_SMTP_USERNAME", ""),
		SMTPPassword: l.str("CHABI_SMTP_PASSWORD", ""),
		SMTPFrom:     l.str("CHABI_SMTP_FROM", ""),

		GraphQLEnabled:       l.bool("CHABI_GRAPHQL_ENABLED", true),
		GraphQLIntrospection: l.bool("CHABI_GRAPHQL_INTROSPECTION", true),
		GRPCAddr:             l.str("CHABI_GRPC_ADDR", ""),
		GRPCReflection:       l.bool("CHABI_GRPC_REFLECTION", true),

		LogLevel:        l.str("CHABI_LOG_LEVEL", "info"),
		LogFormat:       l.str("CHABI_LOG_FORMAT", "json"),
		MetricsEnabled:  l.bool("CHABI_METRICS_ENABLED", true),
		ReadTimeout:     l.dur("CHABI_HTTP_READ_TIMEOUT", 15*time.Second),
		WriteTimeout:    l.dur("CHABI_HTTP_WRITE_TIMEOUT", 30*time.Second),
		IdleTimeout:     l.dur("CHABI_HTTP_IDLE_TIMEOUT", 120*time.Second),
		ShutdownTimeout: l.dur("CHABI_SHUTDOWN_TIMEOUT", 20*time.Second),
	}
	cacheMode := "off"
	if c.RedisURL != "" && c.DBDriver != "memory" {
		cacheMode = "cache-aside"
	}
	c.CacheMode = l.str("CHABI_CACHE_MODE", cacheMode)
	c.RateLimitShared = l.bool("CHABI_RATE_LIMIT_SHARED", c.RedisURL != "")
	if c.DBDSN == "" && c.DBDriver == "sqlite" {
		c.DBDSN = "file:./data/chabi.db"
	}
	if c.DBDriver == "sqlite" {
		if dsn, old, ok := legacySQLite(c.DBDSN); ok {
			c.DBDSN, c.LegacyDBFile = dsn, old
		}
	}
	c.OPAQUEKey = l.opaqueKey("CHABI_OPAQUE_KEY")
	c.SocialKey = l.opaqueKey("CHABI_SOCIAL_KEY")
	c.WebhookKey = l.opaqueKey("CHABI_WEBHOOK_KEY")
	c.WebhookWorker = l.bool("CHABI_WEBHOOK_WORKER", true)
	c.Passkeys = l.bool("CHABI_PASSKEYS", false)
	c.SocialOIDC = l.bool("CHABI_SOCIAL_OIDC", false)
	c.LegacyEnv = l.legacy
	l.errs = append(l.errs, c.validate()...)
	if len(l.errs) > 0 {
		return nil, errors.Join(l.errs...)
	}
	return c, nil
}

func (c *Config) validate() []error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if u, err := url.Parse(c.Issuer); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		bad("CHABI_ISSUER must be an absolute http(s) URL")
	}
	switch c.DBDriver {
	case "memory", "sqlite":
	case "postgres", "mysql":
		if c.DBDSN == "" {
			bad("CHABI_DB_DSN is required when CHABI_DB_DRIVER=%s", c.DBDriver)
		}
	case "mongodb":
		// The DSN may contain a password, so never include it in a message.
		if !strings.HasPrefix(c.DBDSN, "mongodb://") && !strings.HasPrefix(c.DBDSN, "mongodb+srv://") {
			bad("CHABI_DB_DSN must start with mongodb:// or mongodb+srv:// when CHABI_DB_DRIVER=mongodb")
		}
	default:
		bad("CHABI_DB_DRIVER must be one of memory, sqlite, postgres, mysql, mongodb")
	}
	if c.RedisURL != "" {
		// The URL may contain a password, so never include it or url.Parse's
		// error in a message.
		if u, err := url.Parse(c.RedisURL); err != nil || (u.Scheme != "redis" && u.Scheme != "rediss") || u.Hostname() == "" {
			bad("CHABI_REDIS_URL must look like redis://host:6379/0, or rediss:// for TLS")
		}
		if len(c.RedisSecret) < 32 {
			bad("CHABI_REDIS_SECRET must be at least 32 characters when CHABI_REDIS_URL is set")
		}
	} else if c.CacheMode != "off" || c.RateLimitShared {
		bad("CHABI_CACHE_MODE and CHABI_RATE_LIMIT_SHARED need CHABI_REDIS_URL")
	}
	switch c.CacheMode {
	case "off":
	case "cache-aside", "write-through":
		if c.DBDriver == "memory" {
			bad("CHABI_CACHE_MODE must be off when CHABI_DB_DRIVER=memory")
		}
	default:
		bad("CHABI_CACHE_MODE must be off, cache-aside or write-through")
	}
	if c.CacheTTL < time.Second || c.CacheTTL > 5*time.Minute {
		bad("CHABI_CACHE_TTL must be between 1s and 5m")
	}
	if c.MemoryCacheTTL != 0 {
		if c.MemoryCacheTTL < time.Second || c.MemoryCacheTTL > time.Minute {
			bad("CHABI_MEMORY_CACHE_TTL must be 0 (off) or between 1s and 1m")
		}
		if c.CacheMode != "off" {
			bad("CHABI_MEMORY_CACHE_TTL needs CHABI_CACHE_MODE=off: use one cache at a time")
		}
		if c.DBDriver == "memory" {
			bad("CHABI_MEMORY_CACHE_TTL must be off when CHABI_DB_DRIVER=memory")
		}
	}
	if c.AdminKey != "" && len(c.AdminKey) < 32 {
		bad("CHABI_ADMIN_KEY must be at least 32 characters")
	}
	if c.KeysEncryptionKey != "" && len(c.KeysEncryptionKey) < 32 {
		bad("CHABI_KEYS_ENCRYPTION_KEY must be at least 32 characters")
	}
	if c.MFAKey != "" && len(c.MFAKey) < 32 {
		bad("CHABI_MFA_KEY must be at least 32 characters")
	}
	if c.SocialOIDC && len(c.SocialKey) == 0 {
		bad("CHABI_SOCIAL_OIDC needs CHABI_SOCIAL_KEY")
	}
	if c.RSABits < 2048 {
		bad("CHABI_RSA_BITS must be at least 2048")
	}
	if !c.AccessTokenAlg.Supported() {
		bad("CHABI_ACCESS_TOKEN_ALG must be one of RS256, RS384, RS512")
	}
	if !c.IDTokenAlg.Supported() {
		bad("CHABI_ID_TOKEN_ALG must be one of RS256, RS384, RS512")
	}
	if c.AccessTokenTTL < time.Minute || c.AccessTokenTTL > 24*time.Hour {
		bad("CHABI_ACCESS_TOKEN_TTL must be between 1m and 24h")
	}
	if c.RefreshTokenTTL <= c.AccessTokenTTL {
		bad("CHABI_REFRESH_TOKEN_TTL must be longer than the access token TTL")
	}
	if c.SSOTTL < time.Minute || c.SSOTTL > MaxSSOTTL {
		bad("CHABI_SSO_TTL must be between 1m and %s", MaxSSOTTL)
	}
	if c.SSOIdleTTL < time.Minute || c.SSOIdleTTL > c.SSOTTL {
		bad("CHABI_SSO_IDLE_TTL must be at least 1m and not longer than CHABI_SSO_TTL")
	}
	if c.PasswordMinLength < 8 {
		bad("CHABI_PASSWORD_MIN_LENGTH must be at least 8")
	}
	if c.PBKDF2Iterations < 100_000 {
		bad("CHABI_PBKDF2_ITERATIONS must be at least 100000")
	}
	if c.MaxFailedLogins < 1 {
		bad("CHABI_MAX_FAILED_LOGINS must be at least 1")
	}
	if c.LegacyTutorialAPI && c.LegacyTutorialClientID == "" {
		bad("CHABI_LEGACY_TUTORIAL_CLIENT_ID is required when CHABI_LEGACY_TUTORIAL_API=true")
	}
	switch c.Mailer {
	case "log":
	case "smtp":
		if c.SMTPHost == "" || c.SMTPFrom == "" {
			bad("CHABI_SMTP_HOST and CHABI_SMTP_FROM are required when CHABI_MAILER=smtp")
		}
	default:
		bad("CHABI_MAILER must be log or smtp")
	}
	for _, v := range []string{c.EmailVerificationURL, c.PasswordResetURL} {
		if v != "" && !strings.Contains(v, "{token}") {
			bad("email link templates must contain the {token} placeholder")
		}
	}
	if !validInvitationURL(c.InvitationURL) {
		bad("CHABI_INVITATION_URL must be an absolute URL such as https://app.example.com/invite?token={token}, with {token} after the host, at most {tenant} beside it, and no spaces")
	}
	return errs
}

// validInvitationURL checks the link template of invitation mails. A custom
// scheme is allowed, for app links. An opaque URL is not: it is how
// localhost:3000/invite parses, which lacks its scheme. Mail programs end a link
// at white space, and a host name ignores case, which a token does not.
func validInvitationURL(template string) bool {
	if template == "" {
		return true
	}
	const token = "chi_sample"
	sample := strings.NewReplacer("{token}", token, "{tenant}", "acme").Replace(template)
	u, err := url.Parse(sample)
	if err != nil || !u.IsAbs() || u.Opaque != "" || strings.Contains(u.Host, token) {
		return false
	}
	if (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() == "" {
		return false
	}
	return strings.Contains(template, "{token}") && !strings.ContainsAny(sample, "{}") && !strings.ContainsFunc(sample, unicode.IsSpace)
}

// legacySQLite returns the DSN of a keyora.db that sits where the DSN's
// chabi.db would be, when chabi.db does not exist yet. Upgrading from Keyora
// with the default DSN (or the container image's) then keeps the existing
// database instead of silently starting an empty one.
func legacySQLite(dsn string) (newDSN, oldPath string, ok bool) {
	path, query, _ := strings.Cut(strings.TrimPrefix(dsn, "file:"), "?")
	if filepath.Base(path) != "chabi.db" || fileExists(path) {
		return "", "", false
	}
	old := filepath.Join(filepath.Dir(path), "keyora.db")
	if !fileExists(old) {
		return "", "", false
	}
	newDSN = "file:" + old
	if query != "" {
		newDSN += "?" + query
	}
	return newDSN, old, true
}

type loader struct {
	get    func(string) string
	errs   []error
	legacy []string
}

// lookup returns the value of key, falling back to the KEYORA_ name of a
// CHABI_ variable, and the name the value came from (for error messages).
func (l *loader) lookup(key string) (value, name string) {
	if v := strings.TrimSpace(l.get(key)); v != "" {
		return v, key
	}
	if rest, ok := strings.CutPrefix(key, "CHABI_"); ok {
		old := legacyEnvPrefix + rest
		if v := strings.TrimSpace(l.get(old)); v != "" {
			l.legacy = append(l.legacy, old)
			return v, old
		}
	}
	return "", key
}

func (l *loader) str(key, def string) string {
	if v, _ := l.lookup(key); v != "" {
		return v
	}
	return def
}

// opaqueKey reads a base64 key of at least 32 bytes. Errors name the variable
// and never include its value.
func (l *loader) opaqueKey(key string) []byte {
	v, name := l.lookup(key)
	if v == "" {
		return nil
	}
	b, err := decodeKey(v)
	switch {
	case err != nil:
		l.errs = append(l.errs, fmt.Errorf("%s must be base64 (standard or URL alphabet, padding optional)", name))
	case len(b) < 32:
		l.errs = append(l.errs, fmt.Errorf("%s must decode to at least 32 bytes", name))
	default:
		return b
	}
	return nil
}

func (l *loader) int(key string, def int) int {
	v, name := l.lookup(key)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("%s must be an integer", name))
		return def
	}
	return n
}

func (l *loader) bool(key string, def bool) bool {
	v, name := l.lookup(key)
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("%s must be true or false", name))
		return def
	}
	return b
}

func (l *loader) dur(key string, def time.Duration) time.Duration {
	v, name := l.lookup(key)
	if v == "" {
		return def
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("%s must be a duration such as 15m", name))
		return def
	}
	return d
}

// date reads a calendar date (2027-06-30, midnight UTC) or an RFC 3339 time.
func (l *loader) date(key string) time.Time {
	v, name := l.lookup(key)
	if v == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.DateOnly, v); err == nil {
		return t
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		l.errs = append(l.errs, fmt.Errorf("%s must be a date such as 2027-06-30", name))
		return time.Time{}
	}
	return t.UTC()
}

func (l *loader) list(key string) []string {
	var out []string
	raw, _ := l.lookup(key)
	for _, v := range strings.Split(raw, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// decodeKey decodes base64 in either alphabet, with or without padding.
func decodeKey(v string) ([]byte, error) {
	v = strings.TrimRight(strings.TrimSpace(v), "=")
	if strings.ContainsAny(v, "-_") {
		return base64.RawURLEncoding.DecodeString(v)
	}
	return base64.RawStdEncoding.DecodeString(v)
}
