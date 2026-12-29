package main

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Config is CONTRACT.md section 2.2. Every value is checked at start; an
// error names the setting, never its value.
type Config struct {
	ChabiURL          string // CHABI_URL, no trailing slash
	Issuer            string // CHABI_ISSUER, compared exactly with iss
	Alg               string // CHABI_ACCESS_TOKEN_ALG: the one accepted JWT algorithm
	ClientID          string // CHABI_CLIENT_ID
	ClientSecret      string // CHABI_CLIENT_SECRET: server side only, never logged
	Transport         string // CHABI_TRANSPORT: rest, graphql or grpc
	GRPCTarget        string // CHABI_GRPC_TARGET
	Audiences         []string
	AppOrigin         string // APP_ORIGIN: scheme://host[:port]
	SessionSecret     string // SESSION_SECRET: key material, never logged
	CookieName        string // SESSION_COOKIE, before any __Host- prefix
	RefreshLeeway     time.Duration
	ListenAddr        string
	WebDist           string
	TrustProxyHeaders bool
}

// This stack's identity and defaults (CONTRACT.md section 2.1).
const (
	stackID        = "angular-go"
	defaultOrigin  = "http://localhost:3005"
	defaultListen  = "127.0.0.1:3005"
	defaultCookie  = "chabi-angular-go"
	defaultWebDist = "../web/dist"
)

// Secure reports whether the browser origin is https: secure cookies with
// the __Host- prefix, HSTS and upgrade-insecure-requests.
func (c Config) Secure() bool { return strings.HasPrefix(c.AppOrigin, "https://") }

// String shows the settings without the two secrets, for the start-up log.
func (c Config) String() string {
	return fmt.Sprintf("CHABI_URL=%s CHABI_ISSUER=%s CHABI_ACCESS_TOKEN_ALG=%s CHABI_CLIENT_ID=%s CHABI_TRANSPORT=%s "+
		"CHABI_GRPC_TARGET=%s API_AUDIENCES=%s APP_ORIGIN=%s SESSION_COOKIE=%s SESSION_REFRESH_LEEWAY_SECONDS=%d "+
		"LISTEN_ADDR=%s WEB_DIST=%s TRUST_PROXY_HEADERS=%t",
		c.ChabiURL, c.Issuer, c.Alg, c.ClientID, c.Transport, c.GRPCTarget, strings.Join(c.Audiences, ","),
		c.AppOrigin, c.CookieName, int(c.RefreshLeeway/time.Second), c.ListenAddr, c.WebDist, c.TrustProxyHeaders)
}

var cookieNameRE = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

// loadConfig reads the settings through getenv (os.Getenv in main). An empty
// value counts as unset.
func loadConfig(getenv func(string) string) (Config, error) {
	get := func(key, fallback string) string {
		if v := getenv(key); v != "" {
			return v
		}
		return fallback
	}
	var errs []error
	bad := func(key, why string) { errs = append(errs, fmt.Errorf("%s %s", key, why)) }

	c := Config{
		ChabiURL:   strings.TrimRight(get("CHABI_URL", "http://localhost:8080"), "/"),
		Alg:        get("CHABI_ACCESS_TOKEN_ALG", "RS512"),
		ClientID:   getenv("CHABI_CLIENT_ID"),
		Transport:  get("CHABI_TRANSPORT", "rest"),
		GRPCTarget: get("CHABI_GRPC_TARGET", "127.0.0.1:9090"),
		AppOrigin:  get("APP_ORIGIN", defaultOrigin),
		CookieName: get("SESSION_COOKIE", defaultCookie),
		ListenAddr: get("LISTEN_ADDR", defaultListen),
		WebDist:    get("WEB_DIST", defaultWebDist),
	}
	c.ClientSecret = getenv("CHABI_CLIENT_SECRET")
	c.SessionSecret = getenv("SESSION_SECRET")
	c.Issuer = strings.TrimRight(get("CHABI_ISSUER", c.ChabiURL), "/")

	if u, err := url.Parse(c.ChabiURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		bad("CHABI_URL", "must be an http or https URL")
	}
	switch c.Alg {
	case "RS256", "RS384", "RS512":
	default:
		bad("CHABI_ACCESS_TOKEN_ALG", "must be RS256, RS384 or RS512")
	}
	if c.ClientID == "" {
		bad("CHABI_CLIENT_ID", "is required")
	}
	if c.ClientSecret == "" {
		bad("CHABI_CLIENT_SECRET", "is required")
	}
	switch c.Transport {
	case "rest", "graphql", "grpc":
	default:
		bad("CHABI_TRANSPORT", "must be rest, graphql or grpc")
	}
	if _, _, err := net.SplitHostPort(c.GRPCTarget); err != nil {
		bad("CHABI_GRPC_TARGET", "must be host:port")
	}

	// API_AUDIENCES: whose access tokens /api accepts. Never everyone.
	for _, a := range strings.Split(get("API_AUDIENCES", c.ClientID), ",") {
		if a = strings.TrimSpace(a); a != "" {
			c.Audiences = append(c.Audiences, a)
		}
	}
	for _, a := range c.Audiences {
		if a == "*" {
			bad("API_AUDIENCES", "must list client IDs, not *")
		}
	}
	if len(c.Audiences) == 0 && c.ClientID != "" {
		bad("API_AUDIENCES", "must list at least one client ID")
	}

	// APP_ORIGIN is compared byte for byte with the Origin header, so it must
	// be exactly scheme://host[:port].
	if u, err := url.Parse(c.AppOrigin); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.Scheme+"://"+u.Host != c.AppOrigin {
		bad("APP_ORIGIN", "must be scheme://host[:port] with no path, query or fragment")
	}
	if len(c.SessionSecret) < 32 {
		bad("SESSION_SECRET", "must be at least 32 bytes")
	}
	if !cookieNameRE.MatchString(c.CookieName) {
		bad("SESSION_COOKIE", "must be 1 to 40 characters from a-z, 0-9 and -")
	}
	leeway, err := strconv.Atoi(get("SESSION_REFRESH_LEEWAY_SECONDS", "30"))
	if err != nil || leeway < 0 || leeway > 3600 {
		bad("SESSION_REFRESH_LEEWAY_SECONDS", "must be an integer from 0 to 3600")
	}
	c.RefreshLeeway = time.Duration(leeway) * time.Second
	if _, _, err := net.SplitHostPort(c.ListenAddr); err != nil {
		bad("LISTEN_ADDR", "must be host:port")
	}
	switch get("TRUST_PROXY_HEADERS", "false") {
	case "true":
		c.TrustProxyHeaders = true
	case "false":
	default:
		bad("TRUST_PROXY_HEADERS", "must be true or false")
	}
	return c, errors.Join(errs...)
}

// loadDotEnv reads KEY=VALUE lines from path into the environment. Blank
// lines and lines starting with # are skipped, an optional "export " prefix is
// allowed, and a value may be wrapped in single or double quotes. Variables
// that are already set are left alone, so the real environment always wins. A
// missing file is not an error.
func loadDotEnv(path string) error {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		key, value, ok := strings.Cut(line, "=")
		key = strings.TrimSpace(key)
		if !ok || key == "" {
			continue
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		if _, set := os.LookupEnv(key); !set {
			os.Setenv(key, value)
		}
	}
	return sc.Err()
}
