// Package social talks to external identity providers (Google through OpenID
// Connect, GitHub through OAuth 2.0) for social login. It uses only the
// standard library and this repository's jwt package.
//
// Everything a provider sends is untrusted. The package refuses anything it
// cannot check, and reports a refusal as a *Failure whose Reason is a short
// fixed token: it never contains a response body, code, token or secret.
package social

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/rabbicse/chabi/src/jwt"
)

// Supported providers.
const (
	Google = "google"
	GitHub = "github"
)

// Supported reports whether provider is one of the supported providers.
func Supported(provider string) bool { return provider == Google || provider == GitHub }

// Endpoints are the provider URLs. Only code linked into a binary can change
// them (tests do, through the socialtest fake); no configuration does.
type Endpoints struct {
	GoogleAuth, GoogleToken, GoogleJWKS               string
	GitHubAuth, GitHubToken, GitHubUser, GitHubEmails string
}

// Production holds the providers' real URLs.
var Production = Endpoints{
	GoogleAuth:   "https://accounts.google.com/o/oauth2/v2/auth",
	GoogleToken:  "https://oauth2.googleapis.com/token",
	GoogleJWKS:   "https://www.googleapis.com/oauth2/v3/certs",
	GitHubAuth:   "https://github.com/login/oauth/authorize",
	GitHubToken:  "https://github.com/login/oauth/access_token",
	GitHubUser:   "https://api.github.com/user",
	GitHubEmails: "https://api.github.com/user/emails",
}

// Settings are one tenant's credentials for one provider.
type Settings struct {
	ClientID, ClientSecret string
	// AllowedDomains limits Google accounts to these hosted domains ("hd").
	// Empty allows any account.
	AllowedDomains []string
}

// Identity is who the provider says signed in. EmailVerified reports whether
// the provider says it checked Email: always true for Google and GitHub, which
// are refused otherwise. Name may be empty. The service normalizes the email.
type Identity struct {
	Subject, Email, Name string
	EmailVerified        bool
}

// Failure is a provider-side problem. Reason is safe to log and audit.
type Failure struct{ Reason string }

func (f *Failure) Error() string { return "social: " + f.Reason }

func fail(reason string) *Failure { return &Failure{Reason: reason} }

const (
	maxBody = 1 << 20
	// Time rules for Google's JWKS, see jwks.go.
	jwksMinRefetch = time.Minute
	jwksMaxAge     = time.Hour
)

// Client calls the providers. It is safe for concurrent use.
type Client struct {
	endpoints Endpoints
	http      *http.Client
	guarded   *http.Client // for tenant-named URLs, see egress.go
	egress    Egress

	mu          sync.Mutex // guards the JWKS cache
	keys        jwt.KeyFunc
	fetchedAt   time.Time // when keys were fetched
	gen         int       // counts successful fetches
	attempted   bool
	lastAttempt time.Time // last fetch, successful or not
	lastFail    string    // reason of the last attempt, "" if it succeeded

	issuersMu sync.Mutex // guards the map and part of each entry; see oidc.go
	issuers   map[string]*issuerEntry
}

// New returns a client with its own http.Client: the given timeout and no
// redirects followed. For tenant-named URLs it is strict.
func New(e Endpoints, timeout time.Duration) *Client {
	return NewWithEgress(e, timeout, Egress{})
}

// NewWithEgress is New with the rules for tenant-named URLs relaxed by g. It is
// for tests.
func NewWithEgress(e Endpoints, timeout time.Duration, g Egress) *Client {
	c := &Client{
		endpoints: e,
		http:      &http.Client{Timeout: timeout, CheckRedirect: noRedirect},
		egress:    g,
	}
	c.guarded = c.newGuarded(timeout)
	return c
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// Default is a client for the real providers with a 10 second timeout.
func Default() *Client { return New(Production, 10*time.Second) }

// AuthorizationURL is where to send the user's browser for provider. nonce is
// used by Google only.
func (c *Client) AuthorizationURL(provider string, s Settings, redirectURI, state, codeChallenge, nonce string) (string, error) {
	q := url.Values{
		"client_id":             {s.ClientID},
		"redirect_uri":          {redirectURI},
		"state":                 {state},
		"code_challenge":        {codeChallenge},
		"code_challenge_method": {"S256"},
	}
	var base string
	switch provider {
	case Google:
		base = c.endpoints.GoogleAuth
		q.Set("response_type", "code")
		q.Set("scope", "openid email profile")
		q.Set("nonce", nonce)
	case GitHub:
		base = c.endpoints.GitHubAuth
		q.Set("scope", "read:user user:email")
	default:
		return "", errors.New("social: unknown provider")
	}
	return base + "?" + q.Encode(), nil
}

// Exchange redeems the authorization code and returns the verified identity.
// now drives every time rule, so tests can move it. Any provider-side problem
// is a *Failure.
func (c *Client) Exchange(ctx context.Context, provider string, s Settings, code, redirectURI, verifier, nonce string, now time.Time) (*Identity, error) {
	// An empty client ID would switch the audience check off.
	if s.ClientID == "" || s.ClientSecret == "" {
		return nil, fail("client_not_configured")
	}
	switch provider {
	case Google:
		return c.exchangeGoogle(ctx, s, code, redirectURI, verifier, nonce, now)
	case GitHub:
		return c.exchangeGitHub(ctx, s, code, redirectURI, verifier)
	}
	return nil, fail("unknown_provider")
}

// do is doWith for the built-in providers, whose URLs no tenant names.
func (c *Client) do(ctx context.Context, method, endpoint string, form url.Values, header map[string]string) ([]byte, *Failure) {
	return c.doWith(c.http, ctx, method, endpoint, form, header)
}

// doWith sends the request and returns the body of a 2xx answer. It never puts
// anything the provider sent into the Failure.
func (c *Client) doWith(hc *http.Client, ctx context.Context, method, endpoint string, form url.Values, header map[string]string) ([]byte, *Failure) {
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, fail("provider_request")
	}
	req.Header.Set("User-Agent", "chabi")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		if errors.Is(err, errAddressBlocked) {
			return nil, fail(ReasonAddressBlocked)
		}
		var ne net.Error
		if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
			return nil, fail("provider_timeout")
		}
		return nil, fail("provider_unreachable")
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, fail("provider_redirect")
	}
	// This also refuses 101, whose body is the raw connection: no timeout
	// interrupts reading it, so nothing may read it before this.
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, fail("provider_status")
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, fail("provider_timeout")
		}
		return nil, fail("provider_unreachable")
	}
	if len(b) > maxBody {
		return nil, fail("provider_body_too_large")
	}
	return b, nil
}
