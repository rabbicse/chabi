// Package guard protects a Go service with Chabi access tokens.
//
// It verifies tokens locally against Chabi's published JWKS (no network
// call per request) and offers net/http middleware plus role and permission
// checks. It uses only the Go standard library.
//
//	g, err := guard.New(guard.Config{
//		Issuer:   "https://id.example.com",
//		Audience: os.Getenv("CHABI_CLIENT_ID"),
//	})
//	mux.Handle("GET /orders", g.Middleware(guard.RequirePermission("orders:read")(ordersHandler)))
//
// A token that is bound to a client's key (a cnf claim) is accepted only as
// "Authorization: DPoP <token>" with one DPoP header: a proof made with that
// key for this token, method and URL within about a minute. Verify sees no
// request, so it refuses such a token; VerifyRequest and Middleware check it.
// Whether a proof works only once is the caller's choice, through
// Config.DPoPReplay. The URL a proof must name is built from the Host header
// unless Config.DPoPURL is set, which a service behind a proxy should do.
// This check is new and not independently reviewed.
package guard

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/rabbicse/chabi/src/jwt"
)

type Config struct {
	// Issuer is Chabi's CHABI_ISSUER value. Required.
	Issuer string
	// Audience is the client_id of the application whose tokens this
	// service accepts. Required: without it, a token issued to any other
	// application of the same Chabi would be accepted.
	//
	// That includes the client-credentials token of that application itself,
	// which has no user and may carry permissions. A handler that must have a
	// user refuses it by testing Claims.IsMachine.
	Audience string
	// MachineTenantID, when set, makes the guard also accept client-credentials
	// tokens of this tenant, whichever application they were issued to. What
	// such a token may do is decided by RequirePermission. Leave it empty to
	// refuse the machine tokens of every application other than Audience.
	//
	// Once it is set, a route behind only Middleware is open to every machine
	// token of the tenant, and RequireRole passes one that holds the role. Give
	// every route a permission check. The subject of such a token is an
	// application's client ID, not a user ID.
	MachineTenantID string
	// JWKSURL defaults to Issuer + "/.well-known/jwks.json". Set it when the
	// service reaches Chabi on an internal address that differs from the issuer.
	JWKSURL string
	// HTTPClient defaults to a client with a 5 second timeout. If its Timeout
	// is zero, each JWKS request is still limited to 5 seconds.
	HTTPClient *http.Client
	// CacheTTL is how long keys are cached. Default 5 minutes.
	CacheTTL time.Duration
	// Leeway tolerates clock skew between this service and Chabi.
	Leeway time.Duration
	// Algorithms limits which signing algorithms are accepted. Empty accepts
	// RS256, RS384 and RS512, each only with a key Chabi publishes for it, so
	// CHABI_ACCESS_TOKEN_ALG can change without changing this service. To pin
	// one, list it: []jwt.Algorithm{jwt.RS512}.
	Algorithms []jwt.Algorithm
	// DPoPURL gives the URL that the DPoP proof of a request must name; its
	// query is ignored. The default is https if the request came over TLS and
	// http otherwise, the Host header, and the path as r.URL has it. It trusts
	// the Host header for the name of the host only: with anything but a host
	// and a port in it, every proof is refused. Set DPoPURL when clients use
	// another address than the one this service sees, as behind a proxy that
	// ends TLS or a handler that strips a prefix, or when the Host header is
	// not to be trusted. A fixed public base is the safe choice:
	//
	//	DPoPURL: func(r *http.Request) string { return "https://api.example.com" + r.URL.EscapedPath() }
	//
	// Do not join r.Host unchecked: over HTTP/2 it can hold a "/", "?" or "#",
	// and a proof for one path would then pass on another. Use EscapedPath, not
	// Path, in which an escaped "?" would end the path. With "", every proof is
	// refused.
	DPoPURL func(r *http.Request) string
	// DPoPReplay, when set, is asked about each proof that is good in every
	// other way. It must record id and report true, or report false if id was
	// recorded before, in one atomic step; id may be forgotten after expires.
	// It should report false when it cannot tell. Without it, whoever copies a
	// request can repeat it until its proof is too old. Several instances of a
	// service need a record they share.
	DPoPReplay func(ctx context.Context, id string, expires time.Time) bool
}

const (
	// How old a DPoP proof may be, and how far in the future. Config.Leeway is
	// added to the second.
	proofMaxAge = 60 * time.Second
	proofLeeway = 10 * time.Second
)

const (
	// minRefetch is the shortest time between JWKS fetches once there are
	// keys, whether the last one succeeded or not. Tokens with made-up key IDs
	// cannot be used to hammer Chabi, and an outage is not retried on every
	// request.
	minRefetch = 30 * time.Second

	// staleWait is how long after a refresh starts a request waits for it
	// before using an old key it already has.
	staleWait = time.Second

	defaultTimeout = 5 * time.Second
)

type Guard struct {
	cfg Config
	now func() time.Time

	// mu protects the fields below. It is never held during a fetch.
	mu        sync.Mutex
	keys      jwt.KeyFunc
	fetched   time.Time // when keys were fetched
	attempted time.Time // when the last fetch ended, even if it failed
	current   *refresh  // the fetch in progress, or nil
}

// refresh is one JWKS fetch, shared by every request that needs it.
type refresh struct {
	done  chan struct{} // closed when the fetch has ended
	brief chan struct{} // closed staleWait after the fetch started
}

func New(cfg Config) (*Guard, error) {
	if cfg.Issuer == "" || cfg.Audience == "" {
		return nil, errors.New("guard: Issuer and Audience are required")
	}
	for _, alg := range cfg.Algorithms {
		if !alg.Supported() {
			return nil, fmt.Errorf("guard: Algorithms lists unsupported algorithm %q", alg)
		}
	}
	cfg.Issuer = strings.TrimRight(cfg.Issuer, "/")
	if cfg.JWKSURL == "" {
		cfg.JWKSURL = cfg.Issuer + "/.well-known/jwks.json"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: defaultTimeout}
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = 5 * time.Minute
	}
	if cfg.DPoPURL == nil {
		cfg.DPoPURL = requestURL
	}
	return &Guard{cfg: cfg, now: time.Now}, nil
}

func (g *Guard) fetch(ctx context.Context) (jwt.KeyFunc, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, g.cfg.JWKSURL, nil)
	if err != nil {
		return nil, err
	}
	res, err := g.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("guard: JWKS endpoint returned %d", res.StatusCode)
	}
	var set jwt.JWKS
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&set); err != nil {
		return nil, fmt.Errorf("guard: invalid JWKS: %w", err)
	}
	return set.KeyFunc(), nil
}

// key resolves a key ID for one algorithm, refreshing the cached set when it
// is stale or when the pair is unknown (which is what a key rotation or an
// algorithm change looks like).
//
// If a refresh fails or is slow, a key that is already known keeps working: an
// outage of Chabi should not take every dependent service down with it.
func (g *Guard) key(ctx context.Context, kid string, alg jwt.Algorithm) (*rsa.PublicKey, bool) {
	old, known, r := g.lookup(ctx, kid, alg)
	if r == nil {
		return old, known
	}
	if known {
		select {
		case <-r.done:
		case <-r.brief:
			return old, true
		case <-ctx.Done():
			return old, true
		}
	} else {
		select {
		case <-r.done:
		case <-ctx.Done():
			return nil, false
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.keys == nil {
		return nil, false
	}
	return g.keys(kid, alg)
}

// lookup returns the cached key, if there is one, and the refresh to wait for,
// if one is needed. It starts that refresh unless one is already running.
func (g *Guard) lookup(ctx context.Context, kid string, alg jwt.Algorithm) (k *rsa.PublicKey, known bool, r *refresh) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if g.keys != nil {
		k, known = g.keys(kid, alg)
		if known && now.Sub(g.fetched) < g.cfg.CacheTTL {
			return k, true, nil
		}
	}
	if g.current == nil && (g.keys == nil || now.Sub(g.attempted) >= minRefetch) {
		g.current = g.startRefresh(ctx)
	}
	return k, known, g.current
}

// startRefresh fetches the keys in the background. The caller must hold g.mu.
// The fetch keeps the values of ctx but not its cancellation, because other
// requests may be waiting for it, so it needs a time limit of its own.
func (g *Guard) startRefresh(ctx context.Context) *refresh {
	r := &refresh{done: make(chan struct{}), brief: make(chan struct{})}
	limit := g.cfg.HTTPClient.Timeout
	if limit <= 0 {
		limit = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
	timer := time.AfterFunc(staleWait, func() { close(r.brief) })
	go func() {
		defer cancel()
		defer timer.Stop()
		fresh, err := g.fetch(ctx)
		g.mu.Lock()
		defer g.mu.Unlock()
		g.attempted = g.now()
		if err == nil {
			g.keys, g.fetched = fresh, g.attempted
		}
		g.current = nil
		close(r.done)
	}()
	return r
}

// Verify checks the signature, expiry, issuer and audience of an access token.
// The audience must be Config.Audience, unless Config.MachineTenantID admits
// the token.
//
// A token bound to a key is refused with ErrProofRequired, because Verify does
// not see the request that must prove the key: use VerifyRequest for it.
func (g *Guard) Verify(ctx context.Context, token string) (*jwt.Claims, error) {
	c, err := g.verify(ctx, token)
	if err != nil {
		return nil, err
	}
	if bound(c, token) {
		return nil, ErrProofRequired
	}
	return c, nil
}

// VerifyRequest is Verify for the credential of a request: a bearer token, or
// a token bound to a key together with its DPoP proof. A token is accepted
// only under its own scheme. The error is ErrMissingToken when the request has
// no token, ErrProofRequired when a bound token came without exactly one proof
// or under the Bearer scheme, and wraps ErrProof when the proof does not hold.
func (g *Guard) VerifyRequest(r *http.Request) (*jwt.Claims, error) {
	token, dpop := credential(r.Header.Get("Authorization"))
	if token == "" {
		return nil, ErrMissingToken
	}
	c, err := g.verify(r.Context(), token)
	if err != nil {
		return nil, err
	}
	if !bound(c, token) {
		if dpop {
			return nil, fmt.Errorf("%w: the access token is not bound to a key", ErrProof)
		}
		return c, nil
	}
	proofs := r.Header.Values("DPoP")
	if !dpop || len(proofs) != 1 {
		return nil, ErrProofRequired
	}
	if err := g.checkProof(r, c, token, proofs[0]); err != nil {
		return nil, err
	}
	return c, nil
}

// checkProof checks that the proof was made for this request and this token,
// with the key the token is bound to.
func (g *Guard) checkProof(r *http.Request, c *jwt.Claims, token, proof string) error {
	leeway := proofLeeway + g.cfg.Leeway
	p, err := jwt.VerifyDPoP(proof, jwt.DPoPValidation{Method: r.Method, URL: g.cfg.DPoPURL(r),
		Now: g.now, MaxAge: proofMaxAge, Leeway: leeway})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrProof, err)
	}
	// A binding without a thumbprint is met by no proof.
	if c.Confirmation == nil || subtle.ConstantTimeCompare([]byte(p.Thumbprint), []byte(c.Confirmation.JKT)) != 1 {
		return fmt.Errorf("%w: made with another key", ErrProof)
	}
	if !p.Matches(token) {
		return fmt.Errorf("%w: made for another access token", ErrProof)
	}
	if g.cfg.DPoPReplay != nil {
		id := sha256.Sum256([]byte(p.Thumbprint + "\n" + p.ID))
		if !g.cfg.DPoPReplay(r.Context(), hex.EncodeToString(id[:]), p.IssuedAt.Add(proofMaxAge+leeway)) {
			return fmt.Errorf("%w: already used", ErrProof)
		}
	}
	return nil
}

// bound reports whether a verified token has a cnf claim. One that names no
// key counts too: Chabi signs no such token, and it is no bearer token.
// jwt.Claims cannot tell a cnf of null from none, so the payload is read again.
func bound(c *jwt.Claims, token string) bool {
	if c.Confirmation != nil {
		return true
	}
	var claims struct {
		Confirmation json.RawMessage `json:"cnf"`
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	return err != nil || json.Unmarshal(payload, &claims) != nil || claims.Confirmation != nil
}

// plainHost matches a host name, an IPv4 address or an IPv6 address in
// brackets, with an optional port, and nothing else.
var plainHost = regexp.MustCompile(`\A(?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]+)?\z`)

// requestURL is the default of Config.DPoPURL. It is "", which no proof can
// name, when the Host is anything but a host: Go's HTTP/2 server lets a "/", "?"
// or "#" in it through, which would replace the path of the request.
func requestURL(r *http.Request) string {
	path := r.URL.EscapedPath()
	if !plainHost.MatchString(r.Host) || !strings.HasPrefix(path, "/") {
		return ""
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host + path
}

// verify checks everything about an access token but its binding to a key.
func (g *Guard) verify(ctx context.Context, token string) (*jwt.Claims, error) {
	c, err := jwt.Verify(token, func(kid string, alg jwt.Algorithm) (*rsa.PublicKey, bool) { return g.key(ctx, kid, alg) },
		// The audience is checked below: a machine token's is its own client ID.
		jwt.Validation{Issuer: g.cfg.Issuer, Now: g.now, Leeway: g.cfg.Leeway,
			Algorithms: g.cfg.Algorithms})
	if err != nil {
		return nil, err
	}
	// An ID token tells a client who signed in; it is not a credential for APIs.
	if c.IsIDToken() {
		return nil, ErrIDToken
	}
	if !g.audienceAccepted(c) {
		return nil, jwt.ErrAudience
	}
	return c, nil
}

func (g *Guard) audienceAccepted(c *jwt.Claims) bool {
	if c.Audience.Contains(g.cfg.Audience) {
		return true
	}
	return g.cfg.MachineTenantID != "" && c.IsMachine() && c.TenantID == g.cfg.MachineTenantID
}

// ErrIDToken is returned when an OpenID Connect ID token is presented where
// an access token is required.
var ErrIDToken = errors.New("guard: ID tokens are not accepted as access tokens")

// ErrMissingToken is returned by VerifyRequest for a request without an
// access token.
var ErrMissingToken = errors.New("guard: the request has no access token")

// ErrProofRequired is returned for an access token that is bound to a key and
// came without a DPoP proof.
var ErrProofRequired = errors.New("guard: the access token needs a DPoP proof")

// ErrProof is wrapped by every error about a DPoP proof that does not hold.
var ErrProof = errors.New("guard: invalid DPoP proof")

type ctxKey struct{}

// WithClaims stores claims in a context; adapters for other routers use it.
func WithClaims(ctx context.Context, c *jwt.Claims) context.Context {
	return context.WithValue(ctx, ctxKey{}, c)
}

// ClaimsFromContext returns the verified claims of the current request.
func ClaimsFromContext(ctx context.Context) (*jwt.Claims, bool) {
	c, ok := ctx.Value(ctxKey{}).(*jwt.Claims)
	return c, ok
}

// BearerToken extracts the token from an Authorization header value.
func BearerToken(header string) (string, bool) {
	if len(header) > 7 && strings.EqualFold(header[:7], "Bearer ") {
		if t := strings.TrimSpace(header[7:]); t != "" {
			return t, true
		}
	}
	return "", false
}

// credential is BearerToken for the schemes Bearer and DPoP. The token is ""
// when the header has neither.
func credential(header string) (token string, dpop bool) {
	if len(header) > 5 && strings.EqualFold(header[:5], "DPoP ") {
		return strings.TrimSpace(header[5:]), true
	}
	token, _ = BearerToken(header)
	return token, false
}

// Deny writes the JSON error body used by the middleware in this package.
func Deny(w http.ResponseWriter, status int, code, message string) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer error="`+code+`"`)
	}
	writeError(w, status, code, message)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{"code": code, "message": message}})
}

// Middleware rejects requests without a valid access token (401) and makes
// the claims of valid ones available through ClaimsFromContext. A token bound
// to a key is valid only with its DPoP proof; see VerifyRequest.
func (g *Guard) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, err := g.VerifyRequest(r)
		switch {
		case err == nil:
			next.ServeHTTP(w, r.WithContext(WithClaims(r.Context(), claims)))
		case errors.Is(err, ErrMissingToken):
			Deny(w, http.StatusUnauthorized, "missing_token", "a bearer access token is required")
		case errors.Is(err, ErrProofRequired), errors.Is(err, ErrProof):
			w.Header().Set("WWW-Authenticate", `DPoP error="invalid_dpop_proof", algs="ES256"`)
			writeError(w, http.StatusUnauthorized, "invalid_dpop_proof", "the DPoP proof is missing, invalid or was already used")
		case errors.Is(err, jwt.ErrExpired): // the client should refresh and retry
			Deny(w, http.StatusUnauthorized, "token_expired", "the access token is invalid or expired")
		default:
			Deny(w, http.StatusUnauthorized, "invalid_token", "the access token is invalid or expired")
		}
	})
}

func require(check func(*jwt.Claims) bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := ClaimsFromContext(r.Context())
			if !ok {
				Deny(w, http.StatusUnauthorized, "missing_token", "a bearer access token is required")
				return
			}
			if !check(claims) {
				Deny(w, http.StatusForbidden, "forbidden", "you do not have permission to perform this action")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequirePermission allows only tokens carrying every listed permission (403
// otherwise). It must run inside Middleware.
func RequirePermission(permissions ...string) func(http.Handler) http.Handler {
	return require(func(c *jwt.Claims) bool {
		for _, p := range permissions {
			if !c.HasPermission(p) {
				return false
			}
		}
		return true
	})
}

// RequireRole allows only tokens carrying at least one of the listed roles.
func RequireRole(roles ...string) func(http.Handler) http.Handler {
	return require(func(c *jwt.Claims) bool {
		for _, r := range roles {
			if c.HasRole(r) {
				return true
			}
		}
		return false
	})
}
