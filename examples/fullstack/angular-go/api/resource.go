package main

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rabbicse/chabi/src/jwt"

	"example.com/chabi-fullstack-angular-go/chabi"
)

// Key-set caching (CONTRACT.md section 4.3, rule 2).
const (
	keysTTL     = 5 * time.Minute
	minRefetch  = 30 * time.Second // between fetches, whatever their outcome
	clockLeeway = 5 * time.Second
)

// tokenError is a verification failure: token_expired or invalid_token.
type tokenError struct{ code string }

func (e *tokenError) Error() string { return e.code }

var (
	errInvalidToken = &tokenError{"invalid_token"}
	errTokenExpired = &tokenError{"token_expired"}
	// errKeysUnavailable is not a verdict on the token: no signing key has
	// ever been fetched and Chabi's key set cannot be reached now.
	errKeysUnavailable = &tokenError{"chabi_unavailable"}
)

// verifier checks Chabi access tokens locally, against the key set Chabi
// publishes at CHABI_URL/.well-known/jwks.json (over HTTP whatever the
// transport). It implements the eight rules of CONTRACT.md section 4.3.
type verifier struct {
	issuer  string
	alg     jwt.Algorithm
	jwksURL string
	http    *http.Client
	now     func() time.Time

	mu        sync.Mutex
	keys      map[string]*rsa.PublicKey // by kid: RSA keys for alg only
	fetched   time.Time                 // when keys were last fetched successfully
	attempted time.Time                 // when the last fetch ended, even if it failed
	fetching  chan struct{}             // closed when the fetch in progress ends; nil if none
}

func newVerifier(cfg Config, now func() time.Time) *verifier {
	return &verifier{
		issuer: cfg.Issuer, alg: jwt.Algorithm(cfg.Alg), jwksURL: cfg.ChabiURL + "/.well-known/jwks.json",
		http: &http.Client{Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		now: now,
	}
}

// claims is what the backend uses from a verified token.
type claims struct {
	Sub, Email, SessionID string
	Roles, Permissions    []string
}

func (c claims) hasPermission(p string) bool { return slices.Contains(c.Permissions, p) }
func (c claims) hasRole(r string) bool       { return slices.Contains(c.Roles, r) }

// verify checks token and returns its claims, or errTokenExpired or
// errInvalidToken. audiences are the client IDs the token may be issued to.
func (v *verifier) verify(ctx context.Context, token string, audiences []string) (claims, error) {
	// Rules 1 to 5: three base64url parts; the header's alg is the pinned
	// one (jwt refuses none, HMAC and anything not listed); a non-empty kid
	// naming a key published for that alg (keyFor); the RSASSA-PKCS1-v1_5
	// signature; exp present and not passed, nbf not ahead, both with 5 s
	// leeway; iss exactly CHABI_ISSUER.
	unavailable := false
	c, err := jwt.Verify(token, func(kid string, alg jwt.Algorithm) (*rsa.PublicKey, bool) {
		// jwt has already refused any other alg (Algorithms below), and only
		// keys published for the pinned alg are held; checked again here so
		// neither safeguard depends on the other.
		if alg != v.alg {
			return nil, false
		}
		key, ok, down := v.keyFor(ctx, kid)
		unavailable = unavailable || down
		return key, ok
	}, jwt.Validation{Issuer: v.issuer, Now: v.now, Leeway: clockLeeway, Algorithms: []jwt.Algorithm{v.alg}})
	if err != nil && unavailable {
		return claims{}, errKeysUnavailable
	}
	if errors.Is(err, jwt.ErrExpired) {
		// jwt reports a missing exp as expired; the contract calls it invalid.
		if !hasExp(token) {
			return claims{}, errInvalidToken
		}
		return claims{}, errTokenExpired
	}
	if err != nil {
		return claims{}, errInvalidToken
	}
	// Rule 6: issued to one of the expected applications.
	if !slices.ContainsFunc(audiences, c.Audience.Contains) {
		return claims{}, errInvalidToken
	}
	// Rule 7: an access token. ID tokens are signed by the same keys for the
	// same audience; they tell a client who signed in and are not credentials.
	if c.TokenUse != jwt.UseAccess {
		return claims{}, errInvalidToken
	}
	// Rule 8: a user's token with a session. Client-credentials tokens have no sid.
	if c.Subject == "" || c.SessionID == "" {
		return claims{}, errInvalidToken
	}
	return claims{Sub: c.Subject, Email: c.Email, SessionID: c.SessionID, Roles: c.Roles, Permissions: c.Permissions}, nil
}

// hasExp reports whether the token's payload carries a non-zero numeric exp.
func hasExp(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var p struct {
		Exp json.Number `json:"exp"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return false
	}
	n, err := p.Exp.Float64()
	return err == nil && n != 0
}

// keyFor returns the key for kid. The third result is true when there is no
// key because none has ever been fetched and the key set cannot be reached. Keys are cached for keysTTL; an unknown kid
// (a key rotation, or a made-up kid) triggers a fetch, at most one every
// minRefetch, so tokens cannot be used to hammer Chabi.
func (v *verifier) keyFor(ctx context.Context, kid string) (*rsa.PublicKey, bool, bool) {
	if kid == "" { // rule 1: the header names its key
		return nil, false, false
	}
	v.mu.Lock()
	now := v.now()
	key, known := v.keys[kid]
	if known && now.Sub(v.fetched) < keysTTL {
		v.mu.Unlock()
		return key, true, false
	}
	wait := v.fetching
	if wait == nil {
		if v.keys != nil && now.Sub(v.attempted) < minRefetch {
			// Fetched lately: answer from what we have, even if stale.
			v.mu.Unlock()
			return key, known, !known && v.fetched.IsZero()
		}
		wait = make(chan struct{})
		v.fetching = wait
		go v.fetch(wait)
	}
	v.mu.Unlock()
	if known {
		// A stale key keeps working while the set is refreshed, so a slow or
		// unreachable Chabi does not sign everyone out.
		return key, true, false
	}
	select {
	case <-wait:
	case <-ctx.Done():
		return nil, false, false
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	key, known = v.keys[kid]
	return key, known, !known && v.fetched.IsZero()
}

// fetch loads the key set and keeps the RSA signing keys published for the
// pinned algorithm. A key without an alg is not used: rule 2 asks for one
// equal to the pinned algorithm.
func (v *verifier) fetch(done chan struct{}) {
	keys, err := v.load()
	v.mu.Lock()
	defer v.mu.Unlock()
	v.attempted = v.now()
	if err == nil {
		v.keys, v.fetched = keys, v.attempted
	} else if v.keys == nil {
		v.keys = map[string]*rsa.PublicKey{} // remember the attempt; refetch after minRefetch
	}
	v.fetching = nil
	close(done)
}

func (v *verifier) load() (map[string]*rsa.PublicKey, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return nil, err
	}
	res, err := v.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("key set answered %d", res.StatusCode)
	}
	var set jwt.JWKS
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&set); err != nil {
		return nil, err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" || k.Alg != string(v.alg) || (k.Use != "" && k.Use != "sig") {
			continue
		}
		if pub, err := k.RSAPublicKey(); err == nil {
			keys[k.Kid] = pub
		}
	}
	return keys, nil
}

// bearerToken extracts the token of "Bearer <token>", the scheme in any case.
func bearerToken(header string) (string, bool) {
	scheme, token, ok := strings.Cut(header, " ")
	token = strings.TrimSpace(token)
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" {
		return "", false
	}
	return token, true
}

// bearer wraps an /api handler: it needs a valid access token issued to one
// of API_AUDIENCES. Cookies are ignored, so there is no cross-site risk and
// no CSRF check.
func (a *app) bearer(next func(w http.ResponseWriter, r *http.Request, c claims)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := bearerToken(r.Header.Get("Authorization"))
		if !ok {
			writeError(w, http.StatusUnauthorized, "missing_token", "a bearer access token is required")
			return
		}
		c, err := a.verifier.verify(r.Context(), token, a.cfg.Audiences)
		if err == errKeysUnavailable {
			writeError(w, http.StatusServiceUnavailable, chabi.CodeUnavailable, "the sign-in service is unavailable")
			return
		}
		if err != nil {
			writeError(w, http.StatusUnauthorized, err.Error(), "the access token is invalid or expired")
			return
		}
		next(w, r, c)
	}
}

// apiMe answers GET /api/me from the verified claims; no call to Chabi.
func (a *app) apiMe(w http.ResponseWriter, _ *http.Request, c claims) {
	writeJSON(w, http.StatusOK, struct {
		Sub         string   `json:"sub"`
		Email       string   `json:"email"`
		Roles       []string `json:"roles"`
		Permissions []string `json:"permissions"`
		SessionID   string   `json:"session_id"`
	}{c.Sub, c.Email, list(c.Roles), list(c.Permissions), c.SessionID})
}

// list turns nil into an empty JSON array.
func list(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
