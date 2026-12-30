// Generic OpenID Connect providers, which a tenant names by issuer URL. Every
// request for one goes through the guarded client (egress.go), and what is
// fetched is cached per issuer.

package social

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/jwt"
)

const (
	discoveryMaxAge = time.Hour
	maxEndpointLen  = 2048

	authBasic = "client_secret_basic"
	authPost  = "client_secret_post"

	// A tenant names the issuer, so the cost of its keys is bounded: the size
	// of the set, and the size of a modulus before any arithmetic on it.
	maxKeys        = 32
	maxModulusBits = 8192
)

// maxCachedIssuers bounds the cache; a variable so that tests can lower it.
var maxCachedIssuers = 256

// exchangeTimeout bounds one whole exchange, which can make four requests, each
// with the client's own timeout. It has to end well before the server's write
// timeout (30 seconds by default): after that the user would be signed in while
// the client sees a dropped connection. A variable so that tests can lower it.
var exchangeTimeout = 20 * time.Second

// discovery is what is read of a provider's discovery document.
type discovery struct {
	Issuer        string `json:"issuer"`
	Authorization string `json:"authorization_endpoint"`
	Token         string `json:"token_endpoint"`
	JWKS          string `json:"jwks_uri"`
	// AuthMethods is nil when the document lists none; otherwise it holds only
	// those of authBasic and authPost that are listed, so it may be empty.
	AuthMethods []string `json:"token_endpoint_auth_methods_supported"`
}

// issuerEntry is the cache of one issuer. Client.issuersMu guards used, users
// and loaded; mu guards the rest.
//
// mu is held during a request. What is fetched under it is for every caller, so
// the contexts given to the functions that take it never end with one caller's:
// they have no end, or the end of the time an exchange may take.
type issuerEntry struct {
	mu entryLock

	doc        *discovery
	docAt      time.Time // when doc was fetched
	docAttempt time.Time // last fetch, successful or not
	docFail    string    // reason of the last attempt, "" if it succeeded

	keys        jwt.KeyFunc
	keysAt      time.Time
	keysAttempt time.Time
	keysFail    string
	gen         int // counts successful fetches of the keys

	used   time.Time
	users  int  // callers between entry and release
	loaded bool // the last fetch of the document succeeded
}

// entryLock is a mutex whose waiters can give up. Make it with capacity 1.
type entryLock chan struct{}

// lock reports whether it took the lock before ctx ended.
func (l entryLock) lock(ctx context.Context) bool {
	select {
	case l <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	}
}

func (l entryLock) unlock() { <-l }

// entry returns the cache of issuer, adding it if needed. The caller must
// release it. The lock is never held during a request, so that a slow issuer
// delays only its own callers.
//
// To make room, only an entry without a document is dropped here, so that an
// issuer that does not work never costs one that does; see setLoaded. With
// nothing to drop, the cache grows past the bound for a while.
func (c *Client) entry(issuer string, now time.Time) *issuerEntry {
	c.issuersMu.Lock()
	defer c.issuersMu.Unlock()
	e := c.issuers[issuer]
	if e == nil {
		if c.issuers == nil {
			c.issuers = map[string]*issuerEntry{}
		}
		for len(c.issuers) >= maxCachedIssuers && c.evictLocked(false) {
		}
		e = &issuerEntry{mu: make(entryLock, 1)}
		c.issuers[issuer] = e
	}
	e.used = now
	e.users++
	return e
}

func (c *Client) release(e *issuerEntry) {
	c.issuersMu.Lock()
	defer c.issuersMu.Unlock()
	e.users--
}

// setLoaded records whether e now holds a document. An issuer that gained one
// takes the place of the one used longest ago when there are too many.
func (c *Client) setLoaded(e *issuerEntry, loaded bool) {
	c.issuersMu.Lock()
	defer c.issuersMu.Unlock()
	e.loaded = loaded
	for loaded && len(c.issuers) > maxCachedIssuers && (c.evictLocked(false) || c.evictLocked(true)) {
	}
}

// evictLocked drops the entry used longest ago among those with the given
// loaded state that no caller holds. It reports whether there was one.
func (c *Client) evictLocked(loaded bool) bool {
	var oldest string
	for k, v := range c.issuers {
		if v.users == 0 && v.loaded == loaded && (oldest == "" || v.used.Before(c.issuers[oldest].used)) {
			oldest = k
		}
	}
	delete(c.issuers, oldest) // no issuer is ""
	return oldest != ""
}

// Discover reads and checks the discovery document of issuer, or uses the
// cached one. A refusal is a *Failure.
func (c *Client) Discover(ctx context.Context, issuer string, now time.Time) error {
	if _, f := c.discover(ctx, issuer, now); f != nil {
		return f
	}
	return nil
}

// discover returns the document of issuer, at most an hour old. A failed fetch
// is not repeated for a minute: the same reason is returned meanwhile.
func (c *Client) discover(ctx context.Context, issuer string, now time.Time) (*discovery, *Failure) {
	if c.CheckIssuer(issuer) != nil {
		return nil, fail("issuer_invalid")
	}
	e := c.entry(issuer, now)
	defer c.release(e)
	return c.discoverEntry(context.WithoutCancel(ctx), e, issuer, now)
}

// discoverEntry is discover on an entry the caller holds. For ctx, see
// issuerEntry.
func (c *Client) discoverEntry(ctx context.Context, e *issuerEntry, issuer string, now time.Time) (*discovery, *Failure) {
	if !e.mu.lock(ctx) {
		return nil, fail("provider_timeout")
	}
	defer e.mu.unlock()
	if e.doc != nil && now.Sub(e.docAt) < discoveryMaxAge {
		return e.doc, nil
	}
	if e.docFail != "" && now.Sub(e.docAttempt) < jwksMinRefetch {
		return nil, fail(e.docFail)
	}
	e.docAttempt = now
	doc, f := c.fetchDiscovery(ctx, issuer)
	if f != nil {
		e.docFail = rememberedReason(ctx, f)
		c.setLoaded(e, false)
		return nil, f
	}
	// Keys of another jwks_uri are no longer the provider's. The new ones may
	// be fetched at once: only the provider's document can cause this, and it
	// is read at most once an hour.
	if e.doc != nil && e.doc.JWKS != doc.JWKS {
		e.keys, e.keysAttempt, e.keysFail = nil, time.Time{}, ""
	}
	e.doc, e.docAt, e.docFail = doc, now, ""
	c.setLoaded(e, true)
	return doc, nil
}

// rememberedReason is the reason of f to give to later callers, or "" if the
// fetch was cut short because one exchange had used up its time, which says
// nothing about the provider: the next caller then tries again.
func rememberedReason(ctx context.Context, f *Failure) string {
	if ctx.Err() != nil {
		return ""
	}
	return f.Reason
}

func (c *Client) fetchDiscovery(ctx context.Context, issuer string) (*discovery, *Failure) {
	// Discovery section 4.1: a terminating "/" is removed before the path is
	// added. Only the URL: the issuer itself is compared as written.
	location := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
	raw, f := c.doWith(c.guarded, ctx, "GET", location, nil, map[string]string{"Accept": "application/json"})
	if f != nil {
		return nil, f
	}
	var doc discovery
	if json.Unmarshal(raw, &doc) != nil || doc.Authorization == "" || doc.Token == "" || doc.JWKS == "" {
		return nil, fail("discovery_invalid")
	}
	// Byte for byte: no case folding and no slash added or removed.
	if doc.Issuer != issuer {
		return nil, fail("issuer_mismatch")
	}
	// The provider names these, so they pass the rules of a tenant-named URL
	// before anything uses them.
	for _, u := range []string{doc.Authorization, doc.Token, doc.JWKS} {
		if !c.checkURL(u, maxEndpointLen) {
			return nil, fail("discovery_invalid")
		}
	}
	doc.AuthMethods = knownAuthMethods(doc.AuthMethods)
	return &doc, nil
}

// knownAuthMethods keeps of the listed methods only what a sign-in looks at, so
// that a long list is not cached.
func knownAuthMethods(listed []string) []string {
	if len(listed) == 0 {
		return nil
	}
	kept := make([]string, 0, 2)
	for _, m := range []string{authBasic, authPost} {
		if slices.Contains(listed, m) {
			kept = append(kept, m)
		}
	}
	return kept
}

// OIDCProvider is one tenant's generic provider. An empty claim name stands for
// the standard one.
type OIDCProvider struct {
	Issuer, ClientID, ClientSecret string
	// Scopes are sent as given.
	Scopes []string
	// The ID token members that hold the email, its verified flag and the name.
	EmailClaim, EmailVerifiedClaim, NameClaim string
}

// OIDCAuthorizationURL is where to send the user's browser. It reads the
// provider's discovery document; a refusal is a *Failure.
func (c *Client) OIDCAuthorizationURL(ctx context.Context, p OIDCProvider, redirectURI, state, codeChallenge, nonce string, now time.Time) (string, error) {
	if p.ClientID == "" {
		return "", fail("client_not_configured")
	}
	doc, f := c.discover(ctx, p.Issuer, now)
	if f != nil {
		return "", f
	}
	u, err := url.Parse(doc.Authorization)
	if err != nil {
		return "", fail("discovery_invalid")
	}
	q := u.Query()
	for k, v := range map[string]string{
		"response_type":         "code",
		"client_id":             p.ClientID,
		"redirect_uri":          redirectURI,
		"scope":                 strings.Join(p.Scopes, " "),
		"state":                 state,
		"nonce":                 nonce,
		"code_challenge":        codeChallenge,
		"code_challenge_method": "S256",
	} {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// OIDCExchange redeems the authorization code and returns the identity in the
// verified ID token. Any provider-side problem is a *Failure. All its requests,
// and its waits for those of others, take at most exchangeTimeout together.
func (c *Client) OIDCExchange(ctx context.Context, p OIDCProvider, code, redirectURI, verifier, nonce string, now time.Time) (*Identity, error) {
	// An empty client ID would match an empty audience.
	if p.ClientID == "" || p.ClientSecret == "" {
		return nil, fail("client_not_configured")
	}
	if c.CheckIssuer(p.Issuer) != nil {
		return nil, fail("issuer_invalid")
	}
	// Both contexts end after the same time. Only the redeeming of the code
	// also ends with the caller: the document and the keys are for everyone.
	shared, cancel := context.WithTimeout(context.WithoutCancel(ctx), exchangeTimeout)
	defer cancel()
	ctx, cancelOwn := context.WithTimeout(ctx, exchangeTimeout)
	defer cancelOwn()
	// Held to the end, so that the document and the keys are one entry's.
	e := c.entry(p.Issuer, now)
	defer c.release(e)
	doc, f := c.discoverEntry(shared, e, p.Issuer, now)
	if f != nil {
		return nil, f
	}
	token, f := c.redeemCode(ctx, p, doc, code, redirectURI, verifier)
	if f != nil {
		return nil, f
	}
	payload, f := c.verifyIssuerToken(shared, e, token, now)
	if f != nil {
		return nil, f
	}
	id, f := oidcIdentity(payload, p, nonce, now)
	if f != nil {
		return nil, f
	}
	return id, nil
}

// redeemCode returns the ID token the token endpoint gives for code. The URL is
// from the checked document, and only from there.
func (c *Client) redeemCode(ctx context.Context, p OIDCProvider, doc *discovery, code, redirectURI, verifier string) (string, *Failure) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
	}
	header := map[string]string{"Accept": "application/json"}
	switch {
	case doc.AuthMethods == nil || slices.Contains(doc.AuthMethods, authBasic):
		// Each part is form-encoded first (RFC 6749 section 2.3.1).
		header["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString(
			[]byte(url.QueryEscape(p.ClientID)+":"+url.QueryEscape(p.ClientSecret)))
	case slices.Contains(doc.AuthMethods, authPost):
		form.Set("client_id", p.ClientID)
		form.Set("client_secret", p.ClientSecret)
	default:
		return "", fail("provider_auth_method")
	}
	raw, f := c.doWith(c.guarded, ctx, "POST", doc.Token, form, header)
	if f != nil {
		return "", f
	}
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if json.Unmarshal(raw, &tok) != nil || tok.IDToken == "" {
		return "", fail("provider_response")
	}
	return tok.IDToken, nil
}

// verifyIssuerToken checks the signature of token against the keys of e and
// returns its payload. An unknown key ID refetches the keys once, at most once
// a minute for the issuer.
func (c *Client) verifyIssuerToken(ctx context.Context, e *issuerEntry, token string, now time.Time) ([]byte, *Failure) {
	keys, gen, f := c.issuerKeys(ctx, e, now)
	if f != nil {
		return nil, f
	}
	payload, err := jwt.VerifySignature(token, keys)
	if errors.Is(err, jwt.ErrUnknownKey) {
		if keys = c.refetchIssuerKeys(ctx, e, now, gen); keys != nil {
			payload, err = jwt.VerifySignature(token, keys)
		} else if ctx.Err() != nil {
			return nil, fail("provider_timeout") // not the token's fault
		}
	}
	if err != nil {
		return nil, fail(idTokenReason(err))
	}
	return payload, nil
}

// issuerKeys is currentKeys for one issuer. e must hold a document.
func (c *Client) issuerKeys(ctx context.Context, e *issuerEntry, now time.Time) (jwt.KeyFunc, int, *Failure) {
	if !e.mu.lock(ctx) {
		return nil, 0, fail("provider_timeout")
	}
	defer e.mu.unlock()
	if e.keys != nil && now.Sub(e.keysAt) < jwksMaxAge {
		return e.keys, e.gen, nil
	}
	if e.keysFail != "" && now.Sub(e.keysAttempt) < jwksMinRefetch {
		return nil, 0, fail(e.keysFail)
	}
	if f := c.fetchKeysLocked(ctx, e, now); f != nil {
		return nil, 0, f
	}
	return e.keys, e.gen, nil
}

// refetchIssuerKeys is refetchIfStale for one issuer.
func (c *Client) refetchIssuerKeys(ctx context.Context, e *issuerEntry, now time.Time, gen int) jwt.KeyFunc {
	if !e.mu.lock(ctx) {
		return nil
	}
	defer e.mu.unlock()
	if e.gen != gen {
		return e.keys
	}
	if now.Sub(e.keysAttempt) < jwksMinRefetch {
		return nil
	}
	if c.fetchKeysLocked(ctx, e, now) != nil {
		return nil
	}
	return e.keys
}

// fetchKeysLocked is fetchLocked for one issuer. Callers hold e.mu. The URL is
// that of the document held now, which may be newer than the caller's.
func (c *Client) fetchKeysLocked(ctx context.Context, e *issuerEntry, now time.Time) *Failure {
	e.keysAttempt = now
	raw, f := c.doWith(c.guarded, ctx, "GET", e.doc.JWKS, nil, map[string]string{"Accept": "application/json"})
	if f == nil {
		var set jwt.JWKS
		if json.Unmarshal(raw, &set) != nil || !acceptableKeys(set) {
			f = fail("provider_response")
		} else {
			e.keys, e.keysAt, e.keysFail = set.KeyFunc(), now, ""
			e.gen++
			return nil
		}
	}
	e.keysFail = rememberedReason(ctx, f)
	return f
}

// acceptableKeys bounds a tenant-named key set and requires a signing key in it.
func acceptableKeys(set jwt.JWKS) bool {
	if len(set.Keys) > maxKeys {
		return false
	}
	for _, k := range set.Keys {
		// The decoder of jwt.JWK.RSAPublicKey. An invalid modulus is left to
		// it, which skips the key.
		n, err := base64.RawURLEncoding.DecodeString(k.N)
		if err == nil && new(big.Int).SetBytes(n).BitLen() > maxModulusBits {
			return false
		}
	}
	return hasSigningKey(set)
}
