package socialtest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/social"
	"github.com/rabbicse/chabi/src/jwt"
)

// OIDCUser is the account a test signs in with at the fake OpenID Connect
// provider.
type OIDCUser struct {
	Sub, Email, Name string
	// EmailVerified is encoded as given; nil leaves the member out.
	EmailVerified any
	// Extra members are added to the claims.
	Extra map[string]any
}

// OIDCTokenRequest is what the fake's token endpoint was sent. BasicID and
// BasicSecret are form-decoded.
type OIDCTokenRequest struct {
	Form                 url.Values
	BasicID, BasicSecret string
	Basic                bool
}

// OIDCFake is one HTTP server that plays a generic OpenID Connect provider.
// Set its fields before the requests they affect.
type OIDCFake struct {
	// Issuer is the server's URL plus "/oidc".
	Issuer string
	// Now supplies iat and exp of ID tokens; it defaults to time.Now.
	Now func() time.Time
	// TamperIDToken edits the header and claims just before signing.
	TamperIDToken func(header, claims map[string]any)
	// TamperDiscovery edits the discovery document before it is served.
	TamperDiscovery func(doc map[string]any)
	// DiscoveryBody and TokenBody, when set, are served instead of the
	// endpoint's answer, with the status in Fail or else 200.
	DiscoveryBody, TokenBody string
	// TamperJWKS edits the key set before it is served.
	TamperJWKS func(set map[string]any)
	// Alg signs ID tokens and is the key's alg: RS256 (the default when empty),
	// RS384 or RS512.
	Alg string
	// Fail maps an endpoint name (discovery, jwks, token) to the HTTP status it
	// answers with.
	Fail map[string]int
	// ClientSecret is the only client secret the token endpoint accepts; it
	// defaults to DefaultClientSecret.
	ClientSecret string
	// AuthMethods is token_endpoint_auth_methods_supported. Nil leaves the
	// member out of the document, and the token endpoint then accepts Basic only.
	AuthMethods []string
	// Delay holds every response back; BigBody pads valid responses to one byte
	// over 1 MiB; Redirect answers 302.
	Delay             time.Duration
	BigBody, Redirect bool

	srv *httptest.Server

	mu       sync.Mutex
	key      *rsa.PrivateKey
	kid      string
	rotation int
	hits     map[string]int
	tokenReq []OIDCTokenRequest
	issued   []string
	codes    map[string]*oidcGrant
}

type oidcGrant struct {
	user        OIDCUser
	clientID    string
	redirectURI string
	nonce       string
	challenge   string
	method      string
	used        bool
}

// NewOIDC starts the fake; it is closed when the test ends.
func NewOIDC(t testing.TB) *OIDCFake {
	t.Helper()
	f := &OIDCFake{
		Now: time.Now, Fail: map[string]int{}, ClientSecret: DefaultClientSecret, key: sharedKey(), kid: "k1",
		hits: map[string]int{}, codes: map[string]*oidcGrant{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/oidc/.well-known/openid-configuration", f.discovery)
	mux.HandleFunc("/oidc/jwks", f.jwks)
	mux.HandleFunc("/oidc/token", f.token)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	f.Issuer = f.srv.URL + "/oidc"
	return f
}

// Close stops the server, so that later requests are refused.
func (f *OIDCFake) Close() { f.srv.Close() }

// Egress allows plain HTTP and exactly the fake's address.
func (f *OIDCFake) Egress() social.Egress {
	return social.Egress{
		AllowHTTP: true,
		Allow:     func(a netip.Addr) bool { return a == netip.MustParseAddr("127.0.0.1") },
	}
}

// Client returns a social.Client that may talk to the fake.
func (f *OIDCFake) Client(timeout time.Duration) *social.Client {
	return social.NewWithEgress(social.Production, timeout, f.Egress())
}

// StrictClient returns a social.Client with the production rules, which refuse
// the fake.
func (f *OIDCFake) StrictClient(timeout time.Duration) *social.Client {
	return social.New(social.Production, timeout)
}

// Consent plays the user approving the request in authorizationURL and returns
// the code and state the provider would redirect back with. Both are empty when
// the request is refused: another endpoint, a response_type other than code, a
// scope without openid, or no client_id, redirect_uri or code_challenge.
func (f *OIDCFake) Consent(authorizationURL string, u OIDCUser) (code, state string) {
	parsed, err := url.Parse(authorizationURL)
	if err != nil {
		panic(err)
	}
	q := parsed.Query()
	if parsed.Scheme+"://"+parsed.Host+parsed.Path != f.Issuer+"/auth" || q.Get("response_type") != "code" ||
		!slices.Contains(strings.Fields(q.Get("scope")), "openid") ||
		q.Get("client_id") == "" || q.Get("redirect_uri") == "" || q.Get("code_challenge") == "" {
		return "", ""
	}
	code = randHex(16)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.codes[code] = &oidcGrant{
		user: u, clientID: q.Get("client_id"), redirectURI: q.Get("redirect_uri"), nonce: q.Get("nonce"),
		challenge: q.Get("code_challenge"), method: q.Get("code_challenge_method"),
	}
	return code, q.Get("state")
}

// Hits counts requests to an endpoint: discovery, jwks or token.
func (f *OIDCFake) Hits(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[name]
}

// TokenRequests returns what was posted to the token endpoint, in order.
func (f *OIDCFake) TokenRequests() []OIDCTokenRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.tokenReq)
}

// Issued returns every ID token and access token the fake has handed out, in
// order, so tests can check that none of them is logged or stored.
func (f *OIDCFake) Issued() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.issued)
}

// RotateKey makes the fake sign with a new key; the JWKS then serves only that key.
func (f *OIDCFake) RotateKey() string {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rotation++
	f.key, f.kid = key, "k"+strconv.Itoa(f.rotation+1)
	return f.kid
}

// gate counts the request and applies Delay, Redirect, the replaced body and
// Fail. It reports whether the request is done.
func (f *OIDCFake) gate(w http.ResponseWriter, r *http.Request, name string) bool {
	f.mu.Lock()
	f.hits[name]++
	delay, status, redirect := f.Delay, f.Fail[name], f.Redirect
	body := map[string]string{"discovery": f.DiscoveryBody, "token": f.TokenBody}[name]
	f.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return true
		}
	}
	if redirect {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
		return true
	}
	if body != "" {
		if status == 0 {
			status = http.StatusOK
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
		return true
	}
	if status != 0 {
		writeJSON(w, status, map[string]any{"error": "failed"}, 0)
		return true
	}
	return false
}

// big is the size valid responses are padded to; 0 means no padding.
func (f *OIDCFake) big() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.BigBody {
		return 1<<20 + 1
	}
	return 0
}

func (f *OIDCFake) discovery(w http.ResponseWriter, r *http.Request) {
	if f.gate(w, r, "discovery") {
		return
	}
	f.mu.Lock()
	tamper, methods, alg := f.TamperDiscovery, f.AuthMethods, f.alg()
	f.mu.Unlock()
	doc := map[string]any{
		"issuer":                                f.Issuer,
		"authorization_endpoint":                f.Issuer + "/auth",
		"token_endpoint":                        f.Issuer + "/token",
		"jwks_uri":                              f.Issuer + "/jwks",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{alg},
	}
	if methods != nil {
		doc["token_endpoint_auth_methods_supported"] = methods
	}
	if tamper != nil {
		tamper(doc)
	}
	writeJSON(w, http.StatusOK, doc, f.big())
}

func (f *OIDCFake) jwks(w http.ResponseWriter, r *http.Request) {
	if f.gate(w, r, "jwks") {
		return
	}
	f.mu.Lock()
	jwk := jwt.PublicJWK(f.kid, &f.key.PublicKey)
	jwk.Alg = f.alg()
	tamper := f.TamperJWKS
	f.mu.Unlock()
	var set any = jwt.JWKS{Keys: []jwt.JWK{jwk}}
	if tamper != nil {
		var doc map[string]any
		b, _ := json.Marshal(set)
		_ = json.Unmarshal(b, &doc)
		tamper(doc)
		set = doc
	}
	writeJSON(w, http.StatusOK, set, f.big())
}

// alg is Alg with its default. Callers hold f.mu.
func (f *OIDCFake) alg() string {
	if f.Alg == "" {
		return string(jwt.RS256)
	}
	return f.Alg
}

// redeem records the token request and checks it. It returns the grant, or the
// status and error code to answer with.
func (f *OIDCFake) redeem(r *http.Request) (*oidcGrant, int, string) {
	if r.Method != http.MethodPost || r.ParseForm() != nil {
		return nil, http.StatusBadRequest, "invalid_request"
	}
	req := OIDCTokenRequest{Form: r.PostForm}
	if id, secret, ok := r.BasicAuth(); ok {
		// Both parts are form-encoded before Basic (RFC 6749 section 2.3.1).
		var idErr, secretErr error
		req.BasicID, idErr = url.QueryUnescape(id)
		req.BasicSecret, secretErr = url.QueryUnescape(secret)
		if idErr != nil || secretErr != nil {
			return nil, http.StatusUnauthorized, "invalid_client"
		}
		req.Basic = true
		// One way of authenticating (RFC 6749 section 2.3).
		if r.PostForm.Has("client_secret") {
			return nil, http.StatusBadRequest, "invalid_request"
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokenReq = append(f.tokenReq, req)
	form := r.PostForm
	if form.Get("grant_type") != "authorization_code" {
		return nil, http.StatusBadRequest, "unsupported_grant_type"
	}
	g := f.codes[form.Get("code")]
	if g == nil || g.used {
		return nil, http.StatusBadRequest, "invalid_grant"
	}
	g.used = true
	methods := f.AuthMethods
	if methods == nil {
		methods = []string{"client_secret_basic"}
	}
	method, id, secret := "client_secret_post", form.Get("client_id"), form.Get("client_secret")
	if req.Basic {
		method, id, secret = "client_secret_basic", req.BasicID, req.BasicSecret
	}
	if !slices.Contains(methods, method) || id != g.clientID || secret == "" || secret != f.ClientSecret {
		return nil, http.StatusUnauthorized, "invalid_client"
	}
	// PKCE is mandatory: S256 only, and the verifier must match.
	verifier := form.Get("code_verifier")
	sum := sha256.Sum256([]byte(verifier))
	// The length is RFC 7636 section 4.1.
	if len(verifier) < 43 || len(verifier) > 128 || form.Get("redirect_uri") != g.redirectURI || g.method != "S256" ||
		base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		return nil, http.StatusBadRequest, "invalid_grant"
	}
	return g, 0, ""
}

func (f *OIDCFake) token(w http.ResponseWriter, r *http.Request) {
	if f.gate(w, r, "token") {
		return
	}
	g, status, problem := f.redeem(r)
	if g == nil {
		writeJSON(w, status, map[string]any{"error": problem}, 0)
		return
	}
	idToken, access := f.signIDToken(g), "at_"+randHex(16)
	f.mu.Lock()
	f.issued = append(f.issued, idToken, access)
	f.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"access_token": access, "token_type": "Bearer", "id_token": idToken}, f.big())
}

func (f *OIDCFake) signIDToken(g *oidcGrant) string {
	f.mu.Lock()
	key, kid, now, tamper, alg := f.key, f.kid, f.Now(), f.TamperIDToken, f.alg()
	f.mu.Unlock()
	u := g.user
	claims := map[string]any{
		"iss": f.Issuer, "aud": g.clientID, "sub": u.Sub,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
	}
	if g.nonce != "" {
		claims["nonce"] = g.nonce
	}
	if u.Email != "" {
		claims["email"] = u.Email
	}
	if u.EmailVerified != nil {
		claims["email_verified"] = u.EmailVerified
	}
	if u.Name != "" {
		claims["name"] = u.Name
	}
	maps.Copy(claims, u.Extra)
	return signJWT(key, map[string]any{"alg": alg, "typ": "JWT", "kid": kid}, claims, tamper)
}
