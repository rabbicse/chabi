// Package socialtest provides fake Google, GitHub and generic OpenID Connect
// servers for tests. The Google and OpenID Connect fakes sign real RS256 ID
// tokens and publish the key in a JWKS, so the code under test runs its real
// verification.
package socialtest

import (
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/social"
	"github.com/rabbicse/chabi/src/jwt"
)

// GoogleUser is the account a test signs in with at the fake Google.
type GoogleUser struct {
	Sub, Email, Name, HD string
	EmailVerified        bool
}

// GitHubEmail is one entry of the fake GitHub's /user/emails.
type GitHubEmail struct {
	Email             string
	Primary, Verified bool
}

// GitHubUser is the account a test signs in with at the fake GitHub.
type GitHubUser struct {
	ID          int64
	Login, Name string
	Emails      []GitHubEmail
}

// DefaultClientSecret is the client secret the fake expects unless Fake.ClientSecret is changed.
const DefaultClientSecret = "fake-client-secret"

// BadSignature, set to true in the header map given to TamperIDToken, makes
// the fake corrupt the signature. The key is removed before encoding.
const BadSignature = "_bad_signature"

// Fake is one HTTP server that plays Google and GitHub. Set its fields before
// the requests they affect.
type Fake struct {
	Endpoints social.Endpoints
	// Now supplies iat and exp of ID tokens; it defaults to time.Now.
	Now func() time.Time
	// TamperIDToken edits the header and claims just before signing.
	TamperIDToken func(header, claims map[string]any)
	// Fail maps an endpoint name (google_token, google_jwks, github_token,
	// github_user, github_emails) to the HTTP status it answers with.
	Fail map[string]int
	// ClientSecret is the only client secret the token endpoints accept; it
	// defaults to DefaultClientSecret.
	ClientSecret string
	// JWKSBody, when set, is served by the JWKS endpoint instead of the real key set.
	JWKSBody string
	// Delay holds every response back; BigBody pads valid responses to one
	// byte over 1 MiB; Redirect answers 302; GitHubErrorIn200 makes the GitHub
	// token endpoint answer 200 with an error (and a token, which must be ignored).
	Delay            time.Duration
	JWKSDelay        time.Duration // holds back only the JWKS endpoint
	BigBody          bool
	ExactBody        bool // like BigBody, but exactly 1 MiB, which is still allowed
	Redirect         bool
	GitHubErrorIn200 bool

	srv *httptest.Server

	mu       sync.Mutex
	key      *rsa.PrivateKey
	kid      string
	rotation int
	fetches  int
	tokenReq []url.Values
	issued   []string
	codes    map[string]*grant
	tokens   map[string]*GitHubUser
}

type grant struct {
	google      *GoogleUser
	github      *GitHubUser
	clientID    string
	redirectURI string
	nonce       string
	challenge   string
	method      string
	used        bool
}

// Generating an RSA key is slow, so the first key is shared by every Fake.
var (
	firstKey      sync.Once
	firstKeyValue *rsa.PrivateKey
)

func sharedKey() *rsa.PrivateKey {
	firstKey.Do(func() {
		var err error
		if firstKeyValue, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})
	return firstKeyValue
}

// New starts the fake; it is closed when the test ends.
func New(t testing.TB) *Fake {
	t.Helper()
	f := &Fake{
		Now: time.Now, Fail: map[string]int{}, ClientSecret: DefaultClientSecret, key: sharedKey(), kid: "k1",
		codes: map[string]*grant{}, tokens: map[string]*GitHubUser{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/google/token", f.googleToken)
	mux.HandleFunc("/google/jwks", f.googleJWKS)
	mux.HandleFunc("/github/token", f.githubToken)
	mux.HandleFunc("/github/user", f.githubUser)
	mux.HandleFunc("/github/emails", f.githubEmails)
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	u := f.srv.URL
	f.Endpoints = social.Endpoints{
		GoogleAuth: u + "/google/auth", GoogleToken: u + "/google/token", GoogleJWKS: u + "/google/jwks",
		GitHubAuth: u + "/github/auth", GitHubToken: u + "/github/token",
		GitHubUser: u + "/github/user", GitHubEmails: u + "/github/emails",
	}
	return f
}

// Close stops the server, so that later requests are refused.
func (f *Fake) Close() { f.srv.Close() }

// Client returns a social.Client that talks to the fake.
func (f *Fake) Client(timeout time.Duration) *social.Client {
	return social.New(f.Endpoints, timeout)
}

// ClientWith returns a social.Client that talks to this fake and to the OpenID
// Connect fake o.
func (f *Fake) ClientWith(o *OIDCFake, timeout time.Duration) *social.Client {
	return social.NewWithEgress(f.Endpoints, timeout, o.Egress())
}

// ConsentGoogle plays the user approving the request in authorizationURL and
// returns the code and state the provider would redirect back with.
func (f *Fake) ConsentGoogle(authorizationURL string, u GoogleUser) (code, state string) {
	return f.consent(authorizationURL, &grant{google: &u})
}

// ConsentGitHub is ConsentGoogle for GitHub.
func (f *Fake) ConsentGitHub(authorizationURL string, u GitHubUser) (code, state string) {
	return f.consent(authorizationURL, &grant{github: &u})
}

func (f *Fake) consent(authorizationURL string, g *grant) (string, string) {
	parsed, err := url.Parse(authorizationURL)
	if err != nil {
		panic(err)
	}
	q := parsed.Query()
	g.clientID, g.redirectURI, g.nonce, g.challenge = q.Get("client_id"), q.Get("redirect_uri"), q.Get("nonce"), q.Get("code_challenge")
	g.method = q.Get("code_challenge_method")
	code := randHex(16)
	f.mu.Lock()
	f.codes[code] = g
	f.mu.Unlock()
	return code, q.Get("state")
}

// RotateKey makes the fake sign with a new key; the JWKS then serves only that key.
func (f *Fake) RotateKey() string {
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

// JWKSFetches counts requests to the JWKS endpoint.
func (f *Fake) JWKSFetches() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fetches
}

// TokenRequests returns the forms posted to the token endpoints, in order.
func (f *Fake) TokenRequests() []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]url.Values(nil), f.tokenReq...)
}

// Issued returns every ID token and access token the fake has handed out,
// in order, so tests can check that none of them is logged or stored.
func (f *Fake) Issued() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.issued...)
}

// gate applies the User-Agent rule (every outbound request sends "chabi"), Delay, Fail and Redirect. It reports whether the request is done.
func (f *Fake) gate(w http.ResponseWriter, r *http.Request, name string) bool {
	if r.Header.Get("User-Agent") != "chabi" {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "user agent"}, 0)
		return true
	}
	f.mu.Lock()
	delay, status, redirect := f.Delay, f.Fail[name], f.Redirect
	f.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return true
		}
	}
	if status != 0 {
		writeJSON(w, status, map[string]any{"error": "failed"}, 0)
		return true
	}
	if redirect {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
		return true
	}
	return false
}

// big is the size valid responses are padded to; 0 means no padding.
func (f *Fake) big() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.BigBody:
		return 1<<20 + 1
	case f.ExactBody:
		return 1 << 20
	}
	return 0
}

func writeJSON(w http.ResponseWriter, status int, v any, pad int) {
	b, _ := json.Marshal(v)
	for len(b) < pad {
		b = append(b, ' ')
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// redeem checks the parts of a token request that are the same for both providers.
func (f *Fake) redeem(r *http.Request, github bool) (*grant, string) {
	if r.Method != http.MethodPost || r.ParseForm() != nil {
		return nil, "bad request"
	}
	form := r.PostForm
	f.mu.Lock()
	defer f.mu.Unlock()
	f.tokenReq = append(f.tokenReq, form)
	g := f.codes[form.Get("code")]
	switch {
	case g == nil || g.used:
		return nil, "bad_verification_code"
	case (g.github != nil) != github:
		return nil, "bad_verification_code"
	}
	g.used = true
	secret := form.Get("client_secret")
	switch {
	case secret == "" || secret != f.ClientSecret:
		return nil, "incorrect_client_credentials"
	case form.Get("client_id") != g.clientID:
		return nil, "incorrect_client_credentials"
	case form.Get("redirect_uri") != g.redirectURI:
		return nil, "redirect_uri_mismatch"
	}
	// PKCE is mandatory: S256 only, and the verifier must match.
	verifier := form.Get("code_verifier")
	if g.challenge == "" || g.method != "S256" || verifier == "" {
		return nil, "invalid_grant"
	}
	sum := sha256.Sum256([]byte(verifier))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != g.challenge {
		return nil, "invalid_grant"
	}
	return g, ""
}

func (f *Fake) googleToken(w http.ResponseWriter, r *http.Request) {
	if f.gate(w, r, "google_token") {
		return
	}
	g, problem := f.redeem(r, false)
	if g == nil || r.PostForm.Get("grant_type") != "authorization_code" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant", "error_description": problem}, 0)
		return
	}
	idToken, access := f.signIDToken(g), "ya29."+randHex(8)
	f.mu.Lock()
	f.issued = append(f.issued, idToken, access)
	f.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"access_token": access, "token_type": "Bearer", "id_token": idToken}, f.big())
}

func (f *Fake) signIDToken(g *grant) string {
	f.mu.Lock()
	key, kid, now, tamper := f.key, f.kid, f.Now(), f.TamperIDToken
	f.mu.Unlock()
	u := g.google
	claims := map[string]any{
		"iss": "https://accounts.google.com", "aud": g.clientID, "azp": g.clientID,
		"sub": u.Sub, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		"nonce": g.nonce, "email": u.Email, "email_verified": u.EmailVerified,
	}
	if u.Name != "" {
		claims["name"] = u.Name
	}
	if u.HD != "" {
		claims["hd"] = u.HD
	}
	header := map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid}
	return signJWT(key, header, claims, tamper)
}

// signJWT applies tamper and signs as the header it leaves says.
func signJWT(key *rsa.PrivateKey, header, claims map[string]any, tamper func(header, claims map[string]any)) string {
	if tamper != nil {
		tamper(header, claims)
	}
	badSig, _ := header[BadSignature].(bool)
	delete(header, BadSignature)
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding
	input := enc.EncodeToString(hb) + "." + enc.EncodeToString(cb)
	var sig []byte
	switch header["alg"] {
	case "RS256":
		sum := sha256.Sum256([]byte(input))
		sig, _ = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
		if badSig {
			sig[0] ^= 0xff
		}
	case "RS384":
		sum := sha512.Sum384([]byte(input))
		sig, _ = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA384, sum[:])
	case "RS512":
		sum := sha512.Sum512([]byte(input))
		sig, _ = rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA512, sum[:])
	case "HS256":
		// Signed with the public modulus as the secret: the classic confusion attack.
		m := hmac.New(sha256.New, key.PublicKey.N.Bytes())
		m.Write([]byte(input))
		sig = m.Sum(nil)
	default:
		sig = []byte("unsigned")
	}
	return input + "." + enc.EncodeToString(sig)
}

func (f *Fake) googleJWKS(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.fetches++
	jd := f.JWKSDelay
	f.mu.Unlock()
	if jd > 0 {
		select {
		case <-time.After(jd):
		case <-r.Context().Done():
			return
		}
	}
	if f.gate(w, r, "google_jwks") {
		return
	}
	f.mu.Lock()
	jwk := jwt.PublicJWK(f.kid, &f.key.PublicKey)
	override := f.JWKSBody
	f.mu.Unlock()
	if override != "" {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(override))
		return
	}
	jwk.Alg = string(jwt.RS256)
	writeJSON(w, http.StatusOK, jwt.JWKS{Keys: []jwt.JWK{jwk}}, f.big())
}

func (f *Fake) githubToken(w http.ResponseWriter, r *http.Request) {
	if f.gate(w, r, "github_token") {
		return
	}
	f.mu.Lock()
	errIn200 := f.GitHubErrorIn200
	f.mu.Unlock()
	if errIn200 {
		writeJSON(w, http.StatusOK, map[string]any{"error": "bad_verification_code", "access_token": "gho_ignored"}, 0)
		return
	}
	g, problem := f.redeem(r, true)
	if g == nil || r.Header.Get("Accept") != "application/json" {
		// GitHub answers 200 with an error object, not a 4xx.
		writeJSON(w, http.StatusOK, map[string]any{"error": problem}, 0)
		return
	}
	token := "gho_" + randHex(16)
	f.mu.Lock()
	f.tokens[token] = g.github
	f.issued = append(f.issued, token)
	f.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"access_token": token, "token_type": "bearer", "scope": "read:user,user:email"}, f.big())
}

func (f *Fake) githubUserFor(w http.ResponseWriter, r *http.Request) *GitHubUser {
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	f.mu.Lock()
	var u *GitHubUser
	if len(h) > len(prefix) && h[:len(prefix)] == prefix {
		u = f.tokens[h[len(prefix):]]
	}
	f.mu.Unlock()
	if u == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"message": "Bad credentials"}, 0)
	}
	return u
}

func (f *Fake) githubUser(w http.ResponseWriter, r *http.Request) {
	if f.gate(w, r, "github_user") {
		return
	}
	u := f.githubUserFor(w, r)
	if u == nil {
		return
	}
	body := map[string]any{"id": u.ID, "login": u.Login, "name": nil}
	if u.Name != "" {
		body["name"] = u.Name
	}
	writeJSON(w, http.StatusOK, body, f.big())
}

func (f *Fake) githubEmails(w http.ResponseWriter, r *http.Request) {
	if f.gate(w, r, "github_emails") {
		return
	}
	u := f.githubUserFor(w, r)
	if u == nil {
		return
	}
	list := []map[string]any{}
	for _, e := range u.Emails {
		list = append(list, map[string]any{"email": e.Email, "primary": e.Primary, "verified": e.Verified, "visibility": nil})
	}
	writeJSON(w, http.StatusOK, list, f.big())
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
