// Package fakechabi is a fake Chabi for the SDK's tests: the routes the SDK calls, with
// the answers Chabi gives (docs/api.md, src/api/openapi.yaml), in memory, on 127.0.0.1.
// It is not Chabi: the live tests are what check the SDK against the real server.
package fakechabi

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/jwt"
)

// The routes, for the controls that take one.
const (
	JWKS       = "/.well-known/jwks.json"
	Register   = "/api/v1/auth/register"
	Login      = "/api/v1/auth/login"
	LoginMFA   = "/api/v1/auth/login/mfa"
	Refresh    = "/api/v1/auth/refresh"
	Logout     = "/api/v1/auth/logout"
	Introspect = "/api/v1/auth/introspect"
	Me         = "/api/v1/users/me"
	// SignUpFields lists Options.Fields.
	SignUpFields = "/api/v1/auth/sign-up-fields"
	Authorize    = "/api/v1/oauth/authorize"
	Token        = "/api/v1/oauth/token"
	// Redirect answers 307 to Login.
	Redirect = "/redirect"
	// Garbage answers 200 with text that is not JSON.
	Garbage = "/garbage"
)

// tenantID is the only tenant of the fake.
const tenantID = "tenant-1"

// testSession is the session of the tokens that AccessClaims describes. It is a live one
// of User.
const testSession = "session_test"

// Options change what New starts with. The zero value is a public application.
type Options struct {
	ClientID     string // "app_test"
	ClientSecret string // set for a confidential application
	Issuer       string // the fake's URL
	AccessTTL    time.Duration
	// TrackDevices answers a sign-in and an authorization with a device.
	TrackDevices bool
	// Fields are the user fields that the tenant declares.
	Fields []Field
}

// User is a user of the fake. One with an MFACode has MFA.
type User struct {
	ID, Email, Password, Name string
	Roles, Permissions        []string
	MFACode                   string
	Disabled                  bool
	// Fields are the values of user fields that the user has. A new server always sends them.
	Fields map[string]any
}

// Request is one entry of the request log.
type Request struct {
	Method, Path string
	// URI is the request line's target as it was sent.
	URI    string
	Header http.Header
	// Body is the JSON or form body. A number in "fields" is a json.Number.
	Body map[string]any
	// Overlaps says that another request with the same refresh token had not been
	// answered yet.
	Overlaps bool
	// Answered is false until there is an answer. Delivered is false when the answer was
	// dropped (DropNext).
	Answered, Delivered bool
	Status              int
	Code                string
}

// Failure describes the answer FailNext gives. Empty fields get a usual value.
type Failure struct {
	Code, Message string
	Details       map[string]string
	Header        map[string]string
}

// Chabi is the running fake. Its methods can be called while it answers requests.
type Chabi struct {
	URL, Issuer, ClientID, ClientSecret string
	// User signs in with a password alone; MFAUser needs the code in MFACode too.
	User, MFAUser User

	t       testing.TB
	options Options
	closing chan struct{}

	mu            sync.Mutex
	log           []*Request
	keys          []*Key
	keyCount      int
	fetches       int
	keysFail      bool
	keysStall     chan struct{} // open while the key set does not answer
	failures      map[string][]failure
	changes       map[string][]func(map[string]any)
	redirects     map[string][]redirect
	drops         map[string]int
	delays        map[string]time.Duration
	users         map[string]*User // by email
	mfaTokens     map[string]*User
	sessions      map[string]*session
	refreshTokens map[string]*refreshToken
	codes         map[string]*grant
	devices       map[string]string // device token -> ID
	// invitationUsed says that InvitationToken has been accepted.
	invitationUsed bool
}

type failure struct {
	status int
	Failure
}

type redirect struct {
	status   int
	location string
}

type session struct {
	user *User
	live bool
}

type refreshToken struct {
	sessionID string
	used      bool
}

type grant struct {
	user                                 *User
	redirectURI, challenge, scope, nonce string
}

// New starts a fake with a public application and stops it when the test ends.
func New(t testing.TB) *Chabi {
	t.Helper()
	return NewWith(t, Options{})
}

// NewWith is New with options.
func NewWith(t testing.TB, options Options) *Chabi {
	t.Helper()
	if options.ClientID == "" {
		options.ClientID = "app_test"
	}
	if options.AccessTTL == 0 {
		options.AccessTTL = 15 * time.Minute
	}
	c := &Chabi{
		ClientID: options.ClientID, ClientSecret: options.ClientSecret,
		t: t, options: options, closing: make(chan struct{}),
		failures: map[string][]failure{}, changes: map[string][]func(map[string]any){}, redirects: map[string][]redirect{},
		drops: map[string]int{}, delays: map[string]time.Duration{},
		users: map[string]*User{}, mfaTokens: map[string]*User{}, sessions: map[string]*session{},
		refreshTokens: map[string]*refreshToken{}, codes: map[string]*grant{}, devices: map[string]string{},
	}
	c.RotateKey(false)
	c.User = c.AddUser(User{Email: "ada@example.com", Password: "correct horse battery", Name: "Ada", Roles: []string{"member"}, Permissions: []string{"notes:read"}})
	c.MFAUser = c.AddUser(User{Email: "mfa@example.com", Password: "correct horse battery", Name: "Grace", MFACode: "123456"})
	c.sessions[testSession] = &session{user: c.users[c.User.Email], live: true}

	// A plain handler: http.ServeMux would clean ".." out of a path and redirect, and the
	// tests are about what the SDK sends and whether it follows.
	server := httptest.NewUnstartedServer(http.HandlerFunc(c.serve))
	c.URL, c.Issuer = "http://"+server.Listener.Addr().String(), options.Issuer
	if c.Issuer == "" {
		c.Issuer = c.URL
	}
	server.Start()
	t.Cleanup(func() {
		close(c.closing) // lets go of the requests that are being held
		server.CloseClientConnections()
		server.Close()
	})
	return c
}

// Requests is the request log so far.
func (c *Chabi) Requests() []Request {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Request, len(c.log))
	for i, r := range c.log {
		out[i] = *r
	}
	return out
}

// RequestsTo are the requests for one route.
func (c *Chabi) RequestsTo(route string) []Request {
	return slices.DeleteFunc(c.Requests(), func(r Request) bool { return r.Path != route })
}

// JWKSFetches is how often the key set was asked for.
func (c *Chabi) JWKSFetches() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fetches
}

// RotateKey adds a key and signs with it from now on. With retire, the older ones are no
// longer published.
func (c *Chabi) RotateKey(retire bool) *Key {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := &Key{ID: fmt.Sprintf("key-%d", c.keyCount+1), Private: RSAKey(c.t, 2048, c.keyCount)}
	c.keyCount++
	if retire {
		c.keys = nil
	}
	c.keys = append(c.keys, key)
	return key
}

// Key is the key that signs.
func (c *Chabi) Key() *Key {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.keys[len(c.keys)-1]
}

// FailJWKS makes the key set answer 503 while on.
func (c *Chabi) FailJWKS(on bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keysFail = on
}

// StallJWKS makes the key set not answer while on. Turning it off drops the connections of
// the requests that were held.
func (c *Chabi) StallJWKS(on bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if on && c.keysStall == nil {
		c.keysStall = make(chan struct{})
	} else if !on && c.keysStall != nil {
		close(c.keysStall)
		c.keysStall = nil
	}
}

// FailNext makes the next call to the route fail with a status, once.
func (c *Chabi) FailNext(route string, status int, f Failure) {
	if f.Code == "" {
		f.Code = map[int]string{
			400: "invalid_input", 401: "unauthenticated", 403: "forbidden", 404: "not_found",
			409: "email_taken", 423: "account_locked", 429: "rate_limited",
		}[status]
	}
	if f.Code == "" {
		f.Code = "internal_error"
	}
	if f.Message == "" {
		f.Message = "the fake was told to fail"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failures[route] = append(c.failures[route], failure{status, f})
}

// AlterNext lets change edit the data of the next call to the route that succeeds (for the
// token endpoint, its whole answer). The call still happens: a code is still issued, a
// refresh token still spent.
func (c *Chabi) AlterNext(route string, change func(data map[string]any)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.changes[route] = append(c.changes[route], change)
}

// DropNext carries out the next call to the route (a refresh token is spent) and loses its
// answer: the connection closes.
func (c *Chabi) DropNext(route string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.drops[route]++
}

// RedirectNext answers the next call to the route with a redirect.
func (c *Chabi) RedirectNext(route string, status int, location string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.redirects[route] = append(c.redirects[route], redirect{status, location})
}

// Delay makes every call to the route wait before it is carried out; 0 stops that.
func (c *Chabi) Delay(route string, d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.delays[route] = d
}

// AddUser adds a user, or replaces the one with the same email, and gives it an ID when it
// has none.
func (c *Chabi) AddUser(u User) User {
	c.mu.Lock()
	defer c.mu.Unlock()
	if u.ID == "" {
		u.ID = random("user_")
	}
	if u.Roles == nil {
		u.Roles = []string{}
	}
	if u.Permissions == nil {
		u.Permissions = []string{}
	}
	c.users[u.Email] = &u
	return u
}

// Disable disables a user: sign-ins and refreshes are refused with account_disabled, and
// Chabi no longer accepts the user's access tokens.
func (c *Chabi) Disable(email string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.users[email].Disabled = true
}

// AccessClaims are the claims of an access token for User, with the changes written over
// them; a nil claim is left out.
func (c *Chabi) AccessClaims(changes map[string]any) map[string]any {
	now := time.Now().Unix()
	return merge(map[string]any{
		"iss": c.Issuer, "sub": c.User.ID, "aud": []string{c.ClientID}, "exp": now + c.ttl(), "iat": now, "nbf": now,
		"jti": random("jti_"), "token_use": "access", "tid": tenantID, "client_id": c.ClientID, "sid": testSession, "email": c.User.Email,
		"roles": list(c.User.Roles), "permissions": list(c.User.Permissions),
	}, changes)
}

// SignAccessToken signs AccessClaims as Chabi does.
func (c *Chabi) SignAccessToken(changes map[string]any) string {
	return c.sign(c.Key(), c.AccessClaims(changes))
}

// SignIDToken signs an ID token for User, with the changes written over its claims.
func (c *Chabi) SignIDToken(changes map[string]any) string {
	return c.sign(c.Key(), c.idClaims(changes))
}

func (c *Chabi) idClaims(changes map[string]any) map[string]any {
	now := time.Now().Unix()
	return merge(map[string]any{
		"iss": c.Issuer, "sub": c.User.ID, "aud": []string{c.ClientID}, "exp": now + c.ttl(), "iat": now,
		"token_use": "id", "email": c.User.Email, "email_verified": true, "name": c.User.Name,
	}, changes)
}

func (c *Chabi) sign(key *Key, claims map[string]any) string {
	token, err := Sign(key, string(jwt.DefaultAlgorithm), nil, claims)
	if err != nil {
		panic(err) // the claims are the test's own and cannot be written as JSON
	}
	return token
}

func (c *Chabi) ttl() int64 { return int64(c.options.AccessTTL / time.Second) }

// list is a claim that is left out when it is empty, as in the tokens of Chabi.
func list(values []string) any {
	if len(values) == 0 {
		return nil
	}
	return values
}

func random(prefix string) string { return prefix + rand.Text() }

// answer is what a route answers: data in the envelope, plain as it is, an error in the
// envelope, or nothing but the status.
type answer struct {
	status  int
	data    map[string]any
	plain   any
	code    string
	message string
	details map[string]string
	header  map[string]string
}

func refuse(status int, code, message string) *answer {
	return &answer{status: status, code: code, message: message}
}

func (c *Chabi) serve(w http.ResponseWriter, r *http.Request) {
	text, err := io.ReadAll(r.Body)
	if err != nil {
		return // the caller went away
	}
	body, badBody := parseBody(r, text)
	entry := &Request{Method: r.Method, Path: r.URL.Path, URI: r.RequestURI, Header: r.Header.Clone(), Body: body}
	route := entry.Path

	c.mu.Lock()
	if token := str(body, "refresh_token"); token != "" {
		entry.Overlaps = slices.ContainsFunc(c.log, func(o *Request) bool {
			return o.Path == route && !o.Answered && str(o.Body, "refresh_token") == token
		})
	}
	c.log = append(c.log, entry)
	if route == JWKS {
		c.fetches++
	}
	stall, delay := c.keysStall, c.delays[route]
	c.mu.Unlock()

	if route == JWKS && stall != nil {
		c.wait(r.Context(), stall, 0)
		panic(http.ErrAbortHandler) // closes the connection with no answer
	}
	if delay > 0 && !c.wait(r.Context(), nil, delay) {
		return
	}

	c.mu.Lock()
	a := c.answer(r, body, badBody)
	dropped := c.drops[route] > 0
	if dropped {
		c.drops[route]--
	}
	entry.Answered, entry.Delivered, entry.Status, entry.Code = true, !dropped, a.status, a.code
	c.mu.Unlock()
	if dropped {
		panic(http.ErrAbortHandler)
	}
	a.write(w)
}

// wait waits for a time, or without one for until to close. It is false when the caller
// went away or the fake stops.
func (c *Chabi) wait(ctx context.Context, until <-chan struct{}, d time.Duration) bool {
	var timer <-chan time.Time
	if d > 0 {
		timer = time.After(d)
	}
	select {
	case <-until:
		return true
	case <-timer:
		return true
	case <-ctx.Done():
	case <-c.closing:
	}
	return false
}

func (a *answer) write(w http.ResponseWriter) {
	requestID := random("req_")
	var body any
	switch {
	case a.plain != nil:
		body = a.plain
	case a.code != "":
		e := map[string]any{"code": a.code, "message": a.message}
		if a.details != nil {
			e["details"] = a.details
		}
		body = map[string]any{"error": e, "meta": map[string]any{"request_id": requestID}}
	case a.data != nil:
		body = map[string]any{"data": a.data, "meta": map[string]any{"request_id": requestID}}
	}
	w.Header().Set("X-Request-ID", requestID)
	for name, value := range a.header {
		w.Header().Set(name, value)
	}
	if text, ok := body.(string); ok {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(a.status)
		io.WriteString(w, text)
		return
	}
	if body == nil {
		w.WriteHeader(a.status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(a.status)
	json.NewEncoder(w).Encode(body)
}

func isForm(r *http.Request) bool {
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return mediaType == "application/x-www-form-urlencoded"
}

// parseBody reads a JSON or form body; bad says that it is neither.
func parseBody(r *http.Request, text []byte) (body map[string]any, bad bool) {
	body = map[string]any{}
	if len(text) == 0 {
		return body, false
	}
	if isForm(r) {
		form, err := url.ParseQuery(string(text))
		for name := range form {
			body[name] = form.Get(name)
		}
		return body, err != nil
	}
	err := json.Unmarshal(text, &body)
	keepNumbers(text, body)
	return body, err != nil
}

func str(body map[string]any, name string) string {
	s, _ := body[name].(string)
	return s
}

// next takes the first entry of a route's list.
func next[T any](lists map[string][]T, route string) (first T, ok bool) {
	list := lists[route]
	if len(list) == 0 {
		return first, false
	}
	lists[route] = list[1:]
	return list[0], true
}

// members are what each JSON route reads. Chabi refuses a body with any other member
// (400 invalid_json; src/internal/httpapi/respond.go, decode), and so does the fake.
var members = map[string][]string{
	Register:          {"client_id", "client_secret", "email", "password", "name", "fields"},
	Me:                {"name", "fields"},
	InspectInvitation: {"client_id", "client_secret", "token"},
	AcceptInvitation:  {"client_id", "client_secret", "token", "password", "name", "fields"},
	Login:             {"client_id", "client_secret", "email", "password", "device_token"},
	LoginMFA: {
		"client_id", "client_secret", "mfa_token", "mfa_code", "webauthn_challenge_id", "webauthn_credential",
		"device_token", "remember_device",
	},
	Refresh:    {"client_id", "client_secret", "refresh_token"},
	Logout:     {"client_id", "client_secret", "refresh_token"},
	Introspect: {"client_id", "client_secret", "token"},
	Authorize: {
		"client_id", "redirect_uri", "response_type", "state", "scope", "nonce", "prompt", "max_age",
		"code_challenge", "code_challenge_method", "email", "password", "mfa_token", "mfa_code",
		"opaque_login_id", "ke3", "external_state", "external_code", "webauthn_challenge_id", "webauthn_credential",
		"passkey_challenge_id", "passkey_credential", "device_token", "remember_device",
	},
}

// answer carries out a request. The caller holds the lock.
func (c *Chabi) answer(r *http.Request, body map[string]any, badBody bool) *answer {
	route := r.URL.Path
	if f, ok := next(c.failures, route); ok {
		return &answer{status: f.status, code: f.Code, message: f.Message, details: f.Details, header: f.Header}
	}
	if to, ok := next(c.redirects, route); ok {
		return &answer{status: to.status, header: map[string]string{"Location": to.location}}
	}

	// Chabi does not read an empty body at logout.
	if known := members[route]; known != nil && !(route == Logout && r.ContentLength == 0) && r.Method != http.MethodGet {
		if contentType := r.Header.Get("Content-Type"); contentType != "" {
			if mediaType, _, err := mime.ParseMediaType(contentType); err != nil || mediaType != "application/json" {
				return refuse(400, "unsupported_media_type", "Content-Type must be application/json")
			}
		}
		if badBody || r.ContentLength == 0 {
			return refuse(400, "invalid_json", "request body must be a valid JSON object: malformed JSON")
		}
		for name := range body {
			if !slices.Contains(known, name) {
				return refuse(400, "invalid_json", fmt.Sprintf("request body must be a valid JSON object: unknown field %q", name))
			}
		}
	}

	handler := map[string]func(*http.Request, map[string]any) *answer{
		"GET " + JWKS:               c.jwks,
		"POST " + Register:          c.register,
		"POST " + Login:             c.login,
		"POST " + LoginMFA:          c.loginMFA,
		"POST " + Refresh:           c.refresh,
		"POST " + Logout:            c.logout,
		"POST " + Introspect:        c.introspect,
		"GET " + Me:                 c.me,
		"PATCH " + Me:               c.updateMe,
		"GET " + SignUpFields:       c.signUpFields,
		"POST " + Authorize:         c.authorize,
		"POST " + Token:             c.token,
		"POST " + InspectInvitation: c.inspectInvitation,
		"POST " + AcceptInvitation:  c.acceptInvitation,
	}[r.Method+" "+route]
	if handler == nil {
		if a := c.groups(r, body, badBody); a != nil {
			return a
		}
		switch route {
		case Redirect:
			return &answer{status: 307, header: map[string]string{"Location": Login}}
		case Garbage:
			return &answer{status: 200, plain: "not json"}
		}
		return refuse(404, "route_not_found", "no such route")
	}
	a := handler(r, body)
	if a.status < 300 {
		data := a.data
		if plain, ok := a.plain.(map[string]any); ok {
			data = plain
		}
		if data != nil {
			if change, ok := next(c.changes, route); ok {
				change(data)
			}
		}
	}
	return a
}

func (c *Chabi) jwks(*http.Request, map[string]any) *answer {
	if c.keysFail {
		return &answer{status: 503, plain: "upstream is down"}
	}
	return &answer{status: 200, plain: c.keySet(), header: map[string]string{"Cache-Control": "public, max-age=300"}}
}

func (c *Chabi) keySet() jwt.JWKS {
	var set jwt.JWKS
	for _, key := range c.keys {
		set.Keys = append(set.Keys, key.JWKs()...)
	}
	return set
}

// client identifies the application as Chabi does: the secret in HTTP Basic or in the
// body. With need, a public application is refused.
func (c *Chabi) client(r *http.Request, body map[string]any, need bool) *answer {
	id, secret := str(body, "client_id"), str(body, "client_secret")
	if user, password, ok := r.BasicAuth(); ok {
		id, secret = user, password
	}
	if id != c.ClientID || secret != c.ClientSecret || need && c.ClientSecret == "" {
		return refuse(401, "invalid_client", "client authentication failed")
	}
	return nil
}

func publicUser(u *User) map[string]any {
	return map[string]any{"id": u.ID, "email": u.Email, "name": u.Name, "email_verified": true, "status": "active", "fields": merge(map[string]any{}, u.Fields)}
}

func (c *Chabi) register(r *http.Request, body map[string]any) *answer {
	if refused := c.client(r, body, false); refused != nil {
		return refused
	}
	if len(str(body, "password")) < 8 {
		a := refuse(400, "validation_failed", "request validation failed")
		a.details = map[string]string{"password": "must be at least 8 characters"}
		return a
	}
	email := str(body, "email")
	if c.users[email] != nil {
		return refuse(409, "email_taken", "email is already registered")
	}
	values, refused := c.setFields(nil, body, true)
	if refused != nil {
		return refused
	}
	u := &User{ID: random("user_"), Email: email, Password: str(body, "password"), Name: str(body, "name"), Roles: []string{}, Permissions: []string{}, Fields: values}
	c.users[email] = u
	data := publicUser(u)
	data["email_verified"] = false
	return &answer{status: 201, data: data}
}

// signIn is the sign-in of login, login/mfa and authorize: a password, or an mfa_token
// with a code.
func (c *Chabi) signIn(email, password, mfaToken, mfaCode string) (*User, *answer) {
	if mfaToken != "" || mfaCode != "" {
		u := c.mfaTokens[mfaToken]
		if u == nil || u.Disabled {
			return nil, refuse(401, "invalid_mfa_token", "the MFA token is invalid or expired")
		}
		if mfaCode != u.MFACode {
			return nil, refuse(401, "invalid_mfa_code", "invalid MFA code")
		}
		delete(c.mfaTokens, mfaToken)
		return u, nil
	}
	u := c.users[email]
	if u == nil || u.Password != password {
		return nil, refuse(401, "invalid_credentials", "invalid email or password")
	}
	if u.Disabled { // said only to who knows the password
		return nil, refuse(403, "account_disabled", "account is disabled")
	}
	if u.MFACode != "" {
		token := random("mfa_")
		c.mfaTokens[token] = u
		a := refuse(401, "mfa_required", "multi-factor authentication is required")
		a.details = map[string]string{"mfa_token": token, "expires_in": "300"}
		return nil, a
	}
	return u, nil
}

func (c *Chabi) login(r *http.Request, body map[string]any) *answer {
	if refused := c.client(r, body, false); refused != nil {
		return refused
	}
	u, refused := c.signIn(str(body, "email"), str(body, "password"), "", "")
	return c.signedIn(u, refused, body)
}

func (c *Chabi) loginMFA(r *http.Request, body map[string]any) *answer {
	if refused := c.client(r, body, false); refused != nil {
		return refused
	}
	if str(body, "mfa_token") == "" {
		return refuse(401, "invalid_mfa_token", "the MFA token is invalid or expired")
	}
	u, refused := c.signIn("", "", str(body, "mfa_token"), str(body, "mfa_code"))
	return c.signedIn(u, refused, body)
}

func (c *Chabi) signedIn(u *User, refused *answer, body map[string]any) *answer {
	if refused != nil {
		return refused
	}
	data := c.issue(u, "")
	c.addDevice(data, str(body, "device_token"))
	data["user"] = publicUser(u)
	return &answer{status: 200, data: data}
}

// addDevice names the device of a sign-in: the one of a known device token, or a new one,
// whose token is shown this once.
func (c *Chabi) addDevice(data map[string]any, token string) {
	if !c.options.TrackDevices {
		return
	}
	if id := c.devices[token]; id != "" {
		data["device"] = map[string]any{"id": id}
		return
	}
	id, token := random("device_"), random("dev_")
	c.devices[token] = id
	data["device"] = map[string]any{"id": id, "token": token}
}

// issue makes the tokens of a new session, or the next ones of an old one.
func (c *Chabi) issue(u *User, sessionID string) map[string]any {
	if sessionID == "" {
		sessionID = random("session_")
		c.sessions[sessionID] = &session{user: u, live: true}
	}
	refresh := random("rt_")
	c.refreshTokens[refresh] = &refreshToken{sessionID: sessionID}
	access := c.sign(c.keys[len(c.keys)-1], c.AccessClaims(map[string]any{
		"sub": u.ID, "email": u.Email, "sid": sessionID, "roles": list(u.Roles), "permissions": list(u.Permissions),
	}))
	return map[string]any{
		"access_token": access, "token_type": "Bearer", "expires_in": c.ttl(),
		"refresh_token": refresh, "refresh_expires_in": 2592000, "session_id": sessionID,
	}
}

// spend uses a refresh token up. A second use and an unknown token are refused as Chabi
// refuses them, and so is a disabled user.
func (c *Chabi) spend(token string) (sessionID string, refused *answer) {
	invalid := refuse(401, "invalid_refresh_token", "invalid refresh token")
	entry := c.refreshTokens[token]
	if entry == nil {
		return "", invalid
	}
	s := c.sessions[entry.sessionID]
	if entry.used {
		s.live = false
		return "", refuse(401, "refresh_token_reused", "refresh token was already used; the session is revoked")
	}
	// From here on the token is spent, whatever the answer is (src/internal/service/auth.go, Refresh).
	entry.used = true
	if !s.live {
		return "", invalid
	}
	if s.user.Disabled {
		s.live = false
		return "", refuse(403, "account_disabled", "account is disabled")
	}
	return entry.sessionID, nil
}

func (c *Chabi) refresh(r *http.Request, body map[string]any) *answer {
	if refused := c.client(r, body, false); refused != nil {
		return refused
	}
	id, refused := c.spend(str(body, "refresh_token"))
	if refused != nil {
		return refused
	}
	return &answer{status: 200, data: c.issue(c.sessions[id].user, id)}
}

// logout ends the session of a refresh token or, without one, of the bearer token
// (src/internal/httpapi/handlers_auth.go, logout).
func (c *Chabi) logout(r *http.Request, body map[string]any) *answer {
	if str(body, "refresh_token") == "" {
		claims, _, refused := c.bearer(r)
		if refused != nil {
			return refused
		}
		c.sessions[claims.SessionID].live = false
		return &answer{status: 204}
	}
	if refused := c.client(r, body, false); refused != nil {
		return refused
	}
	if entry := c.refreshTokens[str(body, "refresh_token")]; entry != nil {
		c.sessions[entry.sessionID].live = false
	}
	return &answer{status: 204}
}

// claimsOf are the claims of an access token that Chabi signed, or nil.
func (c *Chabi) claimsOf(token string) *jwt.Claims {
	claims, err := jwt.Verify(token, c.keySet().KeyFunc(), jwt.Validation{Issuer: c.Issuer})
	if err != nil || claims.TokenUse != jwt.UseAccess {
		return nil
	}
	return claims
}

// liveUser is the user of a token whose session and user are in good standing, or nil. A
// token without a session has none (src/internal/service/auth.go, liveUser).
func (c *Chabi) liveUser(claims *jwt.Claims) *User {
	s := c.sessions[claims.SessionID]
	if s == nil || !s.live || s.user.ID != claims.Subject || claims.TenantID != tenantID || s.user.Disabled {
		return nil
	}
	return s.user
}

// bearer is the user access token of a request.
func (c *Chabi) bearer(r *http.Request) (*jwt.Claims, *User, *answer) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || token == "" {
		return nil, nil, refuse(401, "unauthenticated", "authentication is required")
	}
	if claims := c.claimsOf(token); claims != nil {
		if u := c.liveUser(claims); u != nil {
			return claims, u, nil
		}
	}
	return nil, nil, refuse(401, "invalid_token", "invalid or expired token")
}

func (c *Chabi) introspect(r *http.Request, body map[string]any) *answer {
	if refused := c.client(r, body, true); refused != nil {
		return refused
	}
	claims := c.claimsOf(str(body, "token"))
	// Every application of the token's tenant gets an answer (src/internal/service/auth.go, Introspect).
	// A token without a session is good only as the application's own.
	if claims == nil || claims.TenantID != tenantID ||
		claims.SessionID != "" && c.liveUser(claims) == nil || claims.SessionID == "" && claims.Subject != claims.ClientID {
		return &answer{status: 200, data: map[string]any{"active": false}}
	}
	data := map[string]any{
		"active": true, "sub": claims.Subject, "tid": claims.TenantID, "client_id": claims.ClientID,
		"sid": claims.SessionID, "email": claims.Email, "roles": claims.Roles, "permissions": claims.Permissions,
		"iss": claims.Issuer, "exp": claims.ExpiresAt, "iat": claims.IssuedAt,
	}
	maps.DeleteFunc(data, func(_ string, v any) bool { return v == "" })
	return &answer{status: 200, data: data}
}

func (c *Chabi) me(r *http.Request, _ map[string]any) *answer {
	_, u, refused := c.bearer(r)
	if refused != nil {
		return refused
	}
	return &answer{status: 200, data: profile(u)}
}

func profile(u *User) map[string]any {
	data := publicUser(u)
	data["roles"], data["permissions"] = u.Roles, u.Permissions
	return data
}

func (c *Chabi) authorize(_ *http.Request, body map[string]any) *answer {
	// The client ID in the body is all this route reads about the application, and an
	// unknown one is a bad request, not a failed authentication (src/internal/service/mfa.go,
	// checkAuthorizeRequest).
	if str(body, "client_id") != c.ClientID {
		return refuse(400, "invalid_client", "client_id does not name an active application")
	}
	if str(body, "response_type") != "code" {
		return refuse(400, "unsupported_response_type", "only response_type=code is supported")
	}
	if str(body, "code_challenge_method") != "S256" || str(body, "code_challenge") == "" {
		return refuse(400, "invalid_request", "code_challenge is required and code_challenge_method must be S256")
	}
	to, err := url.Parse(str(body, "redirect_uri"))
	if err != nil || to.Host == "" {
		return refuse(400, "invalid_redirect_uri", "redirect_uri is not registered for this application")
	}
	email, password, mfaToken, mfaCode := str(body, "email"), str(body, "password"), str(body, "mfa_token"), str(body, "mfa_code")
	// The second step takes the place of the first: a request with both is refused.
	if (mfaToken != "" || mfaCode != "") && (mfaToken == "" || email != "" || password != "") {
		return refuse(400, "invalid_request", "send mfa_token and mfa_code in place of email and password")
	}
	u, refused := c.signIn(email, password, mfaToken, mfaCode)
	if refused != nil {
		return refused
	}
	code, state := random("code_"), str(body, "state")
	c.codes[code] = &grant{
		user: u, redirectURI: str(body, "redirect_uri"), challenge: str(body, "code_challenge"),
		scope: str(body, "scope"), nonce: str(body, "nonce"),
	}
	query := to.Query()
	query.Set("code", code)
	query.Set("iss", c.Issuer)
	if state != "" {
		query.Set("state", state)
	}
	to.RawQuery = query.Encode()
	data := map[string]any{
		"code": code, "state": state, "redirect_uri": str(body, "redirect_uri"), "redirect_to": to.String(),
		"expires_in": 60, "iss": c.Issuer,
	}
	c.addDevice(data, str(body, "device_token"))
	return &answer{status: 200, data: data}
}

// token is the token endpoint: a form goes in, and the answers have the shapes of RFC 6749
// and no envelope.
func (c *Chabi) token(r *http.Request, body map[string]any) *answer {
	bad := func(status int, code, description string) *answer {
		return &answer{status: status, code: code, plain: map[string]any{"error": code, "error_description": description}}
	}
	if !isForm(r) {
		return bad(400, "invalid_request", "body must be application/x-www-form-urlencoded")
	}
	grantType := str(body, "grant_type")
	if !slices.Contains([]string{"authorization_code", "refresh_token", "client_credentials"}, grantType) {
		return bad(400, "unsupported_grant_type", "supported grants: authorization_code, refresh_token, client_credentials")
	}
	if c.client(r, body, grantType == "client_credentials") != nil {
		return bad(401, "invalid_client", "client authentication failed")
	}
	noStore := map[string]string{"Cache-Control": "no-store"}
	invalid := bad(400, "invalid_grant", "the authorization code or refresh token is invalid, expired or already used")
	switch grantType {
	case "client_credentials":
		access := c.sign(c.keys[len(c.keys)-1], c.AccessClaims(map[string]any{"sub": c.ClientID, "sid": nil, "email": nil, "roles": nil, "permissions": nil}))
		return &answer{status: 200, header: noStore, plain: map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": c.ttl()}}
	case "refresh_token":
		id, refused := c.spend(str(body, "refresh_token"))
		if refused != nil {
			return invalid
		}
		return &answer{status: 200, header: noStore, plain: c.issue(c.sessions[id].user, id)}
	}

	g := c.codes[str(body, "code")]
	delete(c.codes, str(body, "code")) // single use, whatever comes of it
	challenge := sha256.Sum256([]byte(str(body, "code_verifier")))
	if g == nil || g.user.Disabled || g.redirectURI != str(body, "redirect_uri") || g.challenge != base64.RawURLEncoding.EncodeToString(challenge[:]) {
		return invalid
	}
	tokens := c.issue(g.user, "")
	if g.scope != "" {
		tokens["scope"] = g.scope
	}
	if slices.Contains(strings.Fields(g.scope), "openid") {
		claims := map[string]any{"sub": g.user.ID, "email": g.user.Email, "name": g.user.Name, "sid": tokens["session_id"]}
		if g.nonce != "" {
			claims["nonce"] = g.nonce
		}
		tokens["id_token"] = c.sign(c.keys[len(c.keys)-1], c.idClaims(claims))
	}
	return &answer{status: 200, header: noStore, plain: tokens}
}
