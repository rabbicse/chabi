package chabi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// REST calls Chabi's REST API under CHABI_URL/api/v1 (CONTRACT.md section 10).
type REST struct {
	base  string // CHABI_URL without a trailing slash
	basic string // "Basic base64(client_id:client_secret)"
	http  *http.Client
}

// NewREST returns a REST client for the application with this client ID and
// secret. The secret only ever goes into the Authorization header of app calls.
func NewREST(chabiURL, clientID, clientSecret string) *REST {
	return &REST{base: strings.TrimRight(chabiURL, "/"), basic: basicAuth(clientID, clientSecret), http: httpClient()}
}

// basicAuth is the application's Authorization value (CONTRACT.md section 4.8).
func basicAuth(clientID, clientSecret string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(clientID+":"+clientSecret))
}

// httpClient is the HTTP client of the REST and GraphQL transports.
func httpClient() *http.Client {
	return &http.Client{
		Timeout: Timeout,
		// A redirect is not an answer Chabi gives; following one could send
		// the credentials somewhere else.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// setHeaders puts the call's credentials and the browser's agent and address
// on an HTTP request to Chabi, and nothing else of the browser's.
func setHeaders(req *http.Request, auth string, meta ClientMeta) {
	req.Header.Set("Authorization", auth)
	req.Header.Set("Accept", "application/json")
	// The browser's agent and address, so Chabi records the browser rather
	// than this backend. An empty User-Agent sends none.
	req.Header.Set("User-Agent", meta.UserAgent)
	if meta.ForwardedFor != "" {
		req.Header.Set("X-Forwarded-For", meta.ForwardedFor)
	}
}

func (c *REST) Name() string { return "rest" }

// call sends one request. auth is the whole Authorization header: the
// application's Basic credentials or the user's Bearer token, never both.
// When out is non-nil the answer's "data" member is decoded into it.
func (c *REST) call(ctx context.Context, method, path, auth string, meta ClientMeta, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return Upstream("the request could not be built")
	}
	setHeaders(req, auth, meta)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	res, err := c.http.Do(req)
	if err != nil {
		// Refused, reset or timed out: nothing came back from Chabi.
		return Unavailable()
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return Unavailable()
	}

	if res.StatusCode >= 400 {
		return readError(res.StatusCode, raw)
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return Upstream(fmt.Sprintf("Chabi answered %d", res.StatusCode))
	}
	if out == nil {
		return nil
	}
	var envelope struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil || len(envelope.Data) == 0 || string(envelope.Data) == "null" {
		return Upstream("Chabi's answer has no data")
	}
	if err := json.Unmarshal(envelope.Data, out); err != nil {
		return Upstream("Chabi's answer has an unexpected shape")
	}
	return nil
}

// readError reads Chabi's error body: {"error": {"code", "message", "details"}}.
func readError(status int, raw []byte) error {
	var body struct {
		Error *struct {
			Code    string                     `json:"code"`
			Message string                     `json:"message"`
			Details map[string]json.RawMessage `json:"details"`
		} `json:"error"`
	}
	if err := json.Unmarshal(raw, &body); err != nil || body.Error == nil || body.Error.Code == "" {
		// Not Chabi's body: a proxy in between answered.
		if status == 502 || status == 503 || status == 504 {
			return Unavailable()
		}
		return Upstream(fmt.Sprintf("Chabi answered %d without an error body", status))
	}
	return FromChabi(body.Error.Code, body.Error.Message, stringDetails(body.Error.Details))
}

// stringDetails reads Chabi's error details (REST and GraphQL) as strings;
// nil when there are none.
func stringDetails(raw map[string]json.RawMessage) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	details := make(map[string]string, len(raw))
	for k, v := range raw {
		var s string
		if json.Unmarshal(v, &s) != nil {
			s = string(v) // a number, say; the contract says strings
		}
		details[k] = s
	}
	return details
}

func bearer(access string) string { return "Bearer " + access }

func cut(ua string) string {
	if len(ua) > 512 {
		return ua[:512]
	}
	return ua
}

func (m ClientMeta) clean() ClientMeta {
	return ClientMeta{UserAgent: cut(m.UserAgent), ForwardedFor: m.ForwardedFor}
}

// restTokens is Chabi's token answer.
type restTokens struct {
	AccessToken      string `json:"access_token"`
	ExpiresIn        int64  `json:"expires_in"`
	RefreshToken     string `json:"refresh_token"`
	RefreshExpiresIn int64  `json:"refresh_expires_in"`
	SessionID        string `json:"session_id"`
}

func (t restTokens) tokens() (Tokens, error) { return complete(Tokens(t)) }

// complete refuses a token answer without the tokens the session needs, on
// every transport. An empty session ID is left to the backend (CONTRACT.md
// section 3).
func complete(t Tokens) (Tokens, error) {
	if t.AccessToken == "" || t.RefreshToken == "" || t.ExpiresIn <= 0 {
		return Tokens{}, Upstream("Chabi's token answer is incomplete")
	}
	return t, nil
}

func (c *REST) tokenCall(ctx context.Context, path string, meta ClientMeta, in any) (Tokens, error) {
	var t restTokens
	if err := c.call(ctx, http.MethodPost, path, c.basic, meta.clean(), in, &t); err != nil {
		return Tokens{}, err
	}
	return t.tokens()
}

func (c *REST) Register(ctx context.Context, r Register) (User, error) {
	in := map[string]string{"email": r.Email, "password": r.Password}
	if r.Name != "" {
		in["name"] = r.Name
	}
	var u struct {
		ID    string `json:"id"`
		Email string `json:"email"`
		Name  string `json:"name"`
	}
	if err := c.call(ctx, http.MethodPost, "/api/v1/auth/register", c.basic, MetaFrom(ctx).clean(), in, &u); err != nil {
		return User{}, err
	}
	return User(u), nil
}

func (c *REST) Login(ctx context.Context, email, password string, m ClientMeta) (Tokens, error) {
	return c.tokenCall(ctx, "/api/v1/auth/login", m, map[string]string{"email": email, "password": password})
}

func (c *REST) LoginMFA(ctx context.Context, mfaToken, code string, m ClientMeta) (Tokens, error) {
	return c.tokenCall(ctx, "/api/v1/auth/login/mfa", m, map[string]string{"mfa_token": mfaToken, "mfa_code": code})
}

func (c *REST) Refresh(ctx context.Context, refreshToken string, m ClientMeta) (Tokens, error) {
	return c.tokenCall(ctx, "/api/v1/auth/refresh", m, map[string]string{"refresh_token": refreshToken})
}

func (c *REST) Logout(ctx context.Context, refreshToken string, m ClientMeta) error {
	return c.call(ctx, http.MethodPost, "/api/v1/auth/logout", c.basic, m.clean(),
		map[string]string{"refresh_token": refreshToken}, nil)
}

func (c *REST) Introspect(ctx context.Context, token string) (Introspection, error) {
	var in struct {
		Active      bool     `json:"active"`
		Sub         string   `json:"sub"`
		Email       string   `json:"email"`
		Roles       []string `json:"roles"`
		Permissions []string `json:"permissions"`
		SID         string   `json:"sid"`
	}
	if err := c.call(ctx, http.MethodPost, "/api/v1/auth/introspect", c.basic, MetaFrom(ctx).clean(),
		map[string]string{"token": token}, &in); err != nil {
		return Introspection{}, err
	}
	return Introspection{Active: in.Active, Sub: in.Sub, Email: in.Email, Roles: in.Roles,
		Permissions: in.Permissions, SessionID: in.SID}, nil
}

func (c *REST) Me(ctx context.Context, access string) (Profile, error) {
	var p struct {
		ID          string   `json:"id"`
		Email       string   `json:"email"`
		Name        string   `json:"name"`
		Roles       []string `json:"roles"`
		Permissions []string `json:"permissions"`
	}
	if err := c.call(ctx, http.MethodGet, "/api/v1/users/me", bearer(access), MetaFrom(ctx).clean(), nil, &p); err != nil {
		return Profile{}, err
	}
	return Profile{Sub: p.ID, Email: p.Email, Name: p.Name, Roles: p.Roles, Permissions: p.Permissions}, nil
}

func (c *REST) Sessions(ctx context.Context, access string) ([]Session, error) {
	var list []struct {
		ID        string    `json:"id"`
		IP        string    `json:"ip"`
		UserAgent string    `json:"user_agent"`
		CreatedAt time.Time `json:"created_at"`
	}
	if err := c.call(ctx, http.MethodGet, "/api/v1/users/me/sessions?limit=100", bearer(access), MetaFrom(ctx).clean(), nil, &list); err != nil {
		return nil, err
	}
	out := make([]Session, len(list))
	for i, s := range list {
		out[i] = Session{ID: s.ID, IP: s.IP, UserAgent: s.UserAgent, CreatedAt: s.CreatedAt}
	}
	return out, nil
}

func (c *REST) RevokeSession(ctx context.Context, access, id string) error {
	return c.call(ctx, http.MethodDelete, "/api/v1/users/me/sessions/"+url.PathEscape(id), bearer(access), MetaFrom(ctx).clean(), nil, nil)
}

func (c *REST) MFA(ctx context.Context, access string) (MFAStatus, error) {
	var m struct {
		Enabled           bool `json:"enabled"`
		RecoveryCodesLeft int  `json:"recovery_codes_left"`
	}
	if err := c.call(ctx, http.MethodGet, "/api/v1/users/me/mfa", bearer(access), MetaFrom(ctx).clean(), nil, &m); err != nil {
		return MFAStatus{}, err
	}
	return MFAStatus(m), nil
}

func (c *REST) BeginTOTP(ctx context.Context, access, password string) (TOTPSetup, error) {
	var s struct {
		Secret     string `json:"secret"`
		OTPAuthURI string `json:"otpauth_uri"`
	}
	if err := c.call(ctx, http.MethodPost, "/api/v1/users/me/mfa/totp", bearer(access), MetaFrom(ctx).clean(),
		map[string]string{"password": password}, &s); err != nil {
		return TOTPSetup{}, err
	}
	return TOTPSetup(s), nil
}

func (c *REST) ConfirmTOTP(ctx context.Context, access, code string) ([]string, error) {
	var r struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	if err := c.call(ctx, http.MethodPost, "/api/v1/users/me/mfa/totp/confirm", bearer(access), MetaFrom(ctx).clean(),
		map[string]string{"mfa_code": code}, &r); err != nil {
		return nil, err
	}
	return r.RecoveryCodes, nil
}

// Compile-time check that REST implements Client.
var _ Client = (*REST)(nil)
