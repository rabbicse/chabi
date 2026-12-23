package chabi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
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
	return &REST{
		base:  strings.TrimRight(chabiURL, "/"),
		basic: "Basic " + base64.StdEncoding.EncodeToString([]byte(clientID+":"+clientSecret)),
		http: &http.Client{
			Timeout: Timeout,
			// A redirect is not an answer Chabi gives; following one could send
			// the credentials somewhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// call sends one request. auth is the whole Authorization header: the
// application's Basic credentials or the user's Bearer token, never both.
// When out is non-nil the answer's "data" member is decoded into it.
func (c *REST) call(ctx context.Context, method, path, auth string, meta ClientMeta, in, out any) error {
	var body []byte
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = b
	}
	_, raw, _, err := c.send(ctx, method, path, auth, meta, body, nil)
	if err != nil {
		return err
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

// send sends one request with a JSON body (nil for none) and extra headers,
// and returns a 2xx answer's status, body and headers, or the error.
func (c *REST) send(ctx context.Context, method, path, auth string, meta ClientMeta, body []byte,
	extra map[string]string) (int, []byte, http.Header, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return 0, nil, nil, Upstream("the request could not be built")
	}
	req.Header.Set("Authorization", auth)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range extra {
		if v != "" {
			req.Header.Set(k, v)
		}
	}
	// The browser's agent and address, so Chabi records the browser rather
	// than this backend. An empty User-Agent sends none.
	req.Header.Set("User-Agent", meta.UserAgent)
	if meta.ForwardedFor != "" {
		req.Header.Set("X-Forwarded-For", meta.ForwardedFor)
	}

	res, err := c.http.Do(req)
	if err != nil {
		// Refused, reset or timed out: nothing came back from Chabi.
		return 0, nil, nil, Unavailable()
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return 0, nil, nil, Unavailable()
	}

	if res.StatusCode >= 400 {
		return 0, nil, nil, readError(res.StatusCode, raw)
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return 0, nil, nil, Upstream(fmt.Sprintf("Chabi answered %d", res.StatusCode))
	}
	return res.StatusCode, raw, res.Header, nil
}

// managePrefix is the only part of Chabi's API that Manage reaches.
const managePrefix = "/api/v1/tenants/"

// Manage calls the management API with the administrator's access token.
// The path must start with /api/v1/tenants/ and hold no dot segment; the
// backend's handlers build it from fixed templates.
func (c *REST) Manage(ctx context.Context, access string, r ManageRequest) (ManageResponse, error) {
	if !strings.HasPrefix(r.Path, managePrefix) || strings.Contains(r.Path, "?") || strings.Contains(r.Path, "#") {
		return ManageResponse{}, Upstream("not a management path")
	}
	for _, seg := range strings.Split(r.Path, "/") {
		if seg == "." || seg == ".." {
			return ManageResponse{}, Upstream("not a management path")
		}
	}
	path := r.Path
	if len(r.Query) > 0 {
		path += "?" + r.Query.Encode()
	}
	status, raw, h, err := c.send(ctx, r.Method, path, bearer(access), MetaFrom(ctx).clean(), r.Body,
		map[string]string{"If-Match": r.IfMatch, "Idempotency-Key": r.IdempotencyKey})
	if err != nil {
		return ManageResponse{}, err
	}
	if status != http.StatusNoContent && !json.Valid(raw) {
		return ManageResponse{}, Upstream("Chabi's answer is not JSON")
	}
	if status == http.StatusNoContent {
		raw = nil
	}
	return ManageResponse{Status: status, Body: raw, ETag: h.Get("ETag")}, nil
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
	var details map[string]string
	if len(body.Error.Details) > 0 {
		details = make(map[string]string, len(body.Error.Details))
		for k, v := range body.Error.Details {
			var s string
			if json.Unmarshal(v, &s) != nil {
				s = string(v) // a number, say; the contract says strings
			}
			details[k] = s
		}
	}
	return FromChabi(body.Error.Code, body.Error.Message, details)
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

func (t restTokens) tokens() (Tokens, error) {
	if t.AccessToken == "" || t.RefreshToken == "" || t.ExpiresIn <= 0 {
		return Tokens{}, Upstream("Chabi's token answer is incomplete")
	}
	return Tokens(t), nil
}

func (c *REST) tokenCall(ctx context.Context, path string, meta ClientMeta, in any) (Tokens, error) {
	var t restTokens
	if err := c.call(ctx, http.MethodPost, path, c.basic, meta.clean(), in, &t); err != nil {
		return Tokens{}, err
	}
	return t.tokens()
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
		TID         string   `json:"tid"`
		ClientID    string   `json:"client_id"`
	}
	if err := c.call(ctx, http.MethodPost, "/api/v1/auth/introspect", c.basic, MetaFrom(ctx).clean(),
		map[string]string{"token": token}, &in); err != nil {
		return Introspection{}, err
	}
	return Introspection{Active: in.Active, Sub: in.Sub, Email: in.Email, TenantID: in.TID, ClientID: in.ClientID,
		Roles: in.Roles, Permissions: in.Permissions, SessionID: in.SID}, nil
}

// Compile-time check that REST implements Client.
var _ Client = (*REST)(nil)
