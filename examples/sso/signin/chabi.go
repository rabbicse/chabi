package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Chabi calls Chabi's single sign-on endpoints from this server, with the
// sign-in app's credentials in HTTP Basic. It never sends an Origin header:
// Chabi refuses these calls when one is present.
type Chabi struct {
	base           string
	clientID       string
	clientSecret   string
	http           *http.Client
	maxAnswerBytes int64
}

func newChabi(baseURL, clientID, clientSecret string, hc *http.Client) *Chabi {
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	// A copy, so the caller's client is not changed: never follow a redirect,
	// which could carry the request body somewhere else.
	c := *hc
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Chabi{base: strings.TrimRight(baseURL, "/"), clientID: clientID, clientSecret: clientSecret,
		http: &c, maxAnswerBytes: 1 << 20}
}

// Credentials are what the user typed: an email and password, or the
// mfa_token from a 401 mfa_required answer with a code.
type Credentials struct {
	Email, Password, MFAToken, MFACode string
}

// Authorization is the SSOAuthorization answer.
type Authorization struct {
	Code         string    `json:"code"`
	State        string    `json:"state"`
	RedirectURI  string    `json:"redirect_uri"`
	RedirectTo   string    `json:"redirect_to"`
	ExpiresIn    int       `json:"expires_in"`
	Iss          string    `json:"iss"`
	SSOToken     string    `json:"sso_token"`
	AuthTime     time.Time `json:"auth_time"`
	SSOExpiresAt time.Time `json:"sso_expires_at"`
}

// ChabiError is an answer other than success, or no answer at all (Status 0).
// Code is Chabi's error code, or one of this app's own: chabi_unreachable,
// unexpected_response. RedirectTo is the app's address for the error, which
// Chabi gives with login_required, account_selection_required and
// consent_required; it is checked before anyone is sent there.
type ChabiError struct {
	Status     int
	Code       string
	MFAToken   string
	RedirectTo string
}

func (e *ChabiError) Error() string { return fmt.Sprintf("chabi: %d %s", e.Status, e.Code) }

// codeRE is what an error code looks like. Anything else is not shown or logged.
var codeRE = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// forwarded are the authorization request parameters this app passes on, as
// POST /api/v1/sso/authorize takes them.
var forwarded = []string{"client_id", "redirect_uri", "response_type", "state", "scope", "nonce",
	"prompt", "max_age", "code_challenge", "code_challenge_method"}

// Authorize asks for a code for the request in params, with the user's
// credentials, the browser's sso_token, or both.
func (c *Chabi) Authorize(ctx context.Context, params url.Values, cred Credentials, ssoToken string) (*Authorization, error) {
	body := map[string]any{}
	for _, k := range forwarded {
		if v, ok := params[k]; ok && len(v) > 0 {
			if k == "max_age" {
				body[k] = json.Number(v[0]) // checked to be digits when the request came in
			} else {
				body[k] = v[0]
			}
		}
	}
	for k, v := range map[string]string{"email": cred.Email, "password": cred.Password,
		"mfa_token": cred.MFAToken, "mfa_code": cred.MFACode, "sso_token": ssoToken} {
		if v != "" {
			body[k] = v
		}
	}
	var out struct {
		Data Authorization `json:"data"`
	}
	if err := c.call(ctx, "/api/v1/sso/authorize", body, http.StatusOK, &out); err != nil {
		return nil, err
	}
	return &out.Data, nil
}

// Logout ends the shared sign-in that ssoToken names.
func (c *Chabi) Logout(ctx context.Context, ssoToken string) error {
	return c.call(ctx, "/api/v1/sso/logout", map[string]any{"sso_token": ssoToken}, http.StatusNoContent, nil)
}

func (c *Chabi) call(ctx context.Context, path string, body any, want int, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(b))
	if err != nil {
		return &ChabiError{Code: "chabi_unreachable"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(c.clientID, c.clientSecret)
	res, err := c.http.Do(req)
	if err != nil {
		// The error text names the URL only; it is not passed on.
		return &ChabiError{Code: "chabi_unreachable"}
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, c.maxAnswerBytes))
	if err != nil {
		return &ChabiError{Status: res.StatusCode, Code: "unexpected_response"}
	}
	if res.StatusCode == want {
		if out == nil {
			return nil
		}
		if err := json.Unmarshal(raw, out); err != nil {
			return &ChabiError{Status: res.StatusCode, Code: "unexpected_response"}
		}
		return nil
	}
	var e struct {
		Error struct {
			Code    string            `json:"code"`
			Details map[string]string `json:"details"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &e) != nil || !codeRE.MatchString(e.Error.Code) {
		return &ChabiError{Status: res.StatusCode, Code: "unexpected_response"}
	}
	return &ChabiError{Status: res.StatusCode, Code: e.Error.Code,
		MFAToken: e.Error.Details["mfa_token"], RedirectTo: e.Error.Details["redirect_to"]}
}
