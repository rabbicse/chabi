package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"example.com/chabi-sso-example/internal/web"
	"github.com/rabbicse/chabi/src/guard"
	"github.com/rabbicse/chabi/src/jwt"
)

// Chabi calls Chabi from this server: the token endpoint and sign-out with
// the app's credentials in HTTP Basic, userinfo with the access token.
type Chabi struct {
	base         string
	issuer       string
	clientID     string
	clientSecret string
	http         *http.Client
	guard        *guard.Guard
}

func newChabi(baseURL, issuer, clientID, clientSecret string, hc *http.Client) (*Chabi, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	// A copy, so the caller's client is not changed: never follow a redirect,
	// which could carry credentials somewhere else.
	c := *hc
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	base := strings.TrimRight(baseURL, "/")
	g, err := guard.New(guard.Config{Issuer: issuer, Audience: clientID,
		JWKSURL: base + "/.well-known/jwks.json", HTTPClient: &c})
	if err != nil {
		return nil, err
	}
	return &Chabi{base: base, issuer: issuer, clientID: clientID, clientSecret: clientSecret, http: &c, guard: g}, nil
}

// ChabiError is an answer other than success, or no answer at all (Status 0).
// Code is Chabi's error code or one of this app's own: chabi_unreachable,
// unexpected_response, invalid_id_token, invalid_access_token.
type ChabiError struct {
	Status int
	Code   string
}

func (e *ChabiError) Error() string { return fmt.Sprintf("chabi: %d %s", e.Status, e.Code) }

func asChabi(err error) *ChabiError {
	var ce *ChabiError
	if errors.As(err, &ce) {
		return ce
	}
	return &ChabiError{Code: "chabi_unreachable"}
}

// codeRE is what an error code looks like. Anything else is not shown or logged.
var codeRE = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

// Tokens is the token endpoint's answer (RFC 6749 JSON, not Chabi's envelope).
type Tokens struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
}

// challenge is the S256 code challenge for a PKCE verifier.
func challenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// Exchange trades an authorization code for tokens.
func (c *Chabi) Exchange(ctx context.Context, code, verifier, redirectURI string) (*Tokens, error) {
	return c.token(ctx, url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"code_verifier": {verifier}, "redirect_uri": {redirectURI}})
}

// Refresh trades a refresh token for new tokens (Chabi rotates the refresh token).
func (c *Chabi) Refresh(ctx context.Context, refreshToken string) (*Tokens, error) {
	return c.token(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}})
}

func (c *Chabi) token(ctx context.Context, form url.Values) (*Tokens, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/api/v1/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return nil, &ChabiError{Code: "chabi_unreachable"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(c.clientID, c.clientSecret)
	status, raw, err := c.do(req)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(raw, &e) != nil || !codeRE.MatchString(e.Error) {
			return nil, &ChabiError{Status: status, Code: "unexpected_response"}
		}
		return nil, &ChabiError{Status: status, Code: e.Error}
	}
	var t Tokens
	if json.Unmarshal(raw, &t) != nil || t.AccessToken == "" || t.RefreshToken == "" {
		return nil, &ChabiError{Status: status, Code: "unexpected_response"}
	}
	return &t, nil
}

// UserInfo asks Chabi about the user behind the access token and returns the
// HTTP status (0 when Chabi did not answer).
func (c *Chabi) UserInfo(ctx context.Context, accessToken string) int {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/api/v1/oauth/userinfo", nil)
	if err != nil {
		return 0
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	status, _, err := c.do(req)
	if err != nil {
		return 0
	}
	return status
}

// Logout ends this app's Chabi session: the app's credentials and the refresh
// token, which always answers 204 when the credentials are right.
func (c *Chabi) Logout(ctx context.Context, refreshToken string) error {
	b, err := json.Marshal(map[string]string{"refresh_token": refreshToken})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/api/v1/auth/logout", bytes.NewReader(b))
	if err != nil {
		return &ChabiError{Code: "chabi_unreachable"}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.SetBasicAuth(c.clientID, c.clientSecret)
	status, raw, err := c.do(req)
	if err != nil {
		return err
	}
	if status == http.StatusNoContent {
		return nil
	}
	var e struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &e) != nil || !codeRE.MatchString(e.Error.Code) {
		return &ChabiError{Status: status, Code: "unexpected_response"}
	}
	return &ChabiError{Status: status, Code: e.Error.Code}
}

func (c *Chabi) do(req *http.Request) (int, []byte, error) {
	res, err := c.http.Do(req)
	if err != nil {
		// The error text names the URL only; it is not passed on.
		return 0, nil, &ChabiError{Code: "chabi_unreachable"}
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return res.StatusCode, nil, &ChabiError{Status: res.StatusCode, Code: "unexpected_response"}
	}
	return res.StatusCode, raw, nil
}

// keys fetches Chabi's published keys for checking ID tokens.
func (c *Chabi) keys(ctx context.Context) (jwt.KeyFunc, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/.well-known/jwks.json", nil)
	if err != nil {
		return nil, &ChabiError{Code: "chabi_unreachable"}
	}
	status, raw, err := c.do(req)
	if err != nil {
		return nil, err
	}
	var set jwt.JWKS
	if status != http.StatusOK || json.Unmarshal(raw, &set) != nil {
		return nil, &ChabiError{Status: status, Code: "unexpected_response"}
	}
	return set.KeyFunc(), nil
}

// Verify checks the tokens from the token endpoint and returns the signed-in
// account. The ID token must be signed by Chabi for this app (issuer and
// audience) and be an ID token; when nonce is not empty (a sign-in, not a
// refresh) it must carry exactly that nonce. When sub is not empty (a
// refresh) the user must be the same. The access token is checked with guard,
// which also refuses an ID token in its place. A refresh answer may leave out
// the ID token; a sign-in may not.
func (c *Chabi) Verify(ctx context.Context, t *Tokens, nonce, sub string) (*Account, error) {
	a := &Account{AccessToken: t.AccessToken, RefreshToken: t.RefreshToken, Subject: sub}
	if t.IDToken != "" || nonce != "" {
		keys, err := c.keys(ctx)
		if err != nil {
			return nil, err
		}
		id, err := jwt.Verify(t.IDToken, keys, jwt.Validation{Issuer: c.issuer, Audience: c.clientID})
		if err != nil || !id.IsIDToken() || id.Subject == "" {
			return nil, &ChabiError{Status: http.StatusOK, Code: "invalid_id_token"}
		}
		if nonce != "" && !web.CSRFOK(nonce, id.Nonce) {
			return nil, &ChabiError{Status: http.StatusOK, Code: "invalid_id_token"}
		}
		if sub != "" && id.Subject != sub {
			return nil, &ChabiError{Status: http.StatusOK, Code: "invalid_id_token"}
		}
		a.Subject, a.Email = id.Subject, id.Email
	}
	at, err := c.guard.Verify(ctx, t.AccessToken)
	if err != nil || at.Subject != a.Subject {
		return nil, &ChabiError{Status: http.StatusOK, Code: "invalid_access_token"}
	}
	if a.Email == "" {
		a.Email = at.Email
	}
	return a, nil
}
