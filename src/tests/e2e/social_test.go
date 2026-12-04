package e2e

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

const socialRedirect = "https://app.e2e.test/social"

// TestSocial covers social sign-in as far as a real server process can go
// without a provider: configuring a provider, the shape of the start, the
// refusals that come before any provider call, and the routes being off
// without CHABI_SOCIAL_KEY. Full sign-ins run in process (cmd/chabi,
// TestServerSocial) against fake providers, because the real providers'
// endpoints are not configurable and are never called from tests.
func TestSocial(t *testing.T) {
	key := base64.StdEncoding.EncodeToString([]byte(randomHex(t, 16)))
	p := startProcess(t, map[string]string{"CHABI_SOCIAL_KEY": key})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	S := instance{"the server", p}
	c := &apiClient{t: t, http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	defer c.http.CloseIdleConnections()

	var tn struct{ ID string }
	slug := "social-" + randomHex(t, 6)
	c.want(ctx, "setup: create the tenant", S, "POST", "/api/v1/tenants", p.AdminKey,
		map[string]string{"slug": slug, "name": slug}, http.StatusCreated, &tn)
	var app struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	c.want(ctx, "setup: create the application", S, "POST", "/api/v1/tenants/"+tn.ID+"/applications", p.AdminKey,
		map[string]any{"name": "social-app", "type": "confidential", "redirect_uris": []string{socialRedirect}}, http.StatusCreated, &app)
	creds := func(kv ...string) map[string]string {
		m := map[string]string{"client_id": app.ClientID, "client_secret": app.ClientSecret}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	idp := "/api/v1/tenants/" + tn.ID + "/identity-providers"

	// Nothing is configured, so no start can work yet.
	if status, raw, _ := c.send(ctx, S, "POST", "/api/v1/auth/external/google/start", "", creds("redirect_uri", socialRedirect)); status != 409 ||
		errorCode(raw) != "provider_not_configured" {
		t.Fatalf("start before configuring: %d %s", status, errorCode(raw))
	}

	// Step 1: configure Google. The secret goes in and never comes out.
	const clientSecret = "e2e-google-client-secret-value"
	var view struct {
		Provider        string `json:"provider"`
		ClientSecretSet bool   `json:"client_secret_set"`
		AllowSignUp     bool   `json:"allow_sign_up"`
	}
	c.want(ctx, "step 1: configure google", S, "PUT", idp+"/google", p.AdminKey,
		map[string]any{"client_id": "e2e-client-id.apps.example", "client_secret": clientSecret, "enabled": true}, http.StatusOK, &view)
	if view.Provider != "google" || !view.ClientSecretSet || view.AllowSignUp {
		t.Fatalf("step 1: the configuration is %+v", view)
	}
	status, raw, _ := c.send(ctx, S, "GET", idp, p.AdminKey, nil)
	if status != http.StatusOK || strings.Contains(string(raw), clientSecret) || !strings.Contains(string(raw), `"client_secret_set":true`) {
		t.Fatalf("step 1: the list answered %d, or showed the secret", status)
	}

	// Step 2: the start names Google and carries the request's constraints.
	var st struct {
		AuthorizationURL string `json:"authorization_url"`
		State            string `json:"state"`
		ExpiresIn        int    `json:"expires_in"`
	}
	c.want(ctx, "step 2: start", S, "POST", "/api/v1/auth/external/google/start", "",
		creds("redirect_uri", socialRedirect), http.StatusOK, &st)
	if !strings.HasPrefix(st.AuthorizationURL, "https://accounts.google.com/o/oauth2/v2/auth?") || st.State == "" || st.ExpiresIn != 600 {
		t.Fatal("step 2: the start does not point at Google's authorization endpoint")
	}
	u, err := url.Parse(st.AuthorizationURL)
	if err != nil {
		t.Fatal("step 2: the authorization_url does not parse")
	}
	q := u.Query()
	if q.Get("client_id") != "e2e-client-id.apps.example" || q.Get("redirect_uri") != socialRedirect ||
		q.Get("response_type") != "code" || q.Get("scope") != "openid email profile" ||
		q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 || q.Get("nonce") == "" ||
		q.Get("state") != st.State {
		t.Fatalf("step 2: the authorization_url lacks a constraint: %v", q)
	}
	if strings.Contains(st.AuthorizationURL, clientSecret) || strings.Contains(st.AuthorizationURL, app.ClientSecret) {
		t.Fatal("step 2: the authorization_url carries a secret")
	}

	// Step 3: refusals that come before any provider call.
	if status, raw, _ := c.send(ctx, S, "POST", "/api/v1/auth/external/google/finish", "",
		creds("state", "chx_"+randomHex(t, 16), "code", "x")); status != 400 || errorCode(raw) != "invalid_external_state" {
		t.Fatalf("step 3: an unknown state: %d %s", status, errorCode(raw))
	}
	if status, raw, _ := c.send(ctx, S, "POST", "/api/v1/auth/external/google/start", "",
		creds("redirect_uri", "https://evil.example/cb")); status != 400 || errorCode(raw) != "invalid_redirect_uri" {
		t.Fatalf("step 3: an unregistered redirect_uri: %d %s", status, errorCode(raw))
	}
	if status, raw, _ := c.send(ctx, S, "POST", "/api/v1/auth/external/github/start", "",
		creds("redirect_uri", socialRedirect)); status != 409 || errorCode(raw) != "provider_not_configured" {
		t.Fatalf("step 3: a provider that is not configured: %d %s", status, errorCode(raw))
	}
	if status, _, _ := c.send(ctx, S, "POST", "/api/v1/auth/external/google/start", "",
		map[string]string{"client_id": app.ClientID, "client_secret": "wrong", "redirect_uri": socialRedirect}); status != 401 {
		t.Fatalf("step 3: a wrong client secret answered %d", status)
	}

	// Step 4: a second server, without the key, serves none of it.
	off := startProcess(t, nil)
	O := instance{"the server without the key", off}
	for _, rt := range [][2]string{
		{"POST", "/api/v1/auth/external/google/start"}, {"POST", "/api/v1/auth/external/google/finish"},
		{"GET", "/api/v1/users/me/external-identities"}, {"POST", "/api/v1/users/me/external-identities/google/start"},
		{"POST", "/api/v1/users/me/external-identities/google/finish"}, {"POST", "/api/v1/users/me/external-identities/x/remove"},
	} {
		var body any
		if rt[0] == "POST" {
			body = map[string]string{}
		}
		if status, raw, _ := c.send(ctx, O, rt[0], rt[1], "", body); status != 404 || errorCode(raw) != "not_found" {
			t.Errorf("step 4: %s %s answered %d %s without the key", rt[0], rt[1], status, errorCode(raw))
		}
	}
	if status, raw, _ := c.send(ctx, O, "PUT", "/api/v1/tenants/"+tn.ID+"/identity-providers/google", off.AdminKey,
		map[string]any{"client_id": "x", "client_secret": "y"}); status != 403 || errorCode(raw) != "social_login_unavailable" {
		t.Errorf("step 4: configuring without the key answered %d %s", status, errorCode(raw))
	}
}

// errorCode reads error.code of an error envelope.
func errorCode(raw []byte) string {
	var env struct {
		Error *struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &env) != nil || env.Error == nil {
		return ""
	}
	return env.Error.Code
}
