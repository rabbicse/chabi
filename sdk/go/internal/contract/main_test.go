package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/sdk/go/chabi"
	"github.com/rabbicse/chabi/sdk/go/internal/fakechabi"
)

// examples/verify.py checks the rest. It has no token of another application for /me/live.
func TestWhatTheContractScriptDoesNotAsk(t *testing.T) {
	c := fakechabi.NewWith(t, fakechabi.Options{ClientSecret: "client-secret"})
	client, err := chabi.NewConfidentialClient(chabi.ClientConfig{BaseURL: c.URL, ClientID: c.ClientID}, chabi.NewSecret("client-secret"))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := chabi.NewVerifier(chabi.VerifierConfig{Issuer: c.Issuer, Audience: []string{c.ClientID}})
	if err != nil {
		t.Fatal(err)
	}
	api := newAPI(client, verifier, c.ClientID)
	own := c.SignAccessToken(nil)
	foreign := c.SignAccessToken(map[string]any{"client_id": "app_other", "aud": []string{"app_other"}})
	if live, err := client.Introspect(t.Context(), chabi.NewSecret(foreign)); err != nil || !live.Active {
		t.Fatalf("Chabi does not call the token of the other application active (%v)", err)
	}
	for name, a := range map[string]struct {
		method, path, token, body string
		status                    int
		code                      string
	}{
		"own, live":                       {"GET", "/me/live", own, "", 200, ""},
		"another application's, live":     {"GET", "/me/live", foreign, "", 401, chabi.CodeInvalidToken},
		"another application's, offline":  {"GET", "/me", foreign, "", 401, chabi.CodeInvalidToken},
		"no token, live":                  {"GET", "/me/live", "", "", 401, chabi.CodeMissingToken},
		"a body that is no JSON":          {"POST", "/login", "", "x", 400, chabi.CodeInvalidJSON},
		"a body with a wrong type in it":  {"POST", "/login", "", `{"password":5}`, 400, chabi.CodeInvalidJSON},
		"a body that is too large":        {"POST", "/login", "", `{"email":"` + strings.Repeat("x", 1<<16) + `"}`, 400, chabi.CodeInvalidJSON},
		"no password":                     {"POST", "/login", "", `{"email":"a@example.com"}`, 400, chabi.CodeValidationFailed},
		"a refresh with an unknown token": {"POST", "/refresh", "", `{"refresh_token":"x"}`, 401, chabi.CodeInvalidRefreshToken},
	} {
		r := httptest.NewRequest(a.method, a.path, strings.NewReader(a.body))
		if a.token != "" {
			r.Header = http.Header{"Authorization": {"Bearer " + a.token}}
		}
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		var answer struct{ Error struct{ Code string } }
		if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil || w.Code != a.status || answer.Error.Code != a.code {
			t.Errorf("%s: got %d %q (%v), want %d %q", name, w.Code, answer.Error.Code, err, a.status, a.code)
		}
	}

	// Chabi gives no client ID with an inactive token, so the comparison of the client ID would
	// refuse that too. Here the answer has one, and only Active is left to tell.
	c.AlterNext(fakechabi.Introspect, func(data map[string]any) { data["active"] = false })
	for name, a := range map[string]struct {
		headers []string
		code    string
	}{
		"two tokens": {[]string{"Bearer " + own, "Bearer " + foreign}, chabi.CodeMissingToken},
		"inactive":   {[]string{"Bearer " + own}, chabi.CodeInvalidToken},
	} {
		r := httptest.NewRequest("GET", "/me/live", nil)
		r.Header["Authorization"] = a.headers
		w := httptest.NewRecorder()
		api.ServeHTTP(w, r)
		if w.Code != 401 || !strings.Contains(w.Body.String(), a.code) {
			t.Errorf("%s, live: got %d, want 401 %s", name, w.Code, a.code)
		}
	}
}
