package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/fido"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/webauthn"
	"github.com/rabbicse/chabi/src/webauthn/softkey"
)

const (
	keyRPID     = "example.com"
	keyOrigin   = "https://app.example.com"
	keyRedirect = "https://app.example.com/callback"
)

// send is callRaw with request headers. It returns the status, the data and
// the error code.
func (in *instance) send(method, path, auth string, body any, headers ...string) (int, json.RawMessage, string) {
	in.t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, in.base+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	if id, secret, ok := strings.Cut(auth, ":"); ok {
		req.SetBasicAuth(id, secret)
	} else if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		in.t.Fatal(err)
	}
	defer res.Body.Close()
	var out struct {
		Data  json.RawMessage `json:"data"`
		Error *struct {
			Code    string            `json:"code"`
			Details map[string]string `json:"details"`
		} `json:"error"`
	}
	json.NewDecoder(res.Body).Decode(&out)
	code := ""
	if out.Error != nil {
		code = out.Error.Code
		if out.Error.Details["mfa_token"] != "" {
			out.Data, _ = json.Marshal(out.Error.Details)
		}
	}
	return res.StatusCode, out.Data, code
}

// want sends a request, checks the status and decodes the data into out.
func (in *instance) want(step string, status int, out any, method, path, auth string, body any, headers ...string) {
	in.t.Helper()
	got, data, code := in.send(method, path, auth, body, headers...)
	if got != status {
		in.t.Fatalf("%s: got %d %s, want %d", step, got, code, status)
	}
	if out != nil && json.Unmarshal(data, out) != nil {
		in.t.Fatalf("%s: unreadable data", step)
	}
}

// TestServerWebAuthn adds a security key and signs in with it, through
// /auth/login/mfa and /oauth/authorize, against the real verifier module and
// SQLite, wired as main wires them.
func TestServerWebAuthn(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{"CHABI_MFA_KEY": "an-mfa-secret-of-at-least-32-characters!"}
	in := start(t, dir, env, webauthn.Extension())
	rp := map[string]any{"webauthn_rp_id": keyRPID, "webauthn_origins": []string{keyOrigin}}

	var tenant, app, spa struct {
		ID           string `json:"id"`
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
		RPID         string `json:"webauthn_rp_id"`
	}
	in.want("tenant", 201, &tenant, "POST", "/api/v1/tenants", testAdminKey, map[string]any{"slug": "acme", "name": "Acme"})
	apps := "/api/v1/tenants/" + tenant.ID + "/applications"
	in.want("application", 201, &app, "POST", apps, testAdminKey, map[string]any{"name": "web"})
	in.want("relying party", 200, &app, "PATCH", apps+"/"+app.ID, testAdminKey, rp)
	in.want("public application", 201, &spa, "POST", apps, testAdminKey, map[string]any{"name": "spa", "type": "public",
		"redirect_uris": []string{keyRedirect}, "allowed_origins": []string{keyOrigin},
		"webauthn_rp_id": keyRPID, "webauthn_origins": []string{keyOrigin}})
	if app.RPID != keyRPID || spa.RPID != keyRPID {
		t.Fatal("the applications do not carry their relying party")
	}
	client := fmt.Sprint(app.ClientID, ":", app.ClientSecret)
	creds := map[string]any{"email": "ada@example.com", "password": "correct horse battery"}
	in.want("register", 201, nil, "POST", "/api/v1/auth/register", client, creds)
	var login struct {
		Access string `json:"access_token"`
	}
	in.want("sign in", 200, &login, "POST", "/api/v1/auth/login", client, creds)

	// Turn on MFA with an authenticator app.
	var setup struct{ Secret string }
	in.want("TOTP setup", 200, &setup, "POST", "/api/v1/users/me/mfa/totp", login.Access, map[string]any{"password": creds["password"]})
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil {
		t.Fatal(err)
	}
	step := testutil.TOTPStepNow(t, secret) // a step whose code is not also a later one's
	var recovery struct {
		Codes []string `json:"recovery_codes"`
	}
	in.want("TOTP confirm", 200, &recovery, "POST", "/api/v1/users/me/mfa/totp/confirm", login.Access,
		map[string]any{"mfa_code": security.TOTPCode(secret, step)})

	// Add an ES256 key with the next code.
	var reg struct {
		RegistrationID string               `json:"registration_id"`
		PublicKey      fido.CreationOptions `json:"public_key"`
	}
	in.want("add a key", 200, &reg, "POST", "/api/v1/users/me/mfa/webauthn", login.Access,
		map[string]any{"password": creds["password"], "mfa_code": security.TOTPCode(secret, step+1)})
	key := softkey.New(softkey.ES256)
	made, err := key.Create(keyOrigin, reg.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var added struct{ ID, Name string }
	in.want("confirm the key", 201, &added, "POST", "/api/v1/users/me/mfa/webauthn/confirm", login.Access,
		map[string]any{"registration_id": reg.RegistrationID, "name": "YubiKey", "credential": json.RawMessage(made)})
	var status struct {
		Keys int `json:"webauthn_credentials"`
	}
	in.want("MFA status", 200, &status, "GET", "/api/v1/users/me/mfa", login.Access, nil)
	if added.ID == "" || added.Name != "YubiKey" || status.Keys != 1 {
		t.Fatalf("added %+v; the status counts %d keys", added, status.Keys)
	}

	type challenge struct {
		ChallengeID string              `json:"challenge_id"`
		PublicKey   fido.RequestOptions `json:"public_key"`
	}
	answer := func(ch challenge) json.RawMessage {
		t.Helper()
		cred, err := key.Get(keyOrigin, ch.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		return cred
	}
	var token struct {
		Token string `json:"mfa_token"`
	}

	// Sign in with the key at /auth/login/mfa.
	in.want("password", 401, &token, "POST", "/api/v1/auth/login", client, creds)
	var ch challenge
	in.want("start with the key", 200, &ch, "POST", "/api/v1/auth/login/mfa/webauthn", client, map[string]any{"mfa_token": token.Token})
	var signedIn struct {
		Access string `json:"access_token"`
	}
	in.want("sign in with the key", 200, &signedIn, "POST", "/api/v1/auth/login/mfa", client, map[string]any{
		"mfa_token": token.Token, "webauthn_challenge_id": ch.ChallengeID, "webauthn_credential": answer(ch)})
	in.want("the new session", 200, nil, "GET", "/api/v1/users/me", signedIn.Access, nil)
	in.want("the same challenge again", 401, nil, "POST", "/api/v1/auth/login/mfa", client, map[string]any{
		"mfa_token": token.Token, "webauthn_challenge_id": ch.ChallengeID, "webauthn_credential": answer(ch)})

	// Sign in with the key at /oauth/authorize, from the browser app.
	verifier := "a-code-verifier-of-at-least-forty-three-characters"
	sum := sha256.Sum256([]byte(verifier))
	authorize := map[string]any{"client_id": spa.ClientID, "redirect_uri": keyRedirect, "response_type": "code",
		"state": "s", "code_challenge": base64.RawURLEncoding.EncodeToString(sum[:]), "code_challenge_method": "S256"}
	with := func(extra map[string]any) map[string]any {
		m := map[string]any{}
		for k, v := range authorize {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	in.want("authorize with the password", 401, &token, "POST", "/api/v1/oauth/authorize", "", with(creds), "Origin", keyOrigin)
	in.want("start from the browser", 200, &ch, "POST", "/api/v1/auth/login/mfa/webauthn", "",
		map[string]any{"client_id": spa.ClientID, "mfa_token": token.Token}, "Origin", keyOrigin)
	var az struct{ Code string }
	in.want("authorize with the key", 200, &az, "POST", "/api/v1/oauth/authorize", "", with(map[string]any{
		"mfa_token": token.Token, "webauthn_challenge_id": ch.ChallengeID, "webauthn_credential": answer(ch)}), "Origin", keyOrigin)
	form := url.Values{"grant_type": {"authorization_code"}, "client_id": {spa.ClientID}, "code": {az.Code},
		"redirect_uri": {keyRedirect}, "code_verifier": {verifier}}
	res, err := http.PostForm(in.base+"/api/v1/oauth/token", form)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 {
		t.Fatalf("exchanging the code returned %d", res.StatusCode)
	}

	// List, then remove.
	var keys []struct {
		ID       string     `json:"id"`
		LastUsed *time.Time `json:"last_used_at"`
	}
	in.want("list", 200, &keys, "GET", "/api/v1/users/me/mfa/webauthn", login.Access, nil)
	if len(keys) != 1 || keys[0].ID != added.ID || keys[0].LastUsed == nil {
		t.Fatalf("list: %+v", keys)
	}
	in.want("remove without the password", 401, nil, "POST", "/api/v1/users/me/mfa/webauthn/"+added.ID+"/remove", login.Access,
		map[string]any{"password": "not the password"})
	in.want("remove", 204, nil, "POST", "/api/v1/users/me/mfa/webauthn/"+added.ID+"/remove", login.Access,
		map[string]any{"password": creds["password"]})
	in.want("list after removing", 200, &keys, "GET", "/api/v1/users/me/mfa/webauthn", login.Access, nil)
	in.want("password after removing", 401, &token, "POST", "/api/v1/auth/login", client, creds)
	in.want("start without a key", 409, nil, "POST", "/api/v1/auth/login/mfa/webauthn", client, map[string]any{"mfa_token": token.Token})
	if len(keys) != 0 {
		t.Fatal("the key was not removed")
	}
	for _, s := range []string{reg.RegistrationID, reg.PublicKey.Challenge, ch.ChallengeID, ch.PublicKey.Challenge, string(made)} {
		if in.logged(s) {
			t.Fatal("a secret was logged")
		}
	}
	in.stop()

	// Without the extension, the routes are off.
	in = start(t, dir, env)
	for _, path := range []string{"/api/v1/users/me/mfa/webauthn", "/api/v1/auth/login/mfa/webauthn"} {
		if status, _, code := in.send("POST", path, client, map[string]any{}); status != 404 || code != "not_found" {
			t.Fatalf("%s without the extension: got %d %s, want 404 not_found", path, status, code)
		}
	}
	in.stop()
}
