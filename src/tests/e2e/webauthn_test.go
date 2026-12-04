package e2e

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/fido"
	"github.com/rabbicse/chabi/src/webauthn/softkey"
)

// These tests sign in with security keys (WebAuthn) against a real server
// process, using the software authenticator in src/webauthn/softkey to answer
// as a browser would.

const (
	webauthnRPID   = "e2e.test"
	webauthnOrigin = "https://app.e2e.test"
)

// TestWebAuthn turns on MFA, adds an ES256 and an EdDSA key, signs in with
// them through /auth/login/mfa and /oauth/authorize, lists them and removes
// one.
func TestWebAuthn(t *testing.T) {
	p := startProcess(t, map[string]string{"CHABI_MFA_KEY": randomHex(t, 24)})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	S := instance{"the server", p}
	c := &apiClient{t: t, http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	defer c.http.CloseIdleConnections()

	// Setup: a tenant with a confidential and a public application that share
	// one relying party.
	rp := func(m map[string]any) map[string]any {
		m["webauthn_rp_id"], m["webauthn_origins"] = webauthnRPID, []string{webauthnOrigin}
		return m
	}
	var tn struct{ ID string }
	slug := "keys-" + randomHex(t, 6)
	c.want(ctx, "setup: create the tenant", S, "POST", "/api/v1/tenants", p.AdminKey,
		map[string]string{"slug": slug, "name": slug}, http.StatusCreated, &tn)
	var app struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	c.want(ctx, "setup: create the application", S, "POST", "/api/v1/tenants/"+tn.ID+"/applications", p.AdminKey,
		rp(map[string]any{"name": "keys-app", "type": "confidential"}), http.StatusCreated, &app)
	var spa struct {
		ClientID string `json:"client_id"`
		RPID     string `json:"webauthn_rp_id"`
	}
	c.want(ctx, "setup: create the public application", S, "POST", "/api/v1/tenants/"+tn.ID+"/applications", p.AdminKey,
		rp(map[string]any{"name": "keys-spa", "type": "public", "redirect_uris": []string{opaqueRedirect}}), http.StatusCreated, &spa)
	if spa.RPID != webauthnRPID {
		t.Fatal("setup: the application does not carry its relying party")
	}
	body := func(kv ...any) map[string]any {
		m := map[string]any{"client_id": app.ClientID, "client_secret": app.ClientSecret}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	email, password := "u-"+randomHex(t, 6)+"@e2e.test", randomHex(t, 16)
	c.want(ctx, "setup: register", S, "POST", "/api/v1/auth/register", "",
		body("email", email, "password", password), http.StatusCreated, nil)
	var first tokenPair
	c.want(ctx, "setup: sign in", S, "POST", "/api/v1/auth/login", "",
		body("email", email, "password", password), http.StatusOK, &first)

	// Step 1: turn on MFA with an authenticator app.
	var setup struct{ Secret string }
	c.want(ctx, "step 1: start MFA setup", S, "POST", "/api/v1/users/me/mfa/totp", first.Access,
		map[string]string{"password": password}, http.StatusOK, &setup)
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil || len(secret) != 20 {
		t.Fatal("step 1: the server returned no usable secret")
	}
	step := time.Now().Unix() / 30
	var codes struct {
		Recovery []string `json:"recovery_codes"`
	}
	c.want(ctx, "step 1: confirm MFA setup", S, "POST", "/api/v1/users/me/mfa/totp/confirm", first.Access,
		map[string]string{"mfa_code": totpCode(secret, step)}, http.StatusOK, &codes)
	if len(codes.Recovery) != 10 {
		t.Fatal("step 1: no recovery codes")
	}

	// Step 2: add an ES256 key with the next app code and an EdDSA key with a
	// recovery code.
	add := func(name, code string, key *softkey.Key) string {
		t.Helper()
		var reg struct {
			RegistrationID string               `json:"registration_id"`
			PublicKey      fido.CreationOptions `json:"public_key"`
		}
		c.want(ctx, "step 2: start adding "+name, S, "POST", "/api/v1/users/me/mfa/webauthn", first.Access,
			map[string]string{"password": password, "mfa_code": code}, http.StatusOK, &reg)
		made, err := key.Create(webauthnOrigin, reg.PublicKey)
		if err != nil {
			t.Fatalf("step 2: the authenticator refused the options for %s", name)
		}
		var added struct{ ID string }
		c.want(ctx, "step 2: confirm "+name, S, "POST", "/api/v1/users/me/mfa/webauthn/confirm", first.Access,
			map[string]any{"registration_id": reg.RegistrationID, "name": name, "credential": json.RawMessage(made)},
			http.StatusCreated, &added)
		if added.ID == "" {
			t.Fatalf("step 2: adding %s returned no ID", name)
		}
		return added.ID
	}
	es256, eddsa := softkey.New(softkey.ES256), softkey.New(softkey.EdDSA)
	es256ID := add("ES256 key", totpCode(secret, max(time.Now().Unix()/30, step+1)), es256)
	add("EdDSA key", codes.Recovery[0], eddsa)
	var status struct {
		Keys int `json:"webauthn_credentials"`
	}
	c.want(ctx, "step 2: MFA status", S, "GET", "/api/v1/users/me/mfa", first.Access, nil, http.StatusOK, &status)
	if status.Keys != 2 {
		t.Fatalf("step 2: the status counts %d keys, want 2", status.Keys)
	}

	// mfaToken signs in with the password and returns the mfa_token.
	mfaToken := func(name string, path string, req map[string]any) string {
		t.Helper()
		code, raw, ok := c.send(ctx, S, "POST", path, "", req)
		var out struct {
			Error struct {
				Code    string
				Details struct {
					Token string `json:"mfa_token"`
				}
			}
		}
		if !ok || json.Unmarshal(raw, &out) != nil || code != http.StatusUnauthorized ||
			out.Error.Code != "mfa_required" || out.Error.Details.Token == "" {
			t.Fatalf("%s: got %d, want 401 mfa_required", name, code)
		}
		return out.Error.Details.Token
	}
	type challenge struct {
		ChallengeID string              `json:"challenge_id"`
		PublicKey   fido.RequestOptions `json:"public_key"`
	}
	// answer starts a sign-in with a key and returns the second step's fields.
	answer := func(name string, start map[string]any, token string, key *softkey.Key) map[string]any {
		t.Helper()
		start["mfa_token"] = token
		var ch challenge
		c.want(ctx, name+": start", S, "POST", "/api/v1/auth/login/mfa/webauthn", "", start, http.StatusOK, &ch)
		if len(ch.PublicKey.AllowCredentials) != status.Keys {
			t.Fatalf("%s: the challenge allows %d keys, want %d", name, len(ch.PublicKey.AllowCredentials), status.Keys)
		}
		cred, err := key.Get(webauthnOrigin, ch.PublicKey)
		if err != nil {
			t.Fatalf("%s: the authenticator refused the options", name)
		}
		return map[string]any{"mfa_token": token, "webauthn_challenge_id": ch.ChallengeID, "webauthn_credential": json.RawMessage(cred)}
	}

	// Step 3: sign in with the ES256 key at /auth/login/mfa. A challenge works once.
	token := mfaToken("step 3: password", "/api/v1/auth/login", body("email", email, "password", password))
	second := answer("step 3", body(), token, es256)
	var signedIn tokenPair
	c.want(ctx, "step 3: sign in with the key", S, "POST", "/api/v1/auth/login/mfa", "", body(
		"mfa_token", second["mfa_token"], "webauthn_challenge_id", second["webauthn_challenge_id"],
		"webauthn_credential", second["webauthn_credential"]), http.StatusOK, &signedIn)
	c.want(ctx, "step 3: the new session", S, "GET", "/api/v1/users/me", signedIn.Access, nil, http.StatusOK, nil)
	c.want(ctx, "step 3: the same answer again", S, "POST", "/api/v1/auth/login/mfa", "", body(
		"mfa_token", second["mfa_token"], "webauthn_challenge_id", second["webauthn_challenge_id"],
		"webauthn_credential", second["webauthn_credential"]), http.StatusUnauthorized, nil)

	// Step 4: sign in with the EdDSA key through the authorization code flow
	// of the public application.
	verifier := randomHex(t, 32)
	sum := sha256.Sum256([]byte(verifier))
	authorize := func(extra map[string]any) map[string]any {
		m := map[string]any{"client_id": spa.ClientID, "redirect_uri": opaqueRedirect, "response_type": "code",
			"state": "s", "code_challenge": b64url.EncodeToString(sum[:]), "code_challenge_method": "S256"}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	token = mfaToken("step 4: password", "/api/v1/oauth/authorize", authorize(map[string]any{"email": email, "password": password}))
	var az struct{ Code string }
	c.want(ctx, "step 4: authorize with the key", S, "POST", "/api/v1/oauth/authorize", "",
		authorize(answer("step 4", map[string]any{"client_id": spa.ClientID}, token, eddsa)), http.StatusOK, &az)
	access := exchangeCode(ctx, t, c, p, spa.ClientID, az.Code, verifier)
	c.want(ctx, "step 4: the session from the code", S, "GET", "/api/v1/users/me", access, nil, http.StatusOK, nil)

	// Step 5: list both keys, then remove the ES256 one. The EdDSA key still
	// signs in.
	var keys []struct {
		ID       string     `json:"id"`
		LastUsed *time.Time `json:"last_used_at"`
	}
	c.want(ctx, "step 5: list", S, "GET", "/api/v1/users/me/mfa/webauthn", first.Access, nil, http.StatusOK, &keys)
	if len(keys) != 2 || keys[0].LastUsed == nil || keys[1].LastUsed == nil {
		t.Fatal("step 5: the list does not show both keys as used")
	}
	c.want(ctx, "step 5: remove the ES256 key", S, "POST", "/api/v1/users/me/mfa/webauthn/"+es256ID+"/remove", first.Access,
		map[string]string{"password": password}, http.StatusNoContent, nil)
	c.want(ctx, "step 5: list after removing", S, "GET", "/api/v1/users/me/mfa/webauthn", first.Access, nil, http.StatusOK, &keys)
	status.Keys = 1
	if len(keys) != 1 || keys[0].ID == es256ID {
		t.Fatal("step 5: the key was not removed")
	}
	token = mfaToken("step 5: password", "/api/v1/auth/login", body("email", email, "password", password))
	second = answer("step 5", body(), token, eddsa)
	c.want(ctx, "step 5: sign in with the EdDSA key", S, "POST", "/api/v1/auth/login/mfa", "", body(
		"mfa_token", second["mfa_token"], "webauthn_challenge_id", second["webauthn_challenge_id"],
		"webauthn_credential", second["webauthn_credential"]), http.StatusOK, nil)
}
