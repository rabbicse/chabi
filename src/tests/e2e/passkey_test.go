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

// These tests sign in with passkeys alone (new, not independently reviewed)
// against a real server process and the real WebAuthn verifier, using the
// software authenticator in src/webauthn/softkey to answer as a browser would.

// TestPasskeys registers an ES256 and an EdDSA passkey, signs in with each
// through /auth/passkey/finish and /oauth/authorize, checks that a passkey
// stands in for MFA, and checks that responses that must not verify are
// refused with 401 invalid_passkey.
func TestPasskeys(t *testing.T) {
	p := startProcess(t, map[string]string{"CHABI_PASSKEYS": "true", "CHABI_MFA_KEY": randomHex(t, 24)})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	S := instance{"the server", p}
	c := &apiClient{t: t, http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	defer c.http.CloseIdleConnections()

	rp := func(m map[string]any) map[string]any {
		m["webauthn_rp_id"], m["webauthn_origins"] = webauthnRPID, []string{webauthnOrigin}
		return m
	}
	var tn struct{ ID string }
	slug := "pk-" + randomHex(t, 6)
	c.want(ctx, "setup: create the tenant", S, "POST", "/api/v1/tenants", p.AdminKey,
		map[string]string{"slug": slug, "name": slug}, http.StatusCreated, &tn)
	var app struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	c.want(ctx, "setup: create the application", S, "POST", "/api/v1/tenants/"+tn.ID+"/applications", p.AdminKey,
		rp(map[string]any{"name": "pk-app", "type": "confidential"}), http.StatusCreated, &app)
	var spa struct {
		ClientID string `json:"client_id"`
	}
	c.want(ctx, "setup: create the public application", S, "POST", "/api/v1/tenants/"+tn.ID+"/applications", p.AdminKey,
		rp(map[string]any{"name": "pk-spa", "type": "public", "redirect_uris": []string{opaqueRedirect}}), http.StatusCreated, &spa)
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

	// Step 1: the user has MFA with an authenticator app, so a passkey must
	// stand in for it.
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
	if len(codes.Recovery) < 3 {
		t.Fatal("step 1: no recovery codes")
	}
	c.want(ctx, "step 1: the password alone now needs MFA", S, "POST", "/api/v1/auth/login", "",
		body("email", email, "password", password), http.StatusUnauthorized, nil)

	// Step 2: add an ES256 and an EdDSA passkey and one more ES256 passkey for
	// the refusal checks. Each needs the password and an MFA code: the next
	// app code once, then recovery codes.
	add := func(name, code string, key *softkey.Key) string {
		t.Helper()
		var reg struct {
			RegistrationID string               `json:"registration_id"`
			PublicKey      fido.CreationOptions `json:"public_key"`
		}
		c.want(ctx, "step 2: start adding "+name, S, "POST", "/api/v1/users/me/passkeys", first.Access,
			map[string]string{"password": password, "mfa_code": code}, http.StatusOK, &reg)
		handle, err := b64url.DecodeString(reg.PublicKey.User.ID)
		if err != nil || len(handle) == 0 {
			t.Fatalf("step 2: %s: the options carry no user handle", name)
		}
		key.UserHandle = handle
		key.CredProps = ptr(true)
		key.UserVerified = true
		made, err := key.Create(webauthnOrigin, reg.PublicKey)
		if err != nil {
			t.Fatalf("step 2: the authenticator refused the options for %s", name)
		}
		var added struct{ ID string }
		c.want(ctx, "step 2: confirm "+name, S, "POST", "/api/v1/users/me/passkeys/confirm", first.Access,
			map[string]any{"registration_id": reg.RegistrationID, "name": name, "credential": json.RawMessage(made)},
			http.StatusCreated, &added)
		if added.ID == "" {
			t.Fatalf("step 2: adding %s returned no ID", name)
		}
		return added.ID
	}
	es256, eddsa, spare := softkey.New(softkey.ES256), softkey.New(softkey.EdDSA), softkey.New(softkey.ES256)
	add("ES256 passkey", totpCode(secret, max(time.Now().Unix()/30, step+1)), es256)
	add("EdDSA passkey", codes.Recovery[0], eddsa)
	add("spare passkey", codes.Recovery[1], spare)
	var listed []struct {
		ID string `json:"id"`
	}
	c.want(ctx, "step 2: list", S, "GET", "/api/v1/users/me/passkeys", first.Access, nil, http.StatusOK, &listed)
	if len(listed) != 3 {
		t.Fatalf("step 2: the list has %d passkeys, want 3", len(listed))
	}

	type challenge struct {
		ChallengeID string              `json:"challenge_id"`
		PublicKey   fido.RequestOptions `json:"public_key"`
	}
	start := func(name string, req map[string]any) challenge {
		t.Helper()
		var ch challenge
		c.want(ctx, name+": start", S, "POST", "/api/v1/auth/passkey/start", "", req, http.StatusOK, &ch)
		if ch.ChallengeID == "" || len(ch.PublicKey.AllowCredentials) != 0 {
			t.Fatalf("%s: want a challenge that names no passkeys", name)
		}
		return ch
	}
	get := func(name, origin string, key *softkey.Key, ch challenge) json.RawMessage {
		t.Helper()
		cred, err := key.Get(origin, ch.PublicKey)
		if err != nil {
			t.Fatalf("%s: the authenticator refused the options", name)
		}
		return cred
	}
	refused := func(name string, key *softkey.Key, origin string) {
		t.Helper()
		ch := start(name, body())
		code, raw, ok := c.send(ctx, S, "POST", "/api/v1/auth/passkey/finish", "",
			body("challenge_id", ch.ChallengeID, "credential", get(name, origin, key, ch)))
		var out struct{ Error struct{ Code string } }
		if !ok || json.Unmarshal(raw, &out) != nil || code != http.StatusUnauthorized || out.Error.Code != "invalid_passkey" {
			t.Fatalf("%s: got %d, want 401 invalid_passkey", name, code)
		}
	}

	// Step 3: sign in with each passkey; MFA is not asked for.
	for name, key := range map[string]*softkey.Key{"ES256": es256, "EdDSA": eddsa} {
		ch := start("step 3: "+name, body())
		var out struct {
			tokenPair
			Error any `json:"error"`
		}
		c.want(ctx, "step 3: finish with "+name, S, "POST", "/api/v1/auth/passkey/finish", "",
			body("challenge_id", ch.ChallengeID, "credential", get("step 3: "+name, webauthnOrigin, key, ch)),
			http.StatusOK, &out)
		if out.Access == "" || out.Error != nil {
			t.Fatalf("step 3: %s: no tokens", name)
		}
		c.want(ctx, "step 3: the session from "+name, S, "GET", "/api/v1/users/me", out.Access, nil, http.StatusOK, nil)
	}

	// Step 4: sign in with a passkey through the authorization code flow.
	verifier := randomHex(t, 32)
	sum := sha256.Sum256([]byte(verifier))
	ch := start("step 4", map[string]any{"client_id": spa.ClientID})
	var az struct{ Code string }
	c.want(ctx, "step 4: authorize with the passkey", S, "POST", "/api/v1/oauth/authorize", "", map[string]any{
		"client_id": spa.ClientID, "redirect_uri": opaqueRedirect, "response_type": "code", "state": "s",
		"code_challenge": b64url.EncodeToString(sum[:]), "code_challenge_method": "S256",
		"passkey_challenge_id": ch.ChallengeID, "passkey_credential": get("step 4", webauthnOrigin, es256, ch),
	}, http.StatusOK, &az)
	access := exchangeCode(ctx, t, c, p, spa.ClientID, az.Code, verifier)
	c.want(ctx, "step 4: the session from the code", S, "GET", "/api/v1/users/me", access, nil, http.StatusOK, nil)

	// Step 5: responses that must not verify. The spare passkey is registered,
	// so each refusal is about the response, not an unknown passkey.
	goodHandle := spare.UserHandle
	spare.UserVerified = false
	refused("step 5: user not verified", spare, webauthnOrigin)
	spare.UserVerified = true
	refused("step 5: wrong origin", spare, "https://evil.e2e.test")
	spare.UserHandle = []byte("some other user's handle")
	refused("step 5: wrong user handle", spare, webauthnOrigin)

	// The spare passkey still works once answered correctly, so the refusals
	// above were about the responses.
	spare.UserHandle = goodHandle
	ch = start("step 5: control", body())
	c.want(ctx, "step 5: control sign-in", S, "POST", "/api/v1/auth/passkey/finish", "",
		body("challenge_id", ch.ChallengeID, "credential", get("step 5: control", webauthnOrigin, spare, ch)),
		http.StatusOK, nil)

	// A challenge works once.
	ch = start("step 6", body())
	cred := get("step 6", webauthnOrigin, es256, ch)
	c.want(ctx, "step 6: first answer", S, "POST", "/api/v1/auth/passkey/finish", "",
		body("challenge_id", ch.ChallengeID, "credential", cred), http.StatusOK, nil)
	c.want(ctx, "step 6: the same answer again", S, "POST", "/api/v1/auth/passkey/finish", "",
		body("challenge_id", ch.ChallengeID, "credential", cred), http.StatusUnauthorized, nil)
}

// TestPasskeysOff checks that a default server has no passkey routes.
func TestPasskeysOff(t *testing.T) {
	p := startProcess(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	c := &apiClient{t: t, http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	defer c.http.CloseIdleConnections()
	S := instance{"the server", p}
	c.want(ctx, "start", S, "POST", "/api/v1/auth/passkey/start", "", map[string]string{"client_id": "x"}, http.StatusNotFound, nil)
	c.want(ctx, "finish", S, "POST", "/api/v1/auth/passkey/finish", "", map[string]string{"client_id": "x"}, http.StatusNotFound, nil)
}

func ptr[T any](v T) *T { return &v }
