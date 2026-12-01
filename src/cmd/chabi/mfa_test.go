package main

import (
	"encoding/base32"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/security"
)

// MFA keeps working after a restart. Without CHABI_MFA_KEY, or with a
// different one, the password alone must never be enough to sign in.
func TestServerMFA(t *testing.T) {
	dir := t.TempDir()
	key := map[string]string{"CHABI_MFA_KEY": "an-mfa-secret-of-at-least-32-characters!"}

	in := start(t, dir, key)
	_, tenant := in.call("POST", "/api/v1/tenants", testAdminKey, map[string]any{"slug": "acme", "name": "Acme"})
	_, app := in.call("POST", "/api/v1/tenants/"+tenant["id"].(string)+"/applications", testAdminKey, map[string]any{"name": "web"})
	client := fmt.Sprint(app["client_id"], ":", app["client_secret"])
	creds := map[string]any{"email": "ada@example.com", "password": "correct horse battery"}
	in.call("POST", "/api/v1/auth/register", client, creds)
	_, login := in.call("POST", "/api/v1/auth/login", client, creds)
	access := login["access_token"].(string)
	_, setup := in.call("POST", "/api/v1/users/me/mfa/totp", access, map[string]any{"password": creds["password"]})
	text, _ := setup["secret"].(string)
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(text)
	if err != nil || len(secret) != 20 {
		t.Fatal("setup returned no secret: CHABI_MFA_KEY does not reach the service")
	}
	code := security.TOTPCode(secret, security.TOTPStep(time.Now()))
	status, done := in.call("POST", "/api/v1/users/me/mfa/totp/confirm", access, map[string]any{"mfa_code": code})
	recovery, _ := done["recovery_codes"].([]any)
	if status != 200 || len(recovery) != 10 {
		t.Fatalf("turning MFA on returned %d and %d recovery codes", status, len(recovery))
	}
	for _, s := range []string{text, recovery[0].(string), key["CHABI_MFA_KEY"]} {
		if in.logged(s) {
			t.Fatal("a secret was logged")
		}
	}
	in.stop()

	// second signs in with both steps and returns the status of the last one.
	second := func(in *instance, recoveryCode any) (first, last int) {
		status, body := in.callRaw("POST", "/api/v1/auth/login", client, creds)
		e, _ := body["error"].(map[string]any)
		details, _ := e["details"].(map[string]any)
		if body["data"] != nil {
			t.Fatal("the password alone signed the user in")
		}
		last, _ = in.call("POST", "/api/v1/auth/login/mfa", client, map[string]any{"mfa_token": details["mfa_token"], "mfa_code": recoveryCode})
		return status, last
	}

	in = start(t, dir, key)
	if first, last := second(in, recovery[0]); first != 401 || last != 200 {
		t.Fatalf("after a restart: got %d then %d, want 401 then 200", first, last)
	}
	in.stop()

	in = start(t, dir, map[string]string{"CHABI_MFA_KEY": strings.Repeat("x", 40)})
	if first, last := second(in, recovery[1]); first != 401 || last != 500 {
		t.Fatalf("with another key: got %d then %d, want 401 then 500", first, last)
	}
	in.stop()

	in = start(t, dir, map[string]string{"CHABI_MFA_KEY": ""})
	if !in.logged("CHABI_MFA_KEY is not set") {
		t.Error("the server did not warn that MFA is unavailable")
	}
	if first, last := second(in, recovery[1]); first != 500 || last != 403 {
		t.Fatalf("without a key: got %d then %d, want 500 then 403", first, last)
	}
	in.stop()

	// None of the failures used the code up.
	in = start(t, dir, key)
	if first, last := second(in, recovery[1]); first != 401 || last != 200 {
		t.Fatalf("with the key restored: got %d then %d, want 401 then 200", first, last)
	}
	in.stop()
}
