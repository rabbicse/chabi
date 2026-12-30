package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These tests run the TypeScript OPAQUE client (sdk/typescript/opaque, in Node
// with its WASM) against real server processes and the Go client of opaque_test.go.
// They run only when CHABI_TEST_OPAQUE_SDK names the package directory; `make
// test-interop` builds the package and sets it. They show that the clients
// work with Chabi's server and with each other, nothing more.

// opaqueSDK returns CHABI_TEST_OPAQUE_SDK. It skips the test when that is
// unset, and fails it when it is set but node is not on PATH or dist/index.js
// is missing.
func opaqueSDK(t *testing.T) string {
	t.Helper()
	sdk := os.Getenv("CHABI_TEST_OPAQUE_SDK")
	if sdk == "" {
		t.Skip("CHABI_TEST_OPAQUE_SDK is not set; run make test-interop")
	}
	if _, err := exec.LookPath("node"); err != nil {
		t.Fatal("CHABI_TEST_OPAQUE_SDK is set but node is not on PATH")
	}
	if _, err := os.Stat(filepath.Join(sdk, "dist", "index.js")); err != nil {
		t.Fatal("CHABI_TEST_OPAQUE_SDK is set but dist/index.js is missing; run npm run build")
	}
	return sdk
}

type tsRequest struct {
	Op          string         `json:"op"`
	BaseURL     string         `json:"baseUrl"`
	ClientID    string         `json:"clientId"`
	Email       string         `json:"email,omitempty"`
	Name        string         `json:"name,omitempty"`
	Password    string         `json:"password"`
	Token       string         `json:"token,omitempty"`
	AccessToken string         `json:"accessToken,omitempty"`
	Fields      map[string]any `json:"fields,omitempty"`
}

type tsResult struct {
	OK      bool              `json:"ok"`
	Status  int               `json:"status"`
	Code    string            `json:"code"`
	Details map[string]string `json:"details"`
	Data    json.RawMessage   `json:"data"`
}

// runTS runs one flow of the TypeScript client through interop/driver.mjs.
func runTS(ctx context.Context, t *testing.T, sdk string, req tsRequest) tsResult {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal("cannot encode the driver request")
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "node", filepath.Join(sdk, "interop", "driver.mjs"))
	cmd.Stdin = bytes.NewReader(body)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := stderr.String()
		if req.Password != "" {
			msg = strings.ReplaceAll(msg, req.Password, "[password]")
		}
		t.Fatalf("runTS %s: %v: %s", req.Op, err, msg)
	}
	var res tsResult
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &res); err != nil {
		t.Fatalf("runTS %s: the driver wrote no JSON result", req.Op)
	}
	return res
}

func TestOPAQUEInterop(top *testing.T) {
	// t is the running subtest: the helpers below use it, so a failure stops that
	// subtest only. Subtests run one after another.
	t := top
	sdk := opaqueSDK(t)
	p := startProcess(t, map[string]string{"CHABI_OPAQUE_KEY": opaqueKey(t), "CHABI_MFA_KEY": randomHex(t, 24)})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	S := instance{"the server", p}
	c := &apiClient{t: t, http: &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	defer c.http.CloseIdleConnections()
	o := &opaqueUser{t: t, c: c}
	sub := func(name string, f func()) {
		top.Run(name, func(st *testing.T) {
			t, c.t, o.t = st, st, st
			f()
		})
	}
	creds, spaID := opaqueSetup(ctx, t, c, S, p.AdminKey)

	newUser := func() (email, password string) {
		return "i-" + randomHex(t, 6) + "@e2e.test", randomHex(t, 16)
	}
	ts := func(req tsRequest) tsResult {
		t.Helper()
		req.BaseURL = p.HTTPURL
		if req.ClientID == "" {
			req.ClientID = spaID
		}
		return runTS(ctx, t, sdk, req)
	}
	mustOK := func(step string, r tsResult) {
		t.Helper()
		if !r.OK {
			t.Fatalf("%s: the TypeScript client failed with %d %s", step, r.Status, r.Code)
		}
	}
	mustFail := func(step string, r tsResult, status int, code string) {
		t.Helper()
		if r.OK || r.Status != status || r.Code != code {
			t.Fatalf("%s: got ok=%v %d %q, want %d %q", step, r.OK, r.Status, r.Code, status, code)
		}
	}
	signUp := func(email, password string) {
		t.Helper()
		r := ts(tsRequest{Op: "signUp", Email: email, Password: password})
		mustOK("TypeScript sign-up", r)
		var u struct{ Email string }
		if json.Unmarshal(r.Data, &u) != nil || u.Email != email {
			t.Fatal("TypeScript sign-up: the answer has another email")
		}
	}
	tsSignIn := func(email, password string) tsResult {
		return ts(tsRequest{Op: "signIn", Email: email, Password: password})
	}
	accessOf := func(step string, r tsResult) string {
		t.Helper()
		mustOK(step, r)
		var tok struct {
			Access string `json:"access_token"`
		}
		if json.Unmarshal(r.Data, &tok) != nil || tok.Access == "" {
			t.Fatalf("%s: no access_token", step)
		}
		return tok.Access
	}
	// goSignIn signs in with the Go client on the confidential application.
	goSignIn := func(step, email, password string, want int) tokenPair {
		t.Helper()
		l := o.start(ctx, step, S, creds(map[string]string{"email": email}), password)
		var tp tokenPair
		c.want(ctx, step+": finish", S, "POST", "/api/v1/auth/opaque/login/finish", "",
			creds(map[string]string{"login_id": l.ID, "ke3": l.KE3}), want, &tp)
		return tp
	}
	me := func(step, access string) {
		t.Helper()
		c.want(ctx, step, S, "GET", "/api/v1/users/me", access, nil, http.StatusOK, nil)
	}

	sub("ts_sign_up_go_sign_in", func() {
		email, pw := newUser()
		signUp(email, pw)
		tp := goSignIn("Go sign-in", email, pw, http.StatusOK)
		if tp.Access == "" {
			t.Fatal("Go sign-in: no access token")
		}
		me("Go session", tp.Access)
		accessOf("TypeScript sign-in", tsSignIn(email, pw))
	})

	sub("go_sign_up_ts_sign_in", func() {
		email, pw := newUser()
		o.register(ctx, "Go sign-up", S, S, "/api/v1/auth/opaque/register", "",
			creds(map[string]string{"email": email}), creds(nil), pw, http.StatusCreated, nil)
		r := tsSignIn(email, pw)
		mustOK("TypeScript sign-in", r)
		var d struct {
			User struct{ Email string }
		}
		if json.Unmarshal(r.Data, &d) != nil || d.User.Email != email {
			t.Fatal("TypeScript sign-in: the answer has another user")
		}
	})

	sub("ts_reset_go_sign_in", func() {
		email, pw := newUser()
		newPW := randomHex(t, 16)
		signUp(email, pw)
		c.want(ctx, "ask for a reset", S, "POST", "/api/v1/auth/password/forgot", "",
			creds(map[string]string{"email": email}), http.StatusAccepted, nil)
		token := waitForToken(ctx, t, p, "chp_")
		mustOK("TypeScript reset", ts(tsRequest{Op: "resetPassword", Token: token, Password: newPW}))
		goSignIn("Go sign-in with the new password", email, newPW, http.StatusOK)
		mustFail("TypeScript sign-in with the old password", tsSignIn(email, pw), http.StatusUnauthorized, "invalid_credentials")
	})

	sub("ts_accept_invitation_go_sign_in", func() {
		// A tenant of its own: the other subtests sign up, and this one closes sign-up.
		var tenant, role, inv struct {
			ID    string
			Token string
		}
		var app struct {
			ClientID string `json:"client_id"`
		}
		admin := func(step, method, path string, body any, want int, out any) {
			t.Helper()
			c.want(ctx, step, S, method, "/api/v1/tenants"+path, p.AdminKey, body, want, out)
		}
		slug := "invited-" + randomHex(t, 6)
		admin("create the tenant", "POST", "", map[string]any{"slug": slug, "name": slug}, http.StatusCreated, &tenant)
		admin("create the application", "POST", "/"+tenant.ID+"/applications",
			map[string]any{"name": "spa", "type": "public"}, http.StatusCreated, &app)
		admin("create the role", "POST", "/"+tenant.ID+"/roles", map[string]any{"name": "writer"}, http.StatusCreated, &role)
		admin("declare a field", "POST", "/"+tenant.ID+"/user-fields",
			map[string]any{"name": "team", "label": "Team", "type": "string", "edit": "user"}, http.StatusCreated, nil)
		admin("close sign-up", "PATCH", "/"+tenant.ID+"/policy", map[string]any{"sign_up": "invited"}, http.StatusOK, nil)

		email, pw := newUser()
		mustFail("sign-up", ts(tsRequest{Op: "signUp", ClientID: app.ClientID, Email: email, Password: pw}),
			http.StatusForbidden, "sign_up_closed")
		admin("invite", "POST", "/"+tenant.ID+"/invitations", map[string]any{"email": email, "name": "Grace",
			"role_ids": []string{role.ID}, "fields": map[string]any{"team": "Sales"}, "send_email": false}, http.StatusCreated, &inv)
		if inv.Token == "" {
			t.Fatal("the invitation has no token")
		}

		accept := tsRequest{Op: "acceptInvitation", ClientID: app.ClientID, Token: inv.Token, Password: pw,
			Name: "Grace Hopper", Fields: map[string]any{"team": "Research"}}
		r := ts(accept)
		mustOK("TypeScript acceptance", r)
		var u struct {
			Email, Name string
			Fields      map[string]any
		}
		if json.Unmarshal(r.Data, &u) != nil || u.Email != email || u.Name != "Grace Hopper" || u.Fields["team"] != "Research" {
			t.Fatal("TypeScript acceptance: the answer has another user")
		}
		mustFail("a second acceptance", ts(accept), http.StatusBadRequest, "invalid_verification_token")

		l := o.start(ctx, "Go sign-in", S, map[string]string{"client_id": app.ClientID, "email": email}, pw)
		var tp tokenPair
		c.want(ctx, "Go sign-in: finish", S, "POST", "/api/v1/auth/opaque/login/finish", "",
			map[string]string{"client_id": app.ClientID, "login_id": l.ID, "ke3": l.KE3}, http.StatusOK, &tp)
		var profile struct{ Roles []string }
		c.want(ctx, "Go session", S, "GET", "/api/v1/users/me", tp.Access, nil, http.StatusOK, &profile)
		if len(profile.Roles) != 1 || profile.Roles[0] != "writer" {
			t.Fatalf("Go session: the roles are %v, want the invitation's", profile.Roles)
		}
		accessOf("TypeScript sign-in", ts(tsRequest{Op: "signIn", ClientID: app.ClientID, Email: email, Password: pw}))
	})

	sub("ts_switch_go_sign_in", func() {
		email, pw := newUser()
		newPW := randomHex(t, 16)
		signUp(email, pw)
		access := accessOf("TypeScript sign-in", tsSignIn(email, pw))
		mustOK("TypeScript switch", ts(tsRequest{Op: "changePassword", AccessToken: access, Password: newPW}))
		goSignIn("Go sign-in with the new password", email, newPW, http.StatusOK)
	})

	sub("wrong_password", func() {
		email, pw := newUser()
		signUp(email, pw)
		mustFail("wrong password", tsSignIn(email, randomHex(t, 16)), http.StatusUnauthorized, "invalid_credentials")
		accessOf("right password", tsSignIn(email, pw))
	})

	sub("unknown_email", func() {
		email, _ := newUser()
		mustFail("sign-in", tsSignIn(email, randomHex(t, 16)), http.StatusUnauthorized, "invalid_credentials")
		mustFail("proof", ts(tsRequest{Op: "proveLogin", Email: email, Password: randomHex(t, 16)}),
			http.StatusUnauthorized, "invalid_credentials")
	})

	sub("replayed_ke3", func() {
		email, pw := newUser()
		signUp(email, pw)
		r := ts(tsRequest{Op: "proveLogin", Email: email, Password: pw})
		mustOK("TypeScript proof", r)
		var l struct {
			LoginID string `json:"loginId"`
			KE3     string `json:"ke3"`
		}
		if json.Unmarshal(r.Data, &l) != nil || l.LoginID == "" || l.KE3 == "" {
			t.Fatal("TypeScript proof: no loginId or ke3")
		}
		body := map[string]string{"client_id": spaID, "login_id": l.LoginID, "ke3": l.KE3}
		c.want(ctx, "finish", S, "POST", "/api/v1/auth/opaque/login/finish", "", body, http.StatusOK, nil)
		var e struct{ Error struct{ Code string } }
		status, raw, ok := c.send(ctx, S, "POST", "/api/v1/auth/opaque/login/finish", "", body)
		if !ok || json.Unmarshal(raw, &e) != nil || status != http.StatusUnauthorized || e.Error.Code != "invalid_credentials" {
			t.Fatalf("the same proof again returned %d %q, want 401 invalid_credentials", status, e.Error.Code)
		}
	})

	sub("locked_account", func() {
		email, pw := newUser()
		signUp(email, pw)
		for i := range 5 {
			mustFail("wrong password "+string(rune('1'+i)), tsSignIn(email, randomHex(t, 16)), http.StatusUnauthorized, "invalid_credentials")
		}
		mustFail("right password after five failures", tsSignIn(email, pw), http.StatusLocked, "account_locked")
	})

	sub("mfa_after_the_proof", func() {
		email, pw := newUser()
		signUp(email, pw)
		access := accessOf("TypeScript sign-in", tsSignIn(email, pw))
		var setup struct{ Secret string }
		c.want(ctx, "start MFA setup", S, "POST", "/api/v1/users/me/mfa/totp", access,
			map[string]string{}, http.StatusOK, &setup)
		secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
		if err != nil || len(secret) != 20 {
			t.Fatal("the server returned no usable secret")
		}
		step := totpStep(t, secret)
		c.want(ctx, "confirm MFA setup", S, "POST", "/api/v1/users/me/mfa/totp/confirm", access,
			map[string]string{"mfa_code": totpCode(secret, step)}, http.StatusOK, nil)
		r := tsSignIn(email, pw)
		mustFail("sign-in with MFA", r, http.StatusUnauthorized, "mfa_required")
		if r.Details["mfa_token"] == "" {
			t.Fatal("sign-in with MFA: no mfa_token in details")
		}
		next := max(time.Now().Unix()/30, step+1)
		c.want(ctx, "the code", S, "POST", "/api/v1/auth/login/mfa", "",
			map[string]string{"client_id": spaID, "mfa_token": r.Details["mfa_token"], "mfa_code": totpCode(secret, next)},
			http.StatusOK, nil)
	})

	sub("authorization_code", func() {
		email, pw := newUser()
		signUp(email, pw)
		r := ts(tsRequest{Op: "proveLogin", Email: email, Password: pw})
		mustOK("TypeScript proof", r)
		var l struct {
			LoginID string `json:"loginId"`
			KE3     string `json:"ke3"`
		}
		if json.Unmarshal(r.Data, &l) != nil || l.LoginID == "" || l.KE3 == "" {
			t.Fatal("TypeScript proof: no loginId or ke3")
		}
		verifier := randomHex(t, 32)
		sum := sha256.Sum256([]byte(verifier))
		var az struct{ Code string }
		c.want(ctx, "authorize", S, "POST", "/api/v1/oauth/authorize", "", map[string]string{
			"client_id": spaID, "redirect_uri": opaqueRedirect, "response_type": "code", "state": "s",
			"code_challenge": b64url.EncodeToString(sum[:]), "code_challenge_method": "S256",
			"opaque_login_id": l.LoginID, "ke3": l.KE3,
		}, http.StatusOK, &az)
		me("the session from the code", exchangeCode(ctx, t, c, p, spaID, az.Code, verifier))
	})

	sub("unicode_password", func() {
		email, _ := newUser()
		h := randomHex(t, 8)
		// Decomposed: a, o and a combining diaeresis. The Go client sends the composed form.
		signUp(email, "pa\u0308sswo\u0308rd-"+h)
		goSignIn("Go sign-in with the composed password", email, "p\u00e4ssw\u00f6rd-"+h, http.StatusOK)
	})
}
