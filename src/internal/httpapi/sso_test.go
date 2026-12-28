package httpapi_test

import (
	"encoding/base32"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// ssoSetup is a tenant with a confidential sign-in app (the tenant's sign-in
// app), a public target application with single sign-on on, and ada.
type ssoWorld struct {
	h                *harness
	tenantID, base   string
	signInID, signIn string // sign-in app id and "client_id:secret"
	target           string // target client_id
	targetID         string
	backend          string // the tenant's backend "client_id:secret"
}

func ssoSetup(t *testing.T, mod func(*httpapi.Config)) *ssoWorld {
	t.Helper()
	return ssoSetupWith(t, nil, mod)
}

// ssoSetupWith is ssoSetup with more service options.
func ssoSetupWith(t *testing.T, opt func(*service.Options), mod func(*httpapi.Config)) *ssoWorld {
	t.Helper()
	env := testutil.NewEnv(t, memory.New(), opt)
	cfg := httpapi.Config{AdminKey: adminKey, MetricsEnabled: true, Version: "test", OpenAPI: []byte("openapi: 3.0.3\n"),
		CORSAllowedOrigins: []string{"https://console.test"}}
	if mod != nil {
		mod(&cfg)
	}
	srv := httptest.NewServer(httpapi.New(env.Svc, cfg, testutil.Logger()))
	t.Cleanup(srv.Close)
	h := &harness{t: t, env: env, srv: srv}
	tid, backend, target := spaSetup(h)
	base := "/api/v1/tenants/" + tid
	app := h.expect(h.do("POST", base+"/applications", adminKey, M{"name": "signin"}), 201, "")
	w := &ssoWorld{h: h, tenantID: tid, base: base, signInID: app.get(t, "id"),
		signIn: app.get(t, "client_id") + ":" + app.get(t, "client_secret"), target: target, backend: backend}
	list := h.expect(h.do("GET", base+"/applications", adminKey, nil), 200, "")
	var apps []struct {
		ID       string `json:"id"`
		ClientID string `json:"client_id"`
	}
	json.Unmarshal(list.Body.Data, &apps)
	for _, a := range apps {
		if a.ClientID == target {
			w.targetID = a.ID
		}
	}
	h.expect(h.do("PUT", "/api/v1/tenants/"+tid+"/sso-application", adminKey, M{"application_id": w.signInID}), 204, "")
	h.expect(h.do("PUT", base+"/applications/"+w.targetID+"/sso", adminKey, M{"enabled": true}), 204, "")
	return w
}

func (w *ssoWorld) body(extra M) M {
	m := M{}
	for k, v := range authParams(w.target) {
		m[k] = v[0]
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func (w *ssoWorld) authorize(extra M, headers ...string) response {
	w.h.t.Helper()
	return w.h.do("POST", "/api/v1/sso/authorize", w.signIn, w.body(extra), headers...)
}

// sessionFlags returns from_shared_sign_in of every session of the tenant.
func (w *ssoWorld) sessionFlags() (shared, own int) {
	w.h.t.Helper()
	r := w.h.expect(w.h.do("GET", w.base+"/sessions", adminKey, nil), 200, "")
	var list []map[string]any
	json.Unmarshal(r.Body.Data, &list)
	for _, s := range list {
		v, ok := s["from_shared_sign_in"].(bool)
		if !ok {
			w.h.t.Fatalf("session lacks a boolean from_shared_sign_in: %v", s)
		}
		if s["application_id"] != w.targetID {
			continue
		}
		if v {
			shared++
		} else {
			own++
		}
	}
	return
}

func decodeObj(t *testing.T, r response) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(r.Body.Data, &m); err != nil {
		t.Fatalf("not an object: %s", r.Raw)
	}
	return m
}

func TestSSOFlowREST(t *testing.T) {
	w := ssoSetup(t, nil)
	h := w.h

	first := h.expect(w.authorize(M{"email": "ada@example.com", "password": password}), 200, "")
	got := decodeObj(t, first)
	tok, _ := got["sso_token"].(string)
	if !strings.HasPrefix(tok, "chso_") || got["code"] == "" || got["code"] == nil || got["auth_time"] == nil {
		t.Fatalf("bad sign-in answer: %s", first.Raw)
	}

	second := h.expect(w.authorize(M{"sso_token": tok}), 200, "")
	again := decodeObj(t, second)
	if _, has := again["sso_token"]; has {
		t.Fatalf("sso_token came back after a token-only call: %s", second.Raw)
	}
	code, _ := again["code"].(string)
	if code == "" {
		t.Fatalf("no code: %s", second.Raw)
	}

	status, tokens := h.token(exchange(w.target, code), "")
	if status != 200 || tokens["access_token"] == nil {
		t.Fatalf("code exchange: %d %v", status, tokens)
	}

	// A normal sign-in is not from a shared sign-in.
	signIn(t, h, w.target)
	if shared, own := w.sessionFlags(); shared != 2 || own != 1 {
		t.Fatalf("sessions from shared sign-in = %d, own = %d; want 2 and 1", shared, own)
	}

	h.expect(h.do("POST", "/api/v1/sso/logout", w.signIn, M{"sso_token": tok}), 204, "")
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {w.target}, "refresh_token": {tokens["refresh_token"].(string)}}
	if status, body := h.token(refresh, ""); status == 200 || body["error"] != "invalid_grant" {
		t.Fatalf("refresh after the shared logout: %d %v; want invalid_grant", status, body)
	}
	h.expect(w.authorize(M{"sso_token": tok}), 400, "login_required")

	ev := h.expect(h.do("GET", w.base+"/audit-events?limit=100", adminKey, nil), 200, "")
	if strings.Contains(ev.Raw, "chso_") {
		t.Fatalf("an sso_token reached the audit log: %s", ev.Raw)
	}
}

func TestSSOOriginRefusedREST(t *testing.T) {
	w := ssoSetup(t, nil)
	h := w.h
	h.expect(w.authorize(M{"email": "ada@example.com", "password": password}, "Origin", "https://app.example.com"), 403, "origin_not_allowed")
	// A wrong secret with an Origin is still origin_not_allowed, not invalid_client.
	id, _, _ := strings.Cut(w.signIn, ":")
	h.expect(h.do("POST", "/api/v1/sso/authorize", id+":wrong-secret", w.body(M{"email": "ada@example.com", "password": password}), "Origin", "https://app.example.com"), 403, "origin_not_allowed")
	h.expect(h.do("POST", "/api/v1/sso/logout", w.signIn, M{"sso_token": "chso_x"}, "Origin", "https://app.example.com"), 403, "origin_not_allowed")
}

// A user with TOTP gets the same mfa_required answer as from /oauth/authorize,
// and finishes the sign-in with the mfa_token and a code.
func TestSSOMFAREST(t *testing.T) {
	w := ssoSetupWith(t, func(o *service.Options) { o.MFAKey = strings.Repeat("m", 32) }, nil)
	h := w.h
	login := h.expect(h.do("POST", "/api/v1/auth/login", w.backend, M{"email": "ada@example.com", "password": password}), 200, "")
	access := login.get(t, "access_token")
	setup := h.expect(h.do("POST", mfaPath+"/totp", access, M{"password": password}), 200, "")
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.get(t, "secret"))
	if err != nil || len(secret) == 0 {
		t.Fatalf("no usable TOTP secret: %s", setup.Raw)
	}
	code := func() string { return testutil.TOTP(h.env.Clock, secret) }
	h.expect(h.do("POST", mfaPath+"/totp/confirm", access, M{"mfa_code": code()}), 200, "")
	h.env.Clock.Advance(time.Minute)

	r := h.expect(w.authorize(M{"email": "ada@example.com", "password": password}), 401, "mfa_required")
	token := r.Body.Error.Details["mfa_token"]
	if token == "" || len(r.Body.Data) != 0 {
		t.Fatalf("want only an mfa_token: %s", r.Raw)
	}
	done := decodeObj(t, h.expect(w.authorize(M{"mfa_token": token, "mfa_code": code()}), 200, ""))
	if tok, _ := done["sso_token"].(string); !strings.HasPrefix(tok, "chso_") {
		t.Fatalf("no sso_token after the second factor: %v", done)
	}
}

func TestSSOAuthorizeNeedsSignInAppCredentials(t *testing.T) {
	w := ssoSetup(t, nil)
	id, secret, _ := strings.Cut(w.signIn, ":")
	// The sign-in app's credentials in client_id and client_secret name the
	// target application; they do not authenticate the sign-in app.
	b := w.body(M{"email": "ada@example.com", "password": password, "client_id": id, "client_secret": secret})
	r := w.h.do("POST", "/api/v1/sso/authorize", "", b)
	w.h.expect(r, 400, "invalid_json") // unknown fields are refused
	delete(b, "client_secret")
	w.h.expect(w.h.do("POST", "/api/v1/sso/authorize", "", b), 401, "invalid_client")
	// The sign_in_* fields do authenticate it.
	b = w.body(M{"email": "ada@example.com", "password": password, "sign_in_client_id": id, "sign_in_client_secret": secret})
	w.h.expect(w.h.do("POST", "/api/v1/sso/authorize", "", b), 200, "")
	// A wrong secret does not.
	b["sign_in_client_secret"] = "nope"
	w.h.expect(w.h.do("POST", "/api/v1/sso/authorize", "", b), 401, "invalid_client")
}

func TestSSOAdminRoutes(t *testing.T) {
	w := ssoSetup(t, nil)
	h := w.h
	// A tenant administrator cannot set the sign-in app.
	adminID, adminTok, _ := h.user(w.signIn, "boss@example.com")
	h.makeAdmin(w.tenantID, adminID)
	h.expect(h.do("PUT", "/api/v1/tenants/"+w.tenantID+"/sso-application", adminTok, M{"application_id": w.signInID}), 403, "forbidden")
	h.expect(h.do("PUT", "/api/v1/tenants/"+w.tenantID+"/sso-application", adminKey, M{}), 400, "invalid_request")
	// But can turn single sign-on on an application on and off.
	h.expect(h.do("PUT", w.base+"/applications/"+w.targetID+"/sso", adminTok, M{"enabled": true}), 204, "")
	h.expect(h.do("PUT", w.base+"/applications/"+w.targetID+"/sso", adminTok, M{}), 400, "invalid_request")

	r := h.expect(w.authorize(M{"email": "ada@example.com", "password": password}), 200, "")
	tok := decodeObj(t, r)["sso_token"].(string)
	again := h.expect(w.authorize(M{"sso_token": tok}), 200, "")
	status, tokens := h.token(exchange(w.target, decodeObj(t, again)["code"].(string)), "")
	if status != 200 {
		t.Fatalf("code exchange: %d %v", status, tokens)
	}
	// Ending the user's shared sign-ins ends this one.
	adaID := ""
	users := h.expect(h.do("GET", w.base+"/users", adminKey, nil), 200, "")
	var list []struct{ ID, Email string }
	json.Unmarshal(users.Body.Data, &list)
	for _, u := range list {
		if u.Email == "ada@example.com" {
			adaID = u.ID
		}
	}
	if adaID == "" {
		t.Fatalf("ada not found: %s", users.Raw)
	}
	h.expect(h.do("DELETE", w.base+"/users/"+adaID+"/sso-sessions", adminTok, nil), 204, "")
	h.expect(w.authorize(M{"sso_token": tok}), 400, "login_required")
	// The session the shared sign-in opened is revoked too.
	refresh := url.Values{"grant_type": {"refresh_token"}, "client_id": {w.target}, "refresh_token": {tokens["refresh_token"].(string)}}
	if status, body := h.token(refresh, ""); status == 200 || body["error"] != "invalid_grant" {
		t.Fatalf("refresh after the user's shared sign-ins were ended: %d %v; want invalid_grant", status, body)
	}
}

func TestSSOThrottled(t *testing.T) {
	w := ssoSetup(t, nil)
	// A second server on the same service, with a budget of one request per
	// address; the setup above spent nothing from it. Its clock stands still,
	// so a slow run does not refill the budget between two calls.
	clock := testutil.NewClock()
	limiter := ratelimit.New(60, 1)
	limiter.SetClock(clock.Now)
	h := &harness{t: t, env: w.h.env, srv: newServer(t, w.h.env, func(c *httpapi.Config) { c.Limiter = limiter })}
	h.expect(h.do("POST", "/api/v1/sso/logout", w.signIn, M{"sso_token": "chso_none"}), 204, "")
	r := h.expect(h.do("POST", "/api/v1/sso/logout", w.signIn, M{"sso_token": "chso_none"}), 429, "rate_limited")
	if r.Header.Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
	// A sign-in spends the same budget, so passwords cannot be guessed here.
	h.expect(h.do("POST", "/api/v1/sso/authorize", w.signIn, w.body(M{"email": "ada@example.com", "password": password})), 429, "rate_limited")
	// With time the budget refills.
	clock.Advance(time.Minute)
	h.expect(h.do("POST", "/api/v1/sso/logout", w.signIn, M{"sso_token": "chso_none"}), 204, "")
}

// An administrator of one tenant cannot use the new routes on another tenant.
func TestSSOCrossTenantREST(t *testing.T) {
	w := ssoSetup(t, nil)
	h := w.h
	adminID, adminTok, _ := h.user(w.signIn, "boss@example.com")
	h.makeAdmin(w.tenantID, adminID)
	other, otherClient := h.tenant("beta")
	app := h.expect(h.do("POST", "/api/v1/tenants/"+other+"/applications", adminKey, M{"name": "x"}), 201, "")
	uid, _, _ := h.user(otherClient, "bob@example.com")
	h.expect(h.do("PUT", "/api/v1/tenants/"+other+"/applications/"+app.get(t, "id")+"/sso", adminTok, M{"enabled": true}), 403, "forbidden")
	h.expect(h.do("DELETE", "/api/v1/tenants/"+other+"/users/"+uid+"/sso-sessions", adminTok, nil), 403, "forbidden")
	// Naming their own tenant with the other tenant's IDs finds nothing.
	h.expect(h.do("PUT", "/api/v1/tenants/"+w.tenantID+"/applications/"+app.get(t, "id")+"/sso", adminTok, M{"enabled": true}), 404, "not_found")
	h.expect(h.do("DELETE", "/api/v1/tenants/"+w.tenantID+"/users/"+uid+"/sso-sessions", adminTok, nil), 404, "not_found")
}

// Passkey fields are not part of single sign-on: they are unknown fields.
func TestSSORESTRefusesPasskeyFields(t *testing.T) {
	w := ssoSetupWith(t, func(o *service.Options) { o.WebAuthn = fidotest.Verifier{}; o.Passkeys = true }, nil)
	for _, field := range []string{"passkey_challenge_id", "passkey_credential"} {
		w.h.expect(w.authorize(M{field: "x"}), 400, "invalid_json")
	}
}

// wantPromptRedirect fails unless details holds exactly redirect_to: the
// request's redirect URI with login_required, the issuer and the state.
func wantPromptRedirect(t *testing.T, step string, details map[string]string) {
	t.Helper()
	u, err := url.Parse(details["redirect_to"])
	if err != nil || len(details) != 1 {
		t.Fatalf("%s: %d details, want exactly a redirect_to that is a URL", step, len(details))
	}
	want := url.Values{"error": {"login_required"}, "iss": {"https://id.test"}, "state": {"xyz-state"}}
	if q := u.Query(); !reflect.DeepEqual(q, want) {
		t.Fatalf("%s: redirect_to must have exactly error=login_required, iss and state", step)
	}
	if u.RawQuery = ""; u.String() != redirectURI {
		t.Fatalf("%s: redirect_to does not go to the request's redirect URI", step)
	}
}

// loginFailures counts the tenant's user.login.failed audit events.
func (w *ssoWorld) loginFailures() (n int) {
	w.h.t.Helper()
	r := w.h.expect(w.h.do("GET", w.base+"/audit-events?limit=100", adminKey, nil), 200, "")
	var events []struct{ Type string }
	if err := json.Unmarshal(r.Body.Data, &events); err != nil {
		w.h.t.Fatal(err)
	}
	for _, e := range events {
		if e.Type == "user.login.failed" {
			n++
		}
	}
	return n
}

// prompt=none works with a shared sign-in alone. Without one it is refused,
// before any password is checked, and the refusal says where the application
// expects it. Single sign-on is not ready to use.
func TestSSOPromptNoneREST(t *testing.T) {
	w := ssoSetup(t, nil)
	refused := func(step, code string, extra M) map[string]string {
		t.Helper()
		r := w.authorize(extra)
		if r.Status != 400 || r.code() != code || len(r.Body.Data) != 0 {
			t.Fatalf("%s: got %d %q, want only 400 %q", step, r.Status, r.code(), code)
		}
		return r.Body.Error.Details
	}
	first := w.h.expect(w.authorize(M{"email": "ada@example.com", "password": password}), 200, "")
	tok := first.get(t, "sso_token")

	silent := decodeObj(t, w.h.expect(w.authorize(M{"sso_token": tok, "prompt": "none"}), 200, ""))
	if code, _ := silent["code"].(string); code == "" {
		t.Fatal("prompt=none with a shared sign-in returned no code")
	}
	if _, has := silent["sso_token"]; has {
		t.Fatal("prompt=none with a shared sign-in returned an sso_token")
	}

	wantPromptRedirect(t, "no token", refused("no token", "login_required", M{"prompt": "none"}))
	// The wrong password would be recorded if it were checked.
	for step, pw := range map[string]string{"right password": password, "wrong password": "not the password"} {
		wantPromptRedirect(t, step, refused(step, "login_required", M{"prompt": "none", "email": "ada@example.com", "password": pw}))
	}
	if n := w.loginFailures(); n != 0 {
		t.Fatalf("%d user.login.failed events: prompt=none checked a password", n)
	}
	if d := refused("none login", "invalid_request", M{"prompt": "none login", "sso_token": tok}); len(d) != 0 {
		t.Fatalf("prompt=none with another value: %d details, want none", len(d))
	}

	// The audit list does show a password that was checked.
	w.h.expect(w.authorize(M{"email": "ada@example.com", "password": "not the password"}), 401, "invalid_credentials")
	if n := w.loginFailures(); n != 1 {
		t.Fatalf("%d user.login.failed events after a wrong password, want 1", n)
	}
}
