package httpapi_test

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
)

// ssoSetup is a tenant with a confidential sign-in app (the tenant's sign-in
// app), a public target application with single sign-on on, and ada.
type ssoWorld struct {
	h                *harness
	tenantID, base   string
	signInID, signIn string // sign-in app id and "client_id:secret"
	target           string // target client_id
	targetID         string
}

func ssoSetup(t *testing.T, mod func(*httpapi.Config)) *ssoWorld {
	t.Helper()
	h := newHarness(t, mod)
	tid, _, target := spaSetup(h)
	base := "/api/v1/tenants/" + tid
	app := h.expect(h.do("POST", base+"/applications", adminKey, M{"name": "signin"}), 201, "")
	w := &ssoWorld{h: h, tenantID: tid, base: base, signInID: app.get(t, "id"),
		signIn: app.get(t, "client_id") + ":" + app.get(t, "client_secret"), target: target}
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
	if status, _ := h.token(refresh, ""); status == 200 {
		t.Fatal("refresh still works after the shared logout")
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
	h.expect(h.do("POST", "/api/v1/sso/logout", w.signIn, M{"sso_token": "chso_x"}, "Origin", "https://app.example.com"), 403, "origin_not_allowed")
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
	if status, _ := h.token(refresh, ""); status == 200 {
		t.Fatal("refresh still works after the user's shared sign-ins were ended")
	}
}

func TestSSOThrottled(t *testing.T) {
	w := ssoSetup(t, nil)
	// A second server on the same service, with a budget of one request per
	// address; the setup above spent nothing from it.
	h := &harness{t: t, env: w.h.env, srv: newServer(t, w.h.env, func(c *httpapi.Config) { c.Limiter = ratelimit.New(60, 1) })}
	h.expect(h.do("POST", "/api/v1/sso/logout", w.signIn, M{"sso_token": "chso_none"}), 204, "")
	r := h.expect(h.do("POST", "/api/v1/sso/logout", w.signIn, M{"sso_token": "chso_none"}), 429, "rate_limited")
	if r.Header.Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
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
