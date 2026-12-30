package httpapi_test

import (
	"reflect"
	"strings"
	"testing"
)

const registerPath = "/api/v1/auth/register"

// closeSignUp sets the tenant's sign_up to invited.
func (h *harness) closeSignUp(tenantID string) {
	h.t.Helper()
	h.expect(h.do("PATCH", "/api/v1/tenants/"+tenantID+"/policy", adminKey, M{"sign_up": "invited"}), 200, "")
}

// TestSignUpSettingOverHTTP: a tenant's administrator closes and opens
// sign-up in the policy and reads it back there and on the tenant. An
// administrator of another tenant cannot.
func TestSignUpSettingOverHTTP(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	tp := "/api/v1/tenants/" + tid
	adminID, admin, _ := h.user(client, "admin@example.com")
	h.makeAdmin(tid, adminID)
	otherID, otherClient := h.tenant("beta")
	foreignID, foreign, _ := h.user(otherClient, "admin@example.com")
	h.makeAdmin(otherID, foreignID)

	check := func(want string) {
		t.Helper()
		r := h.expect(h.do("GET", tp+"/policy", admin, nil), 200, "")
		if p := readPolicy(t, r); p.SignUp != want || p.Effective.SignUp != want {
			t.Fatalf("policy %s, want sign_up %q", r.Raw, want)
		}
		if tn := h.expect(h.do("GET", tp, adminKey, nil), 200, ""); tn.get(t, "sign_up") != want || etag(t, tn) != etag(t, r) {
			t.Fatalf("tenant %s, want sign_up %q and the policy's ETag", tn.Raw, want)
		}
	}
	register := func(client, email string) response {
		return h.do("POST", registerPath, client, M{"email": email, "password": password, "name": "Bob"})
	}

	check("open")
	h.expect(h.do("PATCH", tp+"/policy", foreign, M{"sign_up": "invited"}), 403, "forbidden")
	for _, bad := range []any{"", "closed"} {
		if r := h.expect(h.do("PATCH", tp+"/policy", admin, M{"sign_up": bad}), 400, "validation_failed"); field(r, "sign_up") == "" {
			t.Fatalf("refused without naming the field: %s", r.Raw)
		}
	}
	check("open")
	upd := h.expect(h.do("PATCH", tp+"/policy", admin, M{"sign_up": "invited"}), 200, "")
	if p := readPolicy(t, upd); p.SignUp != "invited" || p.Effective.SignUp != "invited" {
		t.Fatalf("the update does not show its change: %s", upd.Raw)
	}
	check("invited")

	// The same answer for a new address, a taken one and a weak password.
	fresh := h.expect(register(client, "bob@example.com"), 403, "sign_up_closed")
	for _, r := range []response{register(client, "admin@example.com"),
		h.do("POST", registerPath, client, M{"email": "bob@example.com", "password": "x"})} {
		h.expect(r, 403, "sign_up_closed")
		if !reflect.DeepEqual(r.Body.Error, fresh.Body.Error) {
			t.Fatalf("%s differs from %s", r.Raw, fresh.Raw)
		}
	}
	h.expect(register(otherClient, "bob@example.com"), 201, "") // the other tenant stays open
	h.expect(h.do("POST", tp+"/users", admin, M{"email": "carol@example.com", "password": password}), 201, "")
	h.expect(h.do("POST", "/api/v1/auth/login", client, M{"email": "carol@example.com", "password": password}), 200, "")

	h.expect(h.do("PATCH", tp+"/policy", admin, M{"sign_up": "open"}), 200, "")
	check("open")
	h.expect(register(client, "bob@example.com"), 201, "")
}

func TestSignUpClosedOPAQUEOverHTTP(t *testing.T) {
	h := newOPAQUEHarness(t, true, nil)
	id, record := h.registration(opaqueSignUpStart, h.client, M{"email": "ada@example.com", "name": "Ada"})
	h.closeSignUp(h.tenantID)
	h.expect(h.do("POST", opaqueSignUpStart, h.client, M{"email": "bob@example.com", "registration_request": b64(regRequest)}), 403, "sign_up_closed")
	h.expect(h.do("POST", opaqueSignUpEnd, h.client, M{"registration_id": id, "record": record}), 403, "sign_up_closed")
}

func TestSignUpClosedSocialOverHTTP(t *testing.T) {
	h := newSocialHarness(t, true, nil)
	h.allowCallbacks()
	h.configure("google", true)
	signIn := func(user any) response {
		t.Helper()
		st := h.startSignIn("google")
		return h.finishSignIn("google", st, h.consent(st, user))
	}
	grace := signIn(googleGrace)
	h.expect(grace, 200, "") // signs up, and is linked
	h.closeSignUp(h.tenantID)

	// ada has an account that is not linked; heidi has none.
	heidi := googleGrace
	heidi.Sub, heidi.Email = "g-heidi", "heidi@example.com"
	taken, fresh := signIn(googleAda), signIn(heidi)
	h.expect(taken, 403, "sign_up_closed")
	h.expect(fresh, 403, "sign_up_closed")
	if !reflect.DeepEqual(taken.Body.Error, fresh.Body.Error) {
		t.Fatalf("a taken address answers %s, a new one %s", taken.Raw, fresh.Raw)
	}
	h.expect(signIn(googleGrace), 200, "")

	// The same through the authorization endpoint.
	az := M{"redirect_uri": redirectURI, "response_type": "code", "state": "xyz-state", "scope": "openid profile",
		"code_challenge": challengeFor(verifier), "code_challenge_method": "S256"}
	st := h.parseStart(h.expect(h.do("POST", extPath+"/google/start", "",
		M{"client_id": h.spa, "redirect_uri": socialCallback, "authorize": az}, "Origin", spaOrigin), 200, ""))
	body := M{"client_id": h.spa, "external_state": st.State, "external_code": h.consent(st, heidi)}
	for k, v := range az {
		body[k] = v
	}
	h.expect(h.authorize(body, "Origin", spaOrigin), 403, "sign_up_closed")
}

// TestSignUpClosedLegacyOverHTTP: the tutorial's route answers 403 in the
// tutorial's own shape.
func TestSignUpClosedLegacyOverHTTP(t *testing.T) {
	c := legacySetup(t)
	register := func(username, email string) (int, map[string]any) {
		return c.post("/users/register", M{"username": username, "email": email,
			"salt": b64url.EncodeToString([]byte("salt-salt-salt-1")), "verifier": b64url.EncodeToString([]byte(strings.Repeat("v", 32)))})
	}
	if status, out := register("ada", "ada@example.com"); status != 201 {
		t.Fatalf("open: %d %v", status, out)
	}
	app, err := c.h.env.Svc.AuthorizeClientID(t.Context(), c.clientID)
	if err != nil {
		t.Fatal(err)
	}
	c.h.closeSignUp(app.TenantID)
	want := map[string]any{"error": "sign-up is closed; if you have an account, sign in and link this provider"}
	for _, in := range [][2]string{{"bob", "bob@example.com"}, {"ada", "ada@example.com"}} {
		if status, out := register(in[0], in[1]); status != 403 || !reflect.DeepEqual(out, want) {
			t.Fatalf("closed, %s: %d %v; want 403 %v", in[0], status, out, want)
		}
	}
}
