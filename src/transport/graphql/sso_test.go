package graphqlapi_test

import (
	"strconv"
	"strings"
	"testing"
)

// ssoWorld is a tenant with a confidential sign-in app (the tenant's
// sign-in app), a public target application with single sign-on on, and ada.
type ssoWorld struct {
	h                *harness
	tenantID         string
	signInID, signIn string // sign-in app id and "client_id:secret"
	target, targetID string
	backend          string // the tenant's backend "client_id:secret"
}

func ssoSetup(t *testing.T, mod func(*setup)) *ssoWorld {
	t.Helper()
	h := newHarness(t, mod)
	tid, backend := h.tenant("acme")
	app := h.ok(h.gql(adminKey, `mutation($t: ID!) {
		createApplication(tenantId: $t, input: {name: "signin"}) { application { id clientId } clientSecret }
	}`, M{"t": tid}))
	spa := h.ok(h.gql(adminKey, `mutation($t: ID!, $uri: String!) {
		createApplication(tenantId: $t, input: {name: "Acme SPA", type: "public", redirectUris: [$uri], allowedOrigins: ["https://app.example.com"]}) {
			application { id clientId }
		}
	}`, M{"t": tid, "uri": redirectURI}))
	h.ok(h.gql(backend, `mutation { register(email: "ada@example.com", password: "`+password+`") { id } }`, nil))
	w := &ssoWorld{h: h, tenantID: tid, backend: backend,
		signInID: app.str("createApplication.application.id"),
		signIn:   app.str("createApplication.application.clientId") + ":" + app.str("createApplication.clientSecret"),
		target:   spa.str("createApplication.application.clientId"), targetID: spa.str("createApplication.application.id")}
	h.ok(h.gql(adminKey, `mutation($t: ID!, $a: ID!) { setTenantSSOApplication(tenantId: $t, applicationId: $a) }`, M{"t": tid, "a": w.signInID}))
	h.ok(h.gql(adminKey, `mutation($t: ID!, $a: ID!) { setApplicationSSO(tenantId: $t, id: $a, enabled: true) }`, M{"t": tid, "a": w.targetID}))
	return w
}

const ssoAuthorizeMutation = `mutation($in: SSOAuthorizeInput!) {
	ssoAuthorize(input: $in) { code state redirectUri redirectTo expiresIn iss ssoToken authTime ssoExpiresAt }
}`

func (w *ssoWorld) input(extra M) M {
	in := M{"clientId": w.target, "redirectUri": redirectURI, "responseType": "code", "state": "xyz-state", "scope": "profile",
		"codeChallenge": challengeFor(verifier), "codeChallengeMethod": "S256"}
	for k, v := range extra {
		in[k] = v
	}
	return in
}

func (w *ssoWorld) authorize(auth string, extra M, headers ...string) result {
	w.h.t.Helper()
	return w.h.gql(auth, ssoAuthorizeMutation, M{"in": w.input(extra)}, headers...)
}

func (w *ssoWorld) sessionFlags() (shared, own int) {
	w.h.t.Helper()
	r := w.h.ok(w.h.gql(adminKey, `query($t: ID!) { sessions(tenantId: $t) { items { applicationId fromSharedSignIn } } }`, M{"t": w.tenantID}))
	items, _ := r.at("sessions.items").([]any)
	for _, it := range items {
		s := it.(map[string]any)
		v, ok := s["fromSharedSignIn"].(bool)
		if !ok {
			w.h.t.Fatalf("session lacks a boolean fromSharedSignIn: %v", s)
		}
		if s["applicationId"] != w.targetID {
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

const ssoLogoutMutation = `mutation($t: String!) { ssoLogout(ssoToken: $t) }`

func TestSSOFlowGraphQL(t *testing.T) {
	w := ssoSetup(t, nil)
	h := w.h

	first := h.ok(w.authorize(w.signIn, M{"email": "ada@example.com", "password": password}))
	tok := first.str("ssoAuthorize.ssoToken")
	if !strings.HasPrefix(tok, "chso_") || first.str("ssoAuthorize.code") == "" || first.str("ssoAuthorize.authTime") == "" ||
		first.str("ssoAuthorize.ssoExpiresAt") == "" || first.str("ssoAuthorize.state") != "xyz-state" {
		t.Fatalf("bad sign-in answer: %s", first.Raw)
	}

	second := h.ok(w.authorize(w.signIn, M{"ssoToken": tok}))
	if second.at("ssoAuthorize.ssoToken") != nil {
		t.Fatalf("ssoToken came back after a token-only call: %s", second.Raw)
	}
	code := second.str("ssoAuthorize.code")
	tk := h.ok(h.gql("", tokenMutation, M{"in": exchange(w.target, code)}))
	if tk.str("token.accessToken") == "" {
		t.Fatalf("code exchange: %s", tk.Raw)
	}

	// A normal sign-in is not from a shared sign-in.
	h.ok(h.gql("", authorizeMutation, M{"in": authorizeInput(w.target)}))
	if shared, own := w.sessionFlags(); shared != 2 || own != 1 {
		t.Fatalf("sessions from shared sign-in = %d, own = %d; want 2 and 1", shared, own)
	}
	// The tenant and application show the settings.
	tn := h.ok(h.gql(adminKey, `query($t: ID!, $a: ID!) { tenant(id: $t) { ssoApplicationId } application(tenantId: $t, id: $a) { ssoEnabled } }`,
		M{"t": w.tenantID, "a": w.targetID}))
	if tn.str("tenant.ssoApplicationId") != w.signInID || tn.at("application.ssoEnabled") != true {
		t.Fatalf("settings not shown: %s", tn.Raw)
	}

	if r := h.ok(h.gql(w.signIn, ssoLogoutMutation, M{"t": tok})); r.at("ssoLogout") != true {
		t.Fatalf("logout: %s", r.Raw)
	}
	refresh := M{"in": M{"grantType": "REFRESH_TOKEN", "clientId": w.target, "refreshToken": tk.str("token.refreshToken")}}
	h.fails(h.gql("", tokenMutation, refresh), "invalid_grant")
	h.fails(w.authorize(w.signIn, M{"ssoToken": tok}), "login_required")

	ev := h.ok(h.gql(adminKey, `query($t: ID!) { auditEvents(tenantId: $t, limit: 100) { items { type metadata } } }`, M{"t": w.tenantID}))
	if strings.Contains(ev.Raw, "chso_") {
		t.Fatalf("an sso token reached the audit log: %s", ev.Raw)
	}
}

func TestSSOOriginRefusedGraphQL(t *testing.T) {
	w := ssoSetup(t, nil)
	h := w.h
	h.fails(w.authorize(w.signIn, M{"email": "ada@example.com", "password": password}, "Origin", "https://app.example.com"), "origin_not_allowed")
	h.fails(h.gql(w.signIn, ssoLogoutMutation, M{"t": "chso_x"}, "Origin", "https://app.example.com"), "origin_not_allowed")
	// The Origin check comes before any credential is checked, so a browser
	// call with a wrong secret learns nothing about the credentials.
	bad := w.signIn[:strings.Index(w.signIn, ":")] + ":wrong"
	h.fails(w.authorize(bad, M{"email": "ada@example.com", "password": password}, "Origin", "https://app.example.com"), "origin_not_allowed")
	h.fails(h.gql(bad, ssoLogoutMutation, M{"t": "chso_x"}, "Origin", "https://app.example.com"), "origin_not_allowed")
}

// A user with TOTP gets the same mfa_required error as from authorize, with
// the mfa_token in its details, and finishes with the token and a code.
func TestSSOMFAGraphQL(t *testing.T) {
	w := ssoSetup(t, withMFA)
	h := w.h
	l := h.ok(h.gql(w.backend, loginMutation, M{"email": "ada@example.com", "password": password}))
	secret, _ := h.enrol(l.str("login.tokens.accessToken"))

	token := h.challenge(w.authorize(w.signIn, M{"email": "ada@example.com", "password": password}))
	done := h.ok(w.authorize(w.signIn, M{"mfaToken": token, "mfaCode": totp(h, secret)}))
	if !strings.HasPrefix(done.str("ssoAuthorize.ssoToken"), "chso_") {
		t.Fatalf("no ssoToken after the second factor: %s", done.Raw)
	}
}

func TestSSOAuthorizeNeedsSignInAppCredentials(t *testing.T) {
	w := ssoSetup(t, nil)
	h := w.h
	id, secret, _ := strings.Cut(w.signIn, ":")
	// The sign-in app's credentials as the target clientId authenticate nothing.
	h.fails(w.authorize("", M{"email": "ada@example.com", "password": password, "clientId": id}), "invalid_client")
	// The signIn* arguments do authenticate it.
	h.ok(w.authorize("", M{"email": "ada@example.com", "password": password, "signInClientId": id, "signInClientSecret": secret}))
	// A wrong secret does not.
	h.fails(w.authorize("", M{"email": "ada@example.com", "password": password, "signInClientId": id, "signInClientSecret": "nope"}), "invalid_client")
	// Basic wins over the arguments.
	h.fails(w.authorize(id+":nope", M{"email": "ada@example.com", "password": password, "signInClientId": id, "signInClientSecret": secret}), "invalid_client")
	// ssoLogout takes the arguments too.
	h.ok(h.gql("", `mutation($i: String, $s: String) { ssoLogout(ssoToken: "chso_none", signInClientId: $i, signInClientSecret: $s) }`, M{"i": id, "s": secret}))
	h.fails(h.gql("", `mutation($i: String) { ssoLogout(ssoToken: "chso_none", signInClientId: $i, signInClientSecret: "nope") }`, M{"i": id}), "invalid_client")
}

func TestSSOThrottledGraphQL(t *testing.T) {
	w := ssoSetup(t, nil)
	// A second server on the same service with a budget of one request per address.
	h2 := &harness{t: t, env: w.h.env, logs: w.h.logs}
	h2.srv = w.h.serve(func(s *setup) { s.API.Limiter = fixedLimiter(1) })
	h2.ok(h2.gql(w.signIn, ssoLogoutMutation, M{"t": "chso_none"}))
	h2.fails(h2.gql(w.signIn, ssoLogoutMutation, M{"t": "chso_none"}), "rate_limited")
	h2.fails(w.authorizeOn(h2, w.signIn), "rate_limited")
}

func (w *ssoWorld) authorizeOn(h *harness, auth string) result {
	return h.gql(auth, ssoAuthorizeMutation, M{"in": w.input(M{"email": "ada@example.com", "password": password})})
}

func TestSSOAdminGraphQL(t *testing.T) {
	w := ssoSetup(t, nil)
	h := w.h
	adminID, adminTok, _ := h.user(w.signIn, "boss@example.com")
	h.makeAdmin(w.tenantID, adminID)
	setTenant := `mutation($t: ID!, $a: ID!) { setTenantSSOApplication(tenantId: $t, applicationId: $a) }`
	// A tenant administrator cannot set the sign-in app; the root key can, and an empty id clears it.
	h.fails(h.gql(adminTok, setTenant, M{"t": w.tenantID, "a": w.signInID}), "forbidden")
	h.ok(h.gql(adminKey, setTenant, M{"t": w.tenantID, "a": ""}))
	h.ok(h.gql(adminKey, setTenant, M{"t": w.tenantID, "a": w.signInID}))
	// But can turn single sign-on on an application on and off.
	set := `mutation($t: ID!, $a: ID!, $e: Boolean!) { setApplicationSSO(tenantId: $t, id: $a, enabled: $e) }`
	h.ok(h.gql(adminTok, set, M{"t": w.tenantID, "a": w.targetID, "e": true}))
	if r := h.gql(adminTok, `mutation($t: ID!, $a: ID!) { setApplicationSSO(tenantId: $t, id: $a) }`, M{"t": w.tenantID, "a": w.targetID}); len(r.Errors) == 0 {
		t.Fatalf("missing enabled was accepted: %s", r.Raw)
	}

	r := h.ok(w.authorize(w.signIn, M{"email": "ada@example.com", "password": password}))
	tok := r.str("ssoAuthorize.ssoToken")
	second := h.ok(w.authorize(w.signIn, M{"ssoToken": tok}))
	tk := h.ok(h.gql("", tokenMutation, M{"in": exchange(w.target, second.str("ssoAuthorize.code"))}))
	u := h.ok(h.gql(adminKey, `query($t: ID!) { users(tenantId: $t) { items { id email } } }`, M{"t": w.tenantID}))
	adaID := ""
	for i := range u.at("users.items").([]any) {
		p := "users.items." + strconv.Itoa(i)
		if u.str(p+".email") == "ada@example.com" {
			adaID = u.str(p + ".id")
		}
	}
	if adaID == "" {
		t.Fatalf("ada not found: %s", u.Raw)
	}
	h.ok(h.gql(adminTok, `mutation($t: ID!, $u: ID!) { endUserSSO(tenantId: $t, userId: $u) }`, M{"t": w.tenantID, "u": adaID}))
	h.fails(w.authorize(w.signIn, M{"ssoToken": tok}), "login_required")
	// The session the shared sign-in opened is revoked too.
	refresh := M{"in": M{"grantType": "REFRESH_TOKEN", "clientId": w.target, "refreshToken": tk.str("token.refreshToken")}}
	h.fails(h.gql("", tokenMutation, refresh), "invalid_grant")
}

// An administrator of one tenant cannot use the new mutations on another.
func TestSSOCrossTenantGraphQL(t *testing.T) {
	w := ssoSetup(t, nil)
	h := w.h
	adminID, adminTok, _ := h.user(w.signIn, "boss@example.com")
	h.makeAdmin(w.tenantID, adminID)
	other, otherClient := h.tenant("beta")
	app := h.ok(h.gql(adminKey, `mutation($t: ID!) { createApplication(tenantId: $t, input: {name: "x"}) { application { id } } }`, M{"t": other}))
	uid, _, _ := h.user(otherClient, "bob@example.com")
	h.fails(h.gql(adminTok, `mutation($t: ID!, $a: ID!) { setApplicationSSO(tenantId: $t, id: $a, enabled: true) }`,
		M{"t": other, "a": app.str("createApplication.application.id")}), "forbidden")
	h.fails(h.gql(adminTok, `mutation($t: ID!, $u: ID!) { endUserSSO(tenantId: $t, userId: $u) }`, M{"t": other, "u": uid}), "forbidden")
	// Naming their own tenant with the other tenant's IDs finds nothing.
	h.fails(h.gql(adminTok, `mutation($t: ID!, $a: ID!) { setApplicationSSO(tenantId: $t, id: $a, enabled: true) }`,
		M{"t": w.tenantID, "a": app.str("createApplication.application.id")}), "not_found")
	h.fails(h.gql(adminTok, `mutation($t: ID!, $u: ID!) { endUserSSO(tenantId: $t, userId: $u) }`, M{"t": w.tenantID, "u": uid}), "not_found")
}
