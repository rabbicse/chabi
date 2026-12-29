package grpcapi_test

import (
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// ssoWorld is a tenant with a confidential sign-in app (the tenant's sign-in
// app), a public target application with single sign-on on, and ada.
type ssoWorld struct {
	h                *harness
	tenantID         string
	signInID, target string // sign-in app ID and the target's client ID
	targetID         string
	signIn           client
	backend          client // the tenant's backend
}

func ssoSetup(t *testing.T, mod func(*setup)) *ssoWorld {
	t.Helper()
	h := newHarness(t, mod)
	tid, backend := h.tenant("acme")
	app := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: "signin"}))(t)
	spa := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{
		TenantId: tid, Name: "Acme SPA", Type: "public",
		RedirectUris: []string{redirectURI}, AllowedOrigins: []string{"https://app.example.com"},
	}))(t)
	must(h.auth.Register(h.basic(backend), &chabipb.RegisterRequest{Email: "ada@example.com", Password: password, Name: "Ada"}))(t)
	w := &ssoWorld{h: h, tenantID: tid, backend: backend, signInID: app.GetApplication().GetId(),
		signIn: client{app.GetApplication().GetClientId(), app.GetClientSecret()},
		target: spa.GetApplication().GetClientId(), targetID: spa.GetApplication().GetId()}
	must(h.tenants.SetTenantSSOApplication(h.root(), &chabipb.SetTenantSSOApplicationRequest{TenantId: tid, ApplicationId: w.signInID}))(t)
	must(h.apps.SetApplicationSSO(h.root(), &chabipb.SetApplicationSSORequest{TenantId: tid, Id: w.targetID, Enabled: true}))(t)
	return w
}

func (w *ssoWorld) request(extra func(*chabipb.SSOAuthorizeRequest)) *chabipb.SSOAuthorizeRequest {
	r := &chabipb.SSOAuthorizeRequest{ClientId: w.target, RedirectUri: redirectURI, ResponseType: "code", State: "xyz-state",
		Scope: "profile", CodeChallenge: challengeFor(verifier), CodeChallengeMethod: "S256"}
	if extra != nil {
		extra(r)
	}
	return r
}

func withLogin(r *chabipb.SSOAuthorizeRequest) {
	r.Email, r.Password = "ada@example.com", password
}

// sessionFlags counts the target application's sessions from a shared
// sign-in and its own.
func (w *ssoWorld) sessionFlags() (shared, own int) {
	w.h.t.Helper()
	list := must(w.h.sessions.ListSessions(w.h.root(), &chabipb.ListSessionsRequest{TenantId: w.tenantID, Limit: 100}))(w.h.t)
	for _, s := range list.GetSessions() {
		if s.GetApplicationId() != w.targetID {
			continue
		}
		if s.GetFromSharedSignIn() {
			shared++
		} else {
			own++
		}
	}
	return
}

func TestSSOFlowGRPC(t *testing.T) {
	w := ssoSetup(t, nil)
	h := w.h
	basic := h.basic(w.signIn)

	first := must(h.sso.Authorize(basic, w.request(withLogin)))(t)
	tok := first.GetSsoToken()
	if !strings.HasPrefix(tok, "chso_") || first.GetCode() == "" || first.GetAuthTime() == nil || first.GetSsoExpiresAt() == nil ||
		first.GetState() != "xyz-state" || first.GetExpiresIn() != 60 {
		t.Fatalf("bad sign-in answer: %v", first)
	}

	second := must(h.sso.Authorize(basic, w.request(func(r *chabipb.SSOAuthorizeRequest) { r.SsoToken = tok })))(t)
	if second.GetSsoToken() != "" {
		t.Fatalf("sso_token came back after a token-only call: %v", second)
	}
	tk := must(h.oauth.Token(h.ctx(), exchange(w.target, second.GetCode())))(t)
	if tk.GetTokens().GetAccessToken() == "" {
		t.Fatalf("code exchange: %v", tk)
	}

	// A normal sign-in is not from a shared sign-in.
	signIn(t, h, w.target)
	if shared, own := w.sessionFlags(); shared != 2 || own != 1 {
		t.Fatalf("sessions from shared sign-in = %d, own = %d; want 2 and 1", shared, own)
	}
	// The tenant and application show the settings.
	tn := must(h.tenants.GetTenant(h.root(), &chabipb.GetTenantRequest{TenantId: w.tenantID}))(t)
	ap := must(h.apps.GetApplication(h.root(), &chabipb.GetApplicationRequest{TenantId: w.tenantID, Id: w.targetID}))(t)
	if tn.GetTenant().GetSsoApplicationId() != w.signInID || !ap.GetApplication().GetSsoEnabled() {
		t.Fatalf("settings not shown: %v %v", tn, ap)
	}

	must(h.sso.Logout(basic, &chabipb.SSOLogoutRequest{SsoToken: tok}))(t)
	_, err := h.oauth.Token(h.ctx(), &chabipb.TokenRequest{GrantType: "refresh_token", ClientId: w.target,
		RefreshToken: tk.GetTokens().GetRefreshToken()})
	expect(t, err, codes.InvalidArgument, "invalid_grant")
	_, err = h.sso.Authorize(basic, w.request(func(r *chabipb.SSOAuthorizeRequest) { r.SsoToken = tok }))
	expect(t, err, codes.InvalidArgument, "login_required")

	ev := must(h.audit.ListAuditEvents(h.root(), &chabipb.ListAuditEventsRequest{TenantId: w.tenantID, Limit: 100}))(t)
	if strings.Contains(ev.String(), "chso_") {
		t.Fatalf("an sso token reached the audit log: %v", ev)
	}
}

// A user with TOTP gets the same mfa_required error as from OAuthService
// (the mfa_token in its metadata), and finishes with the token and a code.
func TestSSOMFAGRPC(t *testing.T) {
	w := ssoSetup(t, withMFA)
	h := w.h
	login := must(h.auth.Login(h.basic(w.backend), &chabipb.LoginRequest{Email: "ada@example.com", Password: password}))(t)
	secret, _ := h.enrol(login.GetTokens().GetAccessToken())
	basic := h.basic(w.signIn)

	_, err := h.sso.Authorize(basic, w.request(withLogin))
	token := challenge(t, err)
	done := must(h.sso.Authorize(basic, w.request(func(r *chabipb.SSOAuthorizeRequest) {
		r.MfaToken, r.MfaCode = token, totp(h, secret)
	})))(t)
	if !strings.HasPrefix(done.GetSsoToken(), "chso_") {
		t.Fatalf("no sso_token after the second factor: %v", done)
	}
}

func TestSSOOriginRefusedGRPC(t *testing.T) {
	w := ssoSetup(t, nil)
	h := w.h
	origin := []string{"origin", "https://app.example.com"}
	good := basicValue(w.signIn)
	bad := basicValue(client{w.signIn.id, "wrong"})
	for name, auth := range map[string]string{"right secret": good, "wrong secret": bad} {
		t.Run(name, func(t *testing.T) {
			ctx := h.ctx(append([]string{"authorization", auth}, origin...)...)
			_, err := h.sso.Authorize(ctx, w.request(withLogin))
			expect(t, err, codes.PermissionDenied, "origin_not_allowed")
			_, err = h.sso.Logout(ctx, &chabipb.SSOLogoutRequest{SsoToken: "chso_x"})
			expect(t, err, codes.PermissionDenied, "origin_not_allowed")
		})
	}
	// The same through the request fields.
	ctx := h.ctx(origin...)
	_, err := h.sso.Authorize(ctx, w.request(func(r *chabipb.SSOAuthorizeRequest) {
		withLogin(r)
		r.SignInClientId, r.SignInClientSecret = w.signIn.id, "wrong"
	}))
	expect(t, err, codes.PermissionDenied, "origin_not_allowed")
}

func TestSSOAuthorizeNeedsSignInAppCredentials(t *testing.T) {
	w := ssoSetup(t, nil)
	h := w.h
	id, secret := w.signIn.id, w.signIn.secret
	// The sign-in app's credentials as the target client_id authenticate nothing.
	_, err := h.sso.Authorize(h.ctx(), w.request(func(r *chabipb.SSOAuthorizeRequest) { withLogin(r); r.ClientId = id }))
	expect(t, err, codes.Unauthenticated, "invalid_client")
	// The sign_in_* fields do authenticate it.
	must(h.sso.Authorize(h.ctx(), w.request(func(r *chabipb.SSOAuthorizeRequest) {
		withLogin(r)
		r.SignInClientId, r.SignInClientSecret = id, secret
	})))(t)
	// A wrong secret does not.
	_, err = h.sso.Authorize(h.ctx(), w.request(func(r *chabipb.SSOAuthorizeRequest) {
		withLogin(r)
		r.SignInClientId, r.SignInClientSecret = id, "nope"
	}))
	expect(t, err, codes.Unauthenticated, "invalid_client")
	// Basic wins over the fields.
	_, err = h.sso.Authorize(h.basic(client{id, "nope"}), w.request(func(r *chabipb.SSOAuthorizeRequest) {
		withLogin(r)
		r.SignInClientId, r.SignInClientSecret = id, secret
	}))
	expect(t, err, codes.Unauthenticated, "invalid_client")
	// Logout takes the fields too.
	must(h.sso.Logout(h.ctx(), &chabipb.SSOLogoutRequest{SsoToken: "chso_none", SignInClientId: id, SignInClientSecret: secret}))(t)
	_, err = h.sso.Logout(h.ctx(), &chabipb.SSOLogoutRequest{SsoToken: "chso_none", SignInClientId: id, SignInClientSecret: "nope"})
	expect(t, err, codes.Unauthenticated, "invalid_client")
}

func TestSSOThrottledGRPC(t *testing.T) {
	clock := testutil.NewClock() // stands still
	limiter := ratelimit.New(60, 1)
	limiter.SetClock(clock.Now)
	w := ssoSetup(t, func(s *setup) { s.limiter = limiter })
	h := w.h
	// Setup spent the budget (it registers ada); let it refill.
	clock.Advance(time.Minute)
	must(h.sso.Logout(h.basic(w.signIn), &chabipb.SSOLogoutRequest{SsoToken: "chso_none"}))(t)
	_, err := h.sso.Logout(h.basic(w.signIn), &chabipb.SSOLogoutRequest{SsoToken: "chso_none"})
	expect(t, err, codes.ResourceExhausted, "rate_limited")
	_, err = h.sso.Authorize(h.basic(w.signIn), w.request(withLogin))
	expect(t, err, codes.ResourceExhausted, "rate_limited")
	clock.Advance(time.Minute)
	must(h.sso.Logout(h.basic(w.signIn), &chabipb.SSOLogoutRequest{SsoToken: "chso_none"}))(t)
}

func TestSSOAdminGRPC(t *testing.T) {
	w := ssoSetup(t, nil)
	h := w.h
	adminID, adminTok := h.user(client{w.signIn.id, w.signIn.secret}, "boss@example.com")
	h.makeAdmin(w.tenantID, adminID)
	admin := h.bearer(adminTok.GetAccessToken())

	// A tenant administrator cannot set the sign-in app; the root key can,
	// and an empty ID clears it.
	_, err := h.tenants.SetTenantSSOApplication(admin, &chabipb.SetTenantSSOApplicationRequest{TenantId: w.tenantID, ApplicationId: w.signInID})
	expect(t, err, codes.PermissionDenied, "forbidden")
	must(h.tenants.SetTenantSSOApplication(h.root(), &chabipb.SetTenantSSOApplicationRequest{TenantId: w.tenantID}))(t)
	if tn := must(h.tenants.GetTenant(h.root(), &chabipb.GetTenantRequest{TenantId: w.tenantID}))(t); tn.GetTenant().GetSsoApplicationId() != "" {
		t.Fatalf("the sign-in app was not cleared: %v", tn)
	}
	must(h.tenants.SetTenantSSOApplication(h.root(), &chabipb.SetTenantSSOApplicationRequest{TenantId: w.tenantID, ApplicationId: w.signInID}))(t)

	// But can turn single sign-on on an application on and off.
	must(h.apps.SetApplicationSSO(admin, &chabipb.SetApplicationSSORequest{TenantId: w.tenantID, Id: w.targetID, Enabled: false}))(t)
	if ap := must(h.apps.GetApplication(admin, &chabipb.GetApplicationRequest{TenantId: w.tenantID, Id: w.targetID}))(t); ap.GetApplication().GetSsoEnabled() {
		t.Fatalf("single sign-on is still on: %v", ap)
	}
	must(h.apps.SetApplicationSSO(admin, &chabipb.SetApplicationSSORequest{TenantId: w.tenantID, Id: w.targetID, Enabled: true}))(t)

	basic := h.basic(w.signIn)
	tok := must(h.sso.Authorize(basic, w.request(withLogin)))(t).GetSsoToken()
	second := must(h.sso.Authorize(basic, w.request(func(r *chabipb.SSOAuthorizeRequest) { r.SsoToken = tok })))(t)
	tk := must(h.oauth.Token(h.ctx(), exchange(w.target, second.GetCode())))(t)
	adaID := ""
	for _, u := range must(h.users.ListUsers(h.root(), &chabipb.ListUsersRequest{TenantId: w.tenantID}))(t).GetUsers() {
		if u.GetEmail() == "ada@example.com" {
			adaID = u.GetId()
		}
	}
	if adaID == "" {
		t.Fatal("ada not found")
	}
	must(h.users.EndUserSSO(admin, &chabipb.EndUserSSORequest{TenantId: w.tenantID, Id: adaID}))(t)
	_, err = h.sso.Authorize(basic, w.request(func(r *chabipb.SSOAuthorizeRequest) { r.SsoToken = tok }))
	expect(t, err, codes.InvalidArgument, "login_required")
	// The session the shared sign-in opened is revoked too.
	_, err = h.oauth.Token(h.ctx(), &chabipb.TokenRequest{GrantType: "refresh_token", ClientId: w.target,
		RefreshToken: tk.GetTokens().GetRefreshToken()})
	expect(t, err, codes.InvalidArgument, "invalid_grant")
}

// An administrator of one tenant cannot use the new RPCs on another.
func TestSSOCrossTenantGRPC(t *testing.T) {
	w := ssoSetup(t, nil)
	h := w.h
	adminID, adminTok := h.user(w.signIn, "boss@example.com")
	h.makeAdmin(w.tenantID, adminID)
	admin := h.bearer(adminTok.GetAccessToken())
	other, otherClient := h.tenant("beta")
	app := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: other, Name: "x"}))(t)
	uid, _ := h.user(otherClient, "bob@example.com")

	_, err := h.apps.SetApplicationSSO(admin, &chabipb.SetApplicationSSORequest{TenantId: other, Id: app.GetApplication().GetId(), Enabled: true})
	expect(t, err, codes.PermissionDenied, "forbidden")
	_, err = h.users.EndUserSSO(admin, &chabipb.EndUserSSORequest{TenantId: other, Id: uid})
	expect(t, err, codes.PermissionDenied, "forbidden")

	// Naming their own tenant with the other tenant's IDs finds nothing.
	_, err = h.apps.SetApplicationSSO(admin, &chabipb.SetApplicationSSORequest{TenantId: w.tenantID, Id: app.GetApplication().GetId(), Enabled: true})
	expect(t, err, codes.NotFound, "not_found")
	_, err = h.users.EndUserSSO(admin, &chabipb.EndUserSSORequest{TenantId: w.tenantID, Id: uid})
	expect(t, err, codes.NotFound, "not_found")
}

// wantPromptRedirect fails unless the ErrorInfo metadata holds exactly the
// request ID and redirect_to: the request's redirect URI with login_required,
// the issuer and the state.
func wantPromptRedirect(t *testing.T, step string, md map[string]string) {
	t.Helper()
	u, err := url.Parse(md["redirect_to"])
	if err != nil || len(md) != 2 || md["request_id"] == "" {
		t.Fatalf("%s: %d metadata entries, want exactly request_id and a redirect_to that is a URL", step, len(md))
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
	list := must(w.h.audit.ListAuditEvents(w.h.root(), &chabipb.ListAuditEventsRequest{TenantId: w.tenantID, Limit: 100}))(w.h.t)
	for _, e := range list.GetEvents() {
		if e.GetType() == "user.login.failed" {
			n++
		}
	}
	return n
}

// prompt=none works with a shared sign-in alone. Without one it is refused,
// before any password is checked, and the refusal says where the application
// expects it. Single sign-on is not ready to use.
func TestSSOPromptNoneGRPC(t *testing.T) {
	w := ssoSetup(t, nil)
	basic := w.h.basic(w.signIn)
	send := func(prompt, token, pw string) (*chabipb.SSOAuthorizeResponse, error) {
		return w.h.sso.Authorize(basic, w.request(func(r *chabipb.SSOAuthorizeRequest) {
			r.Prompt, r.SsoToken = prompt, token
			if pw != "" {
				r.Email, r.Password = "ada@example.com", pw
			}
		}))
	}
	tok := must(send("", "", password))(t).GetSsoToken()

	silent := must(send("none", tok, ""))(t)
	if silent.GetCode() == "" {
		t.Fatal("prompt=none with a shared sign-in returned no code")
	}
	if silent.GetSsoToken() != "" {
		t.Fatal("prompt=none with a shared sign-in returned an sso_token")
	}

	// The wrong password would be recorded if it were checked.
	for step, pw := range map[string]string{"no token": "", "right password": password, "wrong password": "not the password"} {
		_, err := send("none", "", pw)
		wantPromptRedirect(t, step, expect(t, err, codes.InvalidArgument, "login_required"))
	}
	if n := w.loginFailures(); n != 0 {
		t.Fatalf("%d user.login.failed events: prompt=none checked a password", n)
	}
	_, err := send("none login", tok, "")
	if md := expect(t, err, codes.InvalidArgument, "invalid_request"); len(md) != 1 || md["request_id"] == "" {
		t.Fatalf("prompt=none with another value: %d metadata entries, want only request_id", len(md))
	}

	// The audit list does show a password that was checked.
	_, err = send("", "", "not the password")
	expect(t, err, codes.Unauthenticated, "invalid_credentials")
	if n := w.loginFailures(); n != 1 {
		t.Fatalf("%d user.login.failed events after a wrong password, want 1", n)
	}
}
