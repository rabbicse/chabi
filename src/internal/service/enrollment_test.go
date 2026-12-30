package service_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// newWorldOn is newWorld on st.
func newWorldOn(t *testing.T, st store.Store, mod func(*service.Options)) *world {
	t.Helper()
	w := &world{Env: testutil.NewEnv(t, st, mod), t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	return w
}

// setPolicy changes a tenant's policy, which must succeed.
func (w *world) setPolicy(tenantID string, in service.TenantPolicyInput) {
	w.t.Helper()
	_, err := w.Svc.UpdateTenantPolicy(ctx, tenantID, in, meta)
	must(w.t, err)
}

// mfaRule is a policy change that sets only mfa_required.
func mfaRule(v string) service.TenantPolicyInput {
	return service.TenantPolicyInput{MFARequired: ptr(v)}
}

// enrollmentFrom fails unless err asks for enrolment with only an
// enrollment_token that lasts 600 seconds, and returns the token.
func enrollmentFrom(t *testing.T, nothingReturned bool, err error) string {
	t.Helper()
	wantErr(t, err, domain.ErrMFAEnrollmentRequired)
	var de *domain.Error
	if !errors.As(err, &de) || de.Details["enrollment_token"] == "" || de.Details["expires_in"] != "600" ||
		len(de.Details) != 2 || !nothingReturned {
		t.Fatalf("want only an enrollment_token that lasts 600 seconds, got %v %v", err, de.Details)
	}
	return de.Details["enrollment_token"]
}

// openedStore records every session, refresh token, shared sign-in and
// authorization code that is stored.
type openedStore struct {
	store.Store
	mu     sync.Mutex
	opened []string
}

func (s *openedStore) note(what string) {
	s.mu.Lock()
	s.opened = append(s.opened, what)
	s.mu.Unlock()
}

// take returns what was stored since the last call.
func (s *openedStore) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.opened
	s.opened = nil
	return out
}

func (s *openedStore) CreateSession(c context.Context, x *domain.Session) error {
	s.note("session")
	return s.Store.CreateSession(c, x)
}

func (s *openedStore) CreateRefreshToken(c context.Context, r *domain.RefreshToken) error {
	s.note("refresh token")
	return s.Store.CreateRefreshToken(c, r)
}

func (s *openedStore) CreateSSOSession(c context.Context, x *domain.SSOSession) error {
	s.note("shared sign-in")
	return s.Store.CreateSSOSession(c, x)
}

func (s *openedStore) RenewSSOSession(c context.Context, x *domain.SSOSession, old string) error {
	s.note("renewed shared sign-in")
	return s.Store.RenewSSOSession(c, x, old)
}

func (s *openedStore) CreateAuthorizationCode(c context.Context, code *domain.AuthorizationCode) error {
	s.note("authorization code")
	return s.Store.CreateAuthorizationCode(c, code)
}

// quiet is what a first step must leave as it was: nothing stored in st, the
// user's last sign-in time, and the audited sign-ins.
type quiet struct {
	w         *world
	st        *openedStore
	email     string
	lastLogin *time.Time
	succeeded int
}

// quietFrom notes the state before a first step by the user with email,
// who may not exist yet.
func (w *world) quietFrom(st *openedStore, email string) *quiet {
	w.t.Helper()
	st.take()
	return &quiet{w: w, st: st, email: email, lastLogin: w.lastLoginOf(email), succeeded: w.events("user.login.succeeded")}
}

func (w *world) lastLoginOf(email string) *time.Time {
	w.t.Helper()
	u, err := w.Store.GetUserByEmail(ctx, w.tenant.ID, email)
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	must(w.t, err)
	return u.LastLoginAt
}

func (q *quiet) check(t *testing.T) {
	t.Helper()
	if got := q.st.take(); len(got) != 0 {
		t.Fatalf("the first step stored %v", got)
	}
	last := q.w.lastLoginOf(q.email)
	if (last == nil) != (q.lastLogin == nil) || (last != nil && !last.Equal(*q.lastLogin)) {
		t.Fatalf("last sign-in %v, was %v", last, q.lastLogin)
	}
	if q.w.events("user.login.succeeded") != q.succeeded {
		t.Fatal("the first step was audited as a sign-in")
	}
}

func (w *world) failedLogins(u *domain.User) int {
	w.t.Helper()
	got, err := w.Store.GetUser(ctx, u.TenantID, u.ID)
	must(w.t, err)
	return got.FailedLogins
}

// TestTenantMFARuleCoversEveryFirstStep pins R1: under mfa_required "all",
// no first step opens anything for a user without MFA, and each answers
// mfa_enrollment_required (the legacy flow, which has no second step,
// refuses as it refuses a user with MFA).
func TestTenantMFARuleCoversEveryFirstStep(t *testing.T) {
	t.Run("password", func(t *testing.T) {
		st := &openedStore{Store: memory.New()}
		w := newWorldOn(t, st, policyServer)
		u := w.register("ada@example.com")
		w.login(u.Email)
		w.Clock.Advance(time.Minute)
		w.setPolicy(w.tenant.ID, mfaRule("all"))

		// Nothing about the rule is told before the password is right.
		wrong := func() {
			t.Helper()
			_, _, err := w.Svc.Login(ctx, w.app, u.Email, "wrong password!", meta)
			wantErr(t, err, domain.ErrInvalidCredentials)
			var de *domain.Error
			if errors.As(err, &de) && len(de.Details) != 0 {
				t.Fatalf("a wrong password got details %v", de.Details)
			}
		}
		wrong()
		wrong()
		if n := w.failedLogins(u); n != 2 {
			t.Fatalf("%d wrong passwords counted, want 2", n)
		}

		q := w.quietFrom(st, u.Email)
		tok, got, err := w.Svc.Login(ctx, w.app, u.Email, password, meta)
		enrollmentFrom(t, tok == nil && got == nil, err)
		q.check(t)
		if n := w.failedLogins(u); n != 0 {
			t.Fatalf("the right password left %d wrong ones counted", n)
		}
		wrong()
	})

	t.Run("opaque", func(t *testing.T) {
		st := &openedStore{Store: memory.New()}
		ow := newOPAQUEWorldOn(t, st, policyServer)
		u, rec := ow.registered("ada@example.com")
		ow.setPolicy(ow.tenant.ID, mfaRule("all"))
		q := ow.quietFrom(st, u.Email)
		tok, got, err := ow.finish(ow.start(u.Email), proof(rec.Record, ke1))
		enrollmentFrom(t, tok == nil && got == nil, err)
		q.check(t)
	})

	t.Run("social_sign_in", func(t *testing.T) {
		st := &openedStore{Store: memory.New()}
		w := newSocialSignInWorldOn(t, st, policyServer)
		w.configure(w.tenant.ID, "google", false)
		u := w.register("ada@example.com")
		w.link(u.ID, "google", googleAda.Sub)
		w.setPolicy(w.tenant.ID, mfaRule("all"))
		q := w.quietFrom(st, u.Email)
		tok, got, err := w.signInWith(w.app, googleAda)
		enrollmentFrom(t, tok == nil && got == nil, err)
		q.check(t)
		if w.failures(w.tenant.ID, "mfa_enrollment_required") != 0 {
			t.Fatal("asking for enrolment was audited as a refused social sign-in")
		}
	})

	t.Run("social_sign_up", func(t *testing.T) {
		st := &openedStore{Store: memory.New()}
		w := newSocialSignInWorldOn(t, st, policyServer)
		w.configure(w.tenant.ID, "google", true)
		w.setPolicy(w.tenant.ID, mfaRule("all"))
		q := w.quietFrom(st, googleAda.Email)
		tok, got, err := w.signInWith(w.app, googleAda)
		enrollmentFrom(t, tok == nil && got == nil, err)
		q.check(t)
		if w.userCount() != 1 {
			t.Fatal("the sign-up did not create the user")
		}
	})

	t.Run("authorize_password", func(t *testing.T) {
		st := &openedStore{Store: memory.New()}
		w := newWorldOn(t, st, policyServer)
		w.allowRedirects(w.app)
		u := w.register("ada@example.com")
		w.setPolicy(w.tenant.ID, mfaRule("all"))
		req, _ := authRequest(w.app)
		q := w.quietFrom(st, u.Email)
		res, err := w.Svc.AuthorizeUser(ctx, req, service.SignInInput{Email: u.Email, Password: password}, appOrigin, meta)
		enrollmentFrom(t, res == nil, err)
		q.check(t)
	})

	t.Run("sso", func(t *testing.T) {
		st := &openedStore{Store: memory.New()}
		w := newSSOWorldOn(t, st, policyServer)
		w.setPolicy(w.tenant.ID, mfaRule("all"))
		q := w.quietFrom(st, w.user.Email)
		a, err := w.sso(w.req(), creds(w.user))
		enrollmentFrom(t, a == nil, err)
		q.check(t)
	})

	t.Run("legacy", func(t *testing.T) {
		st := &openedStore{Store: memory.New()}
		w := newWorldOn(t, st, policyServer)
		app, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("legacy"),
			RedirectURIs: &[]string{"https://app.example.com/cb"}}, meta)
		must(t, err)
		verifier := []byte("0123456789abcdef0123456789abcdef")
		u, err := w.Svc.LegacyRegister(ctx, app.Application, "ada", "ada@example.com",
			base64.RawURLEncoding.EncodeToString([]byte("salt-salt-salt-1")), base64.RawURLEncoding.EncodeToString(verifier), meta)
		must(t, err)
		verify := func() (string, error) {
			id, challenge, _, err := w.Svc.LegacyChallenge(ctx, app.Application, "ada")
			must(t, err)
			mac := hmac.New(sha256.New, verifier)
			mac.Write(challenge)
			return w.Svc.LegacyVerify(ctx, app.Application, "ada", id, mac.Sum(nil), meta)
		}
		authorize := func(login string) error {
			_, err := w.Svc.LegacyAuthorize(ctx, login, service.AuthorizeRequest{ClientID: app.ClientID,
				RedirectURI: "https://app.example.com/cb", ResponseType: "code"}, meta)
			return err
		}
		// A login token from before the rule was turned on.
		halfway, err := verify()
		must(t, err)
		w.setPolicy(w.tenant.ID, mfaRule("all"))

		q := w.quietFrom(st, u.Email)
		wantErr(t, authorize(halfway), domain.E(domain.KindUnauthenticated, "invalid_login_token", ""))
		_, err = verify()
		wantErr(t, err, domain.ErrInvalidCredentials)
		q.check(t)
		evs, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{Type: "user.login.failed"}, store.Page{Limit: 100})
		must(t, err)
		refused := 0
		for _, e := range evs {
			if e.Metadata["reason"] == "mfa_required" && e.Metadata["flow"] == "legacy" {
				refused++
			}
		}
		if refused != 2 {
			t.Fatalf("%d legacy refusals audited with reason mfa_required, want 2", refused)
		}
	})
}

// TestTenantMFARulePasskeyAndRememberedDevice pins R2: a passkey and a
// remembered device satisfy the rule; an unknown device asks for the code as
// before.
func TestTenantMFARulePasskeyAndRememberedDevice(t *testing.T) {
	t.Run("passkey", func(t *testing.T) {
		w := newPasskeyWorldWith(t, false, func(o *service.Options) { withPasskeys(o); policyServer(o) })
		pk := w.addPasskey("pk-1")
		w.setPolicy(w.tenant.ID, mfaRule("all"))
		tok, u, err := w.signIn(pk)
		must(t, err)
		if tok.AccessToken == "" || u.ID != w.user.ID {
			t.Fatal("a passkey must sign in under the rule")
		}
		// The password alone does not.
		tok, u, err = w.Svc.Login(ctx, w.app, w.user.Email, password, meta)
		enrollmentFrom(t, tok == nil && u == nil, err)
	})
	t.Run("remembered_device", func(t *testing.T) {
		w := newRememberWorld(t)
		device := w.remember("").Device.Token
		w.setPolicy(w.tenant.ID, mfaRule("all"))
		if !w.skips(device) {
			t.Fatal("a remembered device must still skip the code under the rule")
		}
		if w.skips("") {
			t.Fatal("an unknown device skipped the code")
		}
	})
}

// TestTenantMFARuleAdminsOnly pins R3: under "admins" only a holder of
// chabi:admin must enrol.
func TestTenantMFARuleAdminsOnly(t *testing.T) {
	w := newWorld(t, policyServer)
	ada, bob := w.register("ada@example.com"), w.register("bob@example.com")
	roles, _, err := w.Svc.ListRoles(ctx, w.tenant.ID, service.PageRequest{Limit: 10})
	must(t, err)
	for _, r := range roles {
		if r.Name == domain.RoleAdmin {
			must(t, w.Svc.AssignRole(ctx, w.tenant.ID, ada.ID, r.ID, meta))
		}
	}
	w.setPolicy(w.tenant.ID, mfaRule("admins"))
	tok, u, err := w.Svc.Login(ctx, w.app, ada.Email, password, meta)
	enrollmentFrom(t, tok == nil && u == nil, err)
	if w.sessionsOf(ada.ID) != 0 {
		t.Fatal("an administrator without MFA got a session")
	}
	w.login(bob.Email)

	w.setPolicy(w.tenant.ID, mfaRule("all"))
	tok, u, err = w.Svc.Login(ctx, w.app, bob.Email, password, meta)
	enrollmentFrom(t, tok == nil && u == nil, err)
}

// newEnrolWorld returns a WebAuthn world under mfa_required "all": its
// user (ada) has MFA, and bob has none.
func newEnrolWorld(t *testing.T) (*webauthnWorld, *domain.User) {
	t.Helper()
	w := newWebAuthnWorldWith(t, memory.New(), func(o *service.Options) { withWebAuthn(o); policyServer(o) })
	bob := w.register("bob@example.com")
	w.setPolicy(w.tenant.ID, mfaRule("all"))
	return w, bob
}

// enrollment signs u in with the password and returns the enrollment_token.
func (w *world) enrollment(u *domain.User) string {
	w.t.Helper()
	tok, got, err := w.Svc.Login(ctx, w.app, u.Email, password, meta)
	return enrollmentFrom(w.t, tok == nil && got == nil, err)
}

// beginEnrollment starts enrolment at app with token, and returns only the
// error.
func (w *world) beginEnrollment(app *domain.Application, token string) error {
	_, err := w.Svc.BeginMFAEnrollment(ctx, app, token)
	return err
}

func (w *world) mfaRecordOf(u *domain.User) *domain.MFA {
	w.t.Helper()
	rec, err := w.Store.GetMFA(ctx, u.TenantID, u.ID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	must(w.t, err)
	return rec
}

// TestEnrollmentTokenIsBound pins R5 and Review Focus 2 for starting
// enrolment: the enrollment_token works only for its application, tenant,
// user and password, while the user is active and has no MFA, for ten
// minutes; it is not an mfa_token and an mfa_token is not one.
func TestEnrollmentTokenIsBound(t *testing.T) {
	w, bob := newEnrolWorld(t)
	begin := w.beginEnrollment
	token := w.enrollment(bob)

	setup, err := w.Svc.BeginMFAEnrollment(ctx, w.app, token)
	must(t, err)
	if setup.Secret == "" || !strings.HasPrefix(setup.URI, "otpauth://totp/") || setup.ExpiresIn != 600 {
		t.Fatalf("setup %+v", setup)
	}
	first := w.mfaRecordOf(bob)
	if first == nil || first.ConfirmedAt != nil {
		t.Fatalf("want an unconfirmed MFA record, got %+v", first)
	}
	again, err := w.Svc.BeginMFAEnrollment(ctx, w.app, token)
	must(t, err)
	if again.Secret == setup.Secret {
		t.Fatal("starting again kept the secret")
	}
	if second := w.mfaRecordOf(bob); second == nil || second.ID == first.ID || second.ConfirmedAt != nil {
		t.Fatalf("starting again did not replace the record: %+v", second)
	}
	if w.sessionsOf(bob.ID) != 0 {
		t.Fatal("starting enrolment opened a session")
	}
	// Neither the token nor the secret is audited.
	evs, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{}, store.Page{Limit: 500})
	must(t, err)
	raw, err := json.Marshal(evs)
	must(t, err)
	for _, secret := range []string{token, setup.Secret, again.Secret} {
		if strings.Contains(string(raw), secret) {
			t.Fatal("the audit trail holds an enrollment_token or a TOTP secret")
		}
	}

	otherApp, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("other")}, meta)
	must(t, err)
	_, foreignApp, _ := w.newTenant("globex")
	for name, bad := range map[string]error{
		"another application": begin(otherApp.Application, token),
		"another tenant":      begin(foreignApp, token),
		"damaged":             begin(w.app, token[:len(token)-4]+"AAAA"),
		"garbage":             begin(w.app, "garbage"),
		"empty":               begin(w.app, ""),
		"an mfa_token":        begin(w.app, w.challenge()),
	} {
		if !errors.Is(bad, domain.ErrInvalidEnrollmentToken) {
			t.Errorf("%s: got %v, want invalid_enrollment_token", name, bad)
		}
	}
	// A token sealed for this application but naming a user of another
	// tenant, which only a mistake could make, is refused by the tenant
	// check, which the seal alone does not make.
	stranger, err := w.Svc.Register(ctx, foreignApp, service.RegisterInput{Email: "eve@example.com", Password: password}, meta)
	must(t, err)
	if stranger.TenantID == w.tenant.ID {
		t.Fatal("the stranger is in this tenant")
	}
	crossed := service.EnrollmentTokenFor(w.Svc, w.app, stranger.User)
	wantErr(t, begin(w.app, crossed), domain.ErrInvalidEnrollmentToken)
	_, _, err = w.Svc.LoginSecondStep(ctx, w.app, enrolIn(crossed, "123456"), meta)
	wantErr(t, err, domain.ErrInvalidEnrollmentToken)

	// The other way round: an enrollment_token is not an mfa_token.
	_, _, err = w.Svc.LoginMFA(ctx, w.app, token, w.code(), meta)
	wantErr(t, err, domain.ErrInvalidMFAToken)
	_, err = w.Svc.BeginWebAuthnLogin(ctx, w.app, token, meta)
	wantErr(t, err, domain.ErrInvalidMFAToken)

	// Ten minutes.
	late := w.enrollment(bob)
	w.Clock.Advance(service.EnrollmentTokenTTL - time.Second)
	must(t, begin(w.app, late))
	w.Clock.Advance(time.Second)
	wantErr(t, begin(w.app, late), domain.ErrInvalidEnrollmentToken)

	// The rule turned off meanwhile does not end the token.
	offToken := w.enrollment(bob)
	w.setPolicy(w.tenant.ID, mfaRule("off"))
	must(t, begin(w.app, offToken))

	// An mfa_token whose user has no MFA any more, because an administrator
	// reset it, is still not an enrollment_token: the two are sealed apart.
	stale := w.challenge()
	must(t, w.Svc.ResetUserMFA(ctx, w.tenant.ID, w.user.ID, meta))
	wantErr(t, begin(w.app, stale), domain.ErrInvalidEnrollmentToken)

	for name, change := range map[string]func(t *testing.T, w *webauthnWorld, bob *domain.User){
		"password change": func(t *testing.T, w *webauthnWorld, bob *domain.User) {
			must(t, w.Svc.ForgotPassword(ctx, w.app, bob.Email, meta))
			must(t, w.Svc.ResetPassword(ctx, w.lastToken("chp_"), password, meta))
		},
		"disabled user": func(t *testing.T, w *webauthnWorld, bob *domain.User) {
			_, err := w.Svc.UpdateUser(ctx, w.tenant.ID, bob.ID, service.UserInput{Status: ptr(domain.StatusDisabled)}, meta)
			must(t, err)
		},
		"deleted user": func(t *testing.T, w *webauthnWorld, bob *domain.User) {
			must(t, w.Svc.DeleteUser(ctx, w.tenant.ID, bob.ID, meta))
		},
		"MFA confirmed since": func(t *testing.T, w *webauthnWorld, bob *domain.User) {
			w.setPolicy(w.tenant.ID, mfaRule("off"))
			p := w.principal(w.login(bob.Email))
			setup, err := w.Svc.BeginTOTP(ctx, p, password, meta)
			must(t, err)
			secret := setupSecret(t, setup)
			_, err = w.Svc.ConfirmTOTP(ctx, p, security.TOTPCode(secret, security.TOTPStep(w.Clock.Now())), meta)
			must(t, err)
			w.setPolicy(w.tenant.ID, mfaRule("all"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			w, bob := newEnrolWorld(t)
			token := w.enrollment(bob)
			w.Clock.Advance(time.Minute)
			change(t, w, bob)
			before := w.mfaRecordOf(bob)
			if err := w.beginEnrollment(w.app, token); !errors.Is(err, domain.ErrInvalidEnrollmentToken) {
				t.Fatalf("got %v, want invalid_enrollment_token", err)
			}
			after := w.mfaRecordOf(bob)
			if (before == nil) != (after == nil) || (before != nil && (before.ID != after.ID || before.TOTPSecret != after.TOTPSecret)) {
				t.Fatal("a refused token changed the MFA record")
			}
		})
	}
}

// enrolSetup starts enrolment at app with token and returns the new secret.
func (w *world) enrolSetup(app *domain.Application, token string) []byte {
	w.t.Helper()
	setup, err := w.Svc.BeginMFAEnrollment(ctx, app, token)
	must(w.t, err)
	return setupSecret(w.t, setup)
}

// codeOf is the code of secret now.
func (w *world) codeOf(secret []byte) string {
	return security.TOTPCode(secret, security.TOTPStep(w.Clock.Now()))
}

// wrongCodeOf is a code that secret does not make now.
func (w *world) wrongCodeOf(secret []byte) string {
	for _, c := range []string{"000000", "111111", "222222", "333333"} {
		if _, ok := security.MatchTOTP(secret, c, w.Clock.Now()); !ok {
			return c
		}
	}
	w.t.Fatal("no wrong code found")
	return ""
}

func enrolIn(token, code string) service.SignInInput {
	return service.SignInInput{EnrollmentToken: token, MFACode: code}
}

// newEnrolSSOWorld is a single sign-on world on base (memory if nil) with
// the server's policy limits and mods; ada (w.user) has no MFA yet.
func newEnrolSSOWorld(t *testing.T, base store.Store, mods ...func(*service.Options)) *ssoWorld {
	t.Helper()
	if base == nil {
		base = memory.New()
	}
	w := newSSOWorldOn(t, base, func(o *service.Options) {
		for _, m := range mods {
			m(o)
		}
		policyServer(o)
	})
	w.allowRedirects(w.app)
	return w
}

// TestEnrollmentAtSignIn: the first code with an enrollment_token turns MFA
// on, as ConfirmTOTP does, and finishes the sign-in, whose answer carries the
// recovery codes. Once per entry: the direct second step, the authorization
// request and single sign-on.
func TestEnrollmentAtSignIn(t *testing.T) {
	type outcome struct {
		tok      *service.Tokens
		app      *domain.Application
		codes    []string
		signedAt time.Time
		idToken  bool
	}
	entries := map[string]func(w *ssoWorld, oldSSO string) outcome{
		"direct": func(w *ssoWorld, _ string) outcome {
			tok, got, err := w.Svc.Login(ctx, w.app, w.user.Email, password, meta)
			token := enrollmentFrom(w.t, tok == nil && got == nil, err)
			secret := w.enrolSetup(w.app, token)
			at := w.Clock.Now()
			tok, got, err = w.Svc.LoginSecondStep(ctx, w.app, enrolIn(token, w.codeOf(secret)), meta)
			must(w.t, err)
			if got.ID != w.user.ID {
				w.t.Fatal("another user signed in")
			}
			return outcome{tok: tok, app: w.app, codes: tok.RecoveryCodes, signedAt: at}
		},
		"authorize": func(w *ssoWorld, _ string) outcome {
			req, verifier := authRequest(w.app)
			res, err := w.Svc.AuthorizeUser(ctx, req, service.SignInInput{Email: w.user.Email, Password: password}, appOrigin, meta)
			token := enrollmentFrom(w.t, res == nil, err)
			secret := w.enrolSetup(w.app, token)
			at := w.Clock.Now()
			res, err = w.Svc.AuthorizeUser(ctx, req, enrolIn(token, w.codeOf(secret)), appOrigin, meta)
			must(w.t, err)
			w.Clock.Advance(10 * time.Second)
			tok, _, err := w.Svc.ExchangeCode(ctx, w.app, res.Code, req.RedirectURI, verifier, meta)
			must(w.t, err)
			return outcome{tok: tok, app: w.app, codes: res.RecoveryCodes, signedAt: at, idToken: true}
		},
		"sso": func(w *ssoWorld, oldSSO string) outcome {
			a, err := w.sso(w.req(), again(w.user, oldSSO))
			token := enrollmentFrom(w.t, a == nil, err)
			secret := w.enrolSetup(w.signIn, token)
			at := w.Clock.Now()
			a, err = w.sso(w.req(), service.SSOInput{SSOToken: oldSSO, SignIn: enrolIn(token, w.codeOf(secret))})
			must(w.t, err)
			x := w.shared(a.SSOToken)
			if !slices.Equal(x.AuthMethods, []string{domain.AuthPassword, domain.AuthTOTP}) || x.EndedAt != nil {
				w.t.Fatalf("the shared sign-in stores %q, ended %v", x.AuthMethods, x.EndedAt)
			}
			w.Clock.Advance(10 * time.Second)
			return outcome{tok: w.redeem(a.Code), app: w.target, codes: a.RecoveryCodes, signedAt: at, idToken: true}
		},
	}
	for name, finish := range entries {
		t.Run(name, func(t *testing.T) {
			w := newEnrolSSOWorld(t, nil)
			ada := w.user
			// Before the rule: an ordinary session, and a shared sign-in with
			// a session opened from it.
			earlier := w.login(ada.Email)
			prior := w.start(ada)
			priorTok := w.redeem(prior.Code)
			priorSSO := w.shared(prior.SSOToken)
			w.setPolicy(w.tenant.ID, mfaRule("all"))
			w.Clock.Advance(time.Minute)

			out := finish(w, prior.SSOToken)
			if len(out.codes) != 10 {
				t.Fatalf("%d recovery codes in the answer, want 10", len(out.codes))
			}
			wantAMR(t, w.world, out.app, out.tok, []string{domain.AuthPassword, domain.AuthTOTP},
				[]string{"pwd", "otp", "mfa"}, out.signedAt, out.idToken)
			if rec := w.mfaRecordOf(ada); rec == nil || rec.ConfirmedAt == nil {
				t.Fatal("MFA was not turned on")
			}
			if n := w.events("user.mfa.enabled"); n != 1 {
				t.Fatalf("user.mfa.enabled audited %d times, want 1", n)
			}
			if n := w.mails(ada.Email, "Two-step sign-in was turned on"); n != 1 {
				t.Fatalf("%d emails about MFA, want 1", n)
			}
			// The sessions from before, opened with a password alone, ended.
			for what, id := range map[string]string{"ordinary": earlier.SessionID, "from the shared sign-in": priorTok.SessionID} {
				if w.session(id).RevokedAt == nil {
					t.Fatalf("the %s session from before was not ended", what)
				}
			}
			if got, err := w.Store.GetSSOSession(ctx, w.tenant.ID, priorSSO.ID); err != nil || got.EndedAt == nil {
				t.Fatalf("the shared sign-in from before was not ended (%v)", err)
			}
			if w.session(out.tok.SessionID).RevokedAt != nil {
				t.Fatal("the new session was ended")
			}
			// Neither the token nor the codes are audited.
			evs, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{}, store.Page{Limit: 500})
			must(t, err)
			raw, err := json.Marshal(evs)
			must(t, err)
			for _, c := range out.codes {
				if strings.Contains(string(raw), c) {
					t.Fatal("the audit trail holds a recovery code")
				}
			}

			// From now on the user has MFA, and the codes are theirs.
			w.Clock.Advance(time.Minute)
			tok, got, err := w.Svc.Login(ctx, w.app, ada.Email, password, meta)
			mfaToken := challengeFrom(t, tok == nil && got == nil, err)
			_, _, err = w.Svc.LoginMFA(ctx, w.app, mfaToken, out.codes[3], meta)
			must(t, err)
		})
	}
}

// TestEnrollmentNeedsTheCode pins R6 and Review Focus 2: enrolment at sign-in
// opens nothing (no session, refresh token, shared sign-in or authorization
// code) and turns nothing on before a right code comes with the token, at
// each entry; a wrong code spends nothing; mixed tokens are invalid_request
// and an mfa_token is not an enrollment_token.
func TestEnrollmentNeedsTheCode(t *testing.T) {
	type entry struct {
		app    func(w *ssoWorld) *domain.Application
		finish func(w *ssoWorld, in service.SignInInput) error
	}
	entries := map[string]entry{
		"direct": {func(w *ssoWorld) *domain.Application { return w.app }, func(w *ssoWorld, in service.SignInInput) error {
			_, _, err := w.Svc.LoginSecondStep(ctx, w.app, in, meta)
			return err
		}},
		"authorize": {func(w *ssoWorld) *domain.Application { return w.app }, func(w *ssoWorld, in service.SignInInput) error {
			req, _ := authRequest(w.app)
			_, err := w.Svc.AuthorizeUser(ctx, req, in, appOrigin, meta)
			return err
		}},
		"sso": {func(w *ssoWorld) *domain.Application { return w.signIn }, func(w *ssoWorld, in service.SignInInput) error {
			_, err := w.sso(w.req(), service.SSOInput{SignIn: in})
			return err
		}},
	}
	for name, e := range entries {
		t.Run(name, func(t *testing.T) {
			opened := &openedStore{Store: memory.New()}
			w := newEnrolSSOWorld(t, opened, withWebAuthn)
			carol := w.register("carol@example.com")
			carolSecret := w.enrolMFA(carol)
			bob := w.register("bob@example.com")
			w.setPolicy(w.tenant.ID, mfaRule("all"))
			app := e.app(w)
			enrollment := func() string {
				t.Helper()
				tok, got, err := w.Svc.Login(ctx, app, bob.Email, password, meta)
				return enrollmentFrom(t, tok == nil && got == nil, err)
			}
			mfaToken := func() string {
				t.Helper()
				tok, got, err := w.Svc.Login(ctx, app, carol.Email, password, meta)
				return challengeFrom(t, tok == nil && got == nil, err)
			}
			refused := func(what string, in service.SignInInput, code string) {
				t.Helper()
				opened.take()
				err := e.finish(w, in)
				var de *domain.Error
				if !errors.As(err, &de) || de.Code != code {
					t.Fatalf("%s: got %v, want %s", what, err, code)
				}
				if got := opened.take(); len(got) != 0 {
					t.Fatalf("%s: stored %v", what, got)
				}
				if rec := w.mfaRecordOf(bob); rec != nil && rec.ConfirmedAt != nil {
					t.Fatalf("%s: MFA was turned on", what)
				}
				if n := w.sessionsOf(bob.ID); n != 0 {
					t.Fatalf("%s: %d sessions", what, n)
				}
			}

			token := enrollment()
			refused("no BeginMFAEnrollment", enrolIn(token, "123456"), "mfa_not_started")
			secret := w.enrolSetup(app, token)
			alone := "invalid_mfa_code" // no code is a wrong code
			if name == "sso" {
				alone = "invalid_request" // single sign-on wants the code with the token
			}
			refused("the token alone", service.SignInInput{EnrollmentToken: token}, alone)
			refused("with an mfa_token", service.SignInInput{EnrollmentToken: token, MFAToken: mfaToken(),
				MFACode: w.codeOf(secret)}, "invalid_request")
			refused("with a security key's answer", service.SignInInput{EnrollmentToken: token,
				WebAuthnChallengeID: "x", WebAuthnCredential: []byte("x")}, "invalid_request")
			refused("with an mfa_token and a security key's answer", service.SignInInput{EnrollmentToken: token,
				MFAToken: mfaToken(), WebAuthnChallengeID: "x", WebAuthnCredential: []byte("x")}, "invalid_request")
			refused("with a password", service.SignInInput{EnrollmentToken: token, MFACode: w.codeOf(secret),
				Email: bob.Email, Password: password}, "invalid_request")
			refused("an mfa_token as the enrollment_token", enrolIn(mfaToken(), w.codeOf(carolSecret)), "invalid_enrollment_token")

			// A setup older than ten minutes, with a token that is not.
			w.Clock.Advance(6 * time.Minute)
			late := enrollment()
			w.Clock.Advance(4 * time.Minute)
			refused("an old setup", enrolIn(late, w.codeOf(secret)), "mfa_not_started")

			// A wrong code is refused and spends nothing.
			secret = w.enrolSetup(app, late)
			refused("a wrong code", enrolIn(late, w.wrongCodeOf(secret)), "invalid_mfa_code")
			opened.take()
			must(t, e.finish(w, enrolIn(late, w.codeOf(secret))))
			if len(opened.take()) == 0 || w.sessionsOf(bob.ID) != 1 {
				t.Fatal("the right code opened nothing")
			}
			if n := w.events("user.mfa.failed"); n != 0 {
				t.Fatalf("%d wrong codes counted at enrolment", n)
			}
		})
	}
}

// confirmGate, once armed with n, holds every write that confirms an MFA
// record until n of them have arrived, so that n requests that all checked
// the same unconfirmed record write at once.
type confirmGate struct {
	store.Store
	mu      sync.Mutex
	n       int
	arrived int
	open    chan struct{}
}

func (g *confirmGate) arm(n int) {
	g.mu.Lock()
	g.n, g.arrived, g.open = n, 0, make(chan struct{})
	g.mu.Unlock()
}

func (g *confirmGate) UpdateMFA(c context.Context, m *domain.MFA) error {
	g.mu.Lock()
	open := g.open
	if open != nil && m.ConfirmedAt != nil {
		g.arrived++
		if g.arrived == g.n {
			close(open)
			g.open = nil
		}
	}
	g.mu.Unlock()
	if open != nil && m.ConfirmedAt != nil {
		select {
		case <-open:
		case <-time.After(5 * time.Second):
		}
	}
	return g.Store.UpdateMFA(c, m)
}

// TestEnrollmentTokenRace pins R5: of several requests that finish enrolment
// with the same token and the same right code at once, exactly one turns MFA
// on and opens a session; and no enrollment_token works once MFA is on.
func TestEnrollmentTokenRace(t *testing.T) {
	gate := &confirmGate{Store: memory.New()}
	w := newWorldOn(t, gate, policyServer)
	bob := w.register("bob@example.com")
	w.setPolicy(w.tenant.ID, mfaRule("all"))
	token := w.enrollment(bob)
	secret := w.enrolSetup(w.app, token)
	second := w.enrollment(bob)

	const n = 8
	gate.arm(n)
	code := w.codeOf(secret)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			_, _, errs[i] = w.Svc.LoginSecondStep(ctx, w.app, enrolIn(token, code), meta)
		})
	}
	wg.Wait()
	won := 0
	for _, err := range errs {
		switch {
		case err == nil:
			won++
		case errors.Is(err, domain.ErrMFABusy), errors.Is(err, domain.ErrInvalidEnrollmentToken):
		default:
			t.Fatalf("got %v, want mfa_busy or invalid_enrollment_token", err)
		}
	}
	if won != 1 || w.sessionsOf(bob.ID) != 1 || w.events("user.mfa.enabled") != 1 {
		t.Fatalf("%d succeeded, %d sessions, %d audited; want one of each", won, w.sessionsOf(bob.ID), w.events("user.mfa.enabled"))
	}
	// Neither token works any more, for either call.
	for _, tok := range []string{token, second} {
		_, _, err := w.Svc.LoginSecondStep(ctx, w.app, enrolIn(tok, w.codeOf(secret)), meta)
		wantErr(t, err, domain.ErrInvalidEnrollmentToken)
		wantErr(t, w.beginEnrollment(w.app, tok), domain.ErrInvalidEnrollmentToken)
	}
}

// failSessionStore, once armed, fails the next CreateSession.
type failSessionStore struct {
	store.Store
	armed atomic.Bool
}

func (s *failSessionStore) CreateSession(c context.Context, x *domain.Session) error {
	if s.armed.CompareAndSwap(true, false) {
		return errors.New("store unavailable")
	}
	return s.Store.CreateSession(c, x)
}

// TestEnrollmentThenSessionFails pins Review Focus 1: when the session cannot
// be opened after the code turned MFA on, MFA stays on and the recovery codes
// were never shown, so the user signs in with the next code and replaces them.
// Once per entry: the direct second step, the authorization request and
// single sign-on.
func TestEnrollmentThenSessionFails(t *testing.T) {
	type entry struct {
		app    func(w *ssoWorld) *domain.Application
		finish func(w *ssoWorld, in service.SignInInput) (answered bool, err error)
	}
	entries := map[string]entry{
		"direct": {func(w *ssoWorld) *domain.Application { return w.app }, func(w *ssoWorld, in service.SignInInput) (bool, error) {
			tok, got, err := w.Svc.LoginSecondStep(ctx, w.app, in, meta)
			return tok != nil || got != nil, err
		}},
		"authorize": {func(w *ssoWorld) *domain.Application { return w.app }, func(w *ssoWorld, in service.SignInInput) (bool, error) {
			req, _ := authRequest(w.app)
			res, err := w.Svc.AuthorizeUser(ctx, req, in, appOrigin, meta)
			return res != nil, err
		}},
		"sso": {func(w *ssoWorld) *domain.Application { return w.signIn }, func(w *ssoWorld, in service.SignInInput) (bool, error) {
			a, err := w.sso(w.req(), service.SSOInput{SignIn: in})
			return a != nil, err
		}},
	}
	for name, e := range entries {
		t.Run(name, func(t *testing.T) {
			st := &failSessionStore{Store: memory.New()}
			w := newEnrolSSOWorld(t, st)
			bob := w.register("bob@example.com")
			w.setPolicy(w.tenant.ID, mfaRule("all"))
			app := e.app(w)
			tok, got, err := w.Svc.Login(ctx, app, bob.Email, password, meta)
			token := enrollmentFrom(t, tok == nil && got == nil, err)
			secret := w.enrolSetup(app, token)
			st.armed.Store(true)
			answered, err := e.finish(w, enrolIn(token, w.codeOf(secret)))
			if err == nil || answered {
				t.Fatalf("answered %v, %v; want only the store's error", answered, err)
			}
			if st.armed.Load() {
				t.Fatal("no session was attempted")
			}
			if rec := w.mfaRecordOf(bob); rec == nil || rec.ConfirmedAt == nil {
				t.Fatal("MFA is not on")
			}
			if w.sessionsOf(bob.ID) != 0 {
				t.Fatal("a session was opened")
			}
			tok, got, err = w.Svc.Login(ctx, w.app, bob.Email, password, meta)
			mfaToken := challengeFrom(t, tok == nil && got == nil, err)
			// The code that turned MFA on is used up; the next one signs in.
			_, _, err = w.Svc.LoginMFA(ctx, w.app, mfaToken, w.codeOf(secret), meta)
			wantErr(t, err, domain.ErrInvalidMFACode)
			w.Clock.Advance(30 * time.Second)
			tok, _, err = w.Svc.LoginMFA(ctx, w.app, mfaToken, w.codeOf(secret), meta)
			must(t, err)
			w.Clock.Advance(30 * time.Second)
			codes, err := w.Svc.RegenerateRecoveryCodes(ctx, w.principal(tok), password, w.codeOf(secret), meta)
			must(t, err)
			if len(codes) != 10 {
				t.Fatalf("%d new recovery codes", len(codes))
			}
		})
	}
}

// TestSSORefusesNonPasswordEnrollment pins R6 for single sign-on: an
// enrollment_token from a social or OPAQUE first step at the sign-in app is
// refused as an mfa_token of that kind is, before the code is looked at, and
// still finishes at the direct second step.
func TestSSORefusesNonPasswordEnrollment(t *testing.T) {
	cases := map[string]struct {
		opts  func(*service.Options, *socialtest.Fake)
		token func(w *ssoWorld, fake *socialtest.Fake) string
	}{
		"social": {
			func(o *service.Options, fake *socialtest.Fake) {
				o.SocialKey, o.Social = socialKey, fake.Client(5*time.Second)
			},
			func(w *ssoWorld, fake *socialtest.Fake) string {
				app, err := w.Store.GetApplication(ctx, w.tenant.ID, w.signIn.ID)
				must(w.t, err)
				app.RedirectURIs = append(app.RedirectURIs, socialCallback)
				must(w.t, w.Store.UpdateApplication(ctx, app, app.UpdatedAt))
				w.configure(w.tenant.ID, "google", false)
				w.link(w.user.ID, "google", googleAda.Sub)
				st, err := w.Svc.StartExternalLogin(ctx, app, "google", socialCallback, meta)
				must(w.t, err)
				code, state := fake.ConsentGoogle(st.AuthorizationURL, googleAda)
				tok, u, err := w.Svc.FinishExternalLogin(ctx, app, "google", state, code, meta)
				return enrollmentFrom(w.t, tok == nil && u == nil, err)
			},
		},
		"OPAQUE": {
			func(o *service.Options, _ *socialtest.Fake) { withMFAAndOPAQUE(o) },
			func(w *ssoWorld, _ *socialtest.Fake) string {
				now := w.Clock.Now()
				rec := &domain.OPAQUERecord{ID: security.NewID(), TenantID: w.tenant.ID, UserID: w.user.ID, Suite: pake.Suite,
					Record: security.RandomBytes(32), CreatedAt: now}
				must(w.t, w.Store.SetOPAQUERecord(ctx, rec, now, time.Time{}))
				st, err := w.Svc.OPAQUELoginStart(ctx, w.signIn, w.user.Email, ke1, meta)
				must(w.t, err)
				tok, u, err := w.Svc.OPAQUELoginFinish(ctx, w.signIn, st.LoginID, proof(rec.Record, ke1), meta)
				return enrollmentFrom(w.t, tok == nil && u == nil, err)
			},
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			fake := socialtest.New(t)
			w := newEnrolSSOWorld(t, nil, func(o *service.Options) { c.opts(o, fake) })
			fake.Now = w.Clock.Now
			w.setPolicy(w.tenant.ID, mfaRule("all"))
			token := c.token(w, fake)
			secret := w.enrolSetup(w.signIn, token)
			code := w.codeOf(secret)
			_, err := w.sso(w.req(), service.SSOInput{SignIn: enrolIn(token, code)})
			if err == nil || err.Error() != service.ErrSSOFirstStep.Error() {
				t.Fatalf("got %v, want %v", err, service.ErrSSOFirstStep)
			}
			if n, _ := w.st.counts(); n != 0 || w.sessionsOf(w.user.ID) != 0 {
				t.Fatal("a refused first step started a shared sign-in or opened a session")
			}
			if rec := w.mfaRecordOf(w.user); rec == nil || rec.ConfirmedAt != nil {
				t.Fatal("the refused step turned MFA on, or removed the setup")
			}
			// The token and code were not used up: the direct second step takes them.
			tok, _, err := w.Svc.LoginSecondStep(ctx, w.signIn, enrolIn(token, code), meta)
			must(t, err)
			if len(tok.RecoveryCodes) != 10 {
				t.Fatal("no recovery codes")
			}
		})
	}
}
