package service_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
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
		u, err := w.Svc.LegacyRegister(ctx, app, "ada", "ada@example.com",
			base64.RawURLEncoding.EncodeToString([]byte("salt-salt-salt-1")), base64.RawURLEncoding.EncodeToString(verifier), meta)
		must(t, err)
		verify := func() (string, error) {
			id, challenge, _, err := w.Svc.LegacyChallenge(ctx, app, "ada")
			must(t, err)
			mac := hmac.New(sha256.New, verifier)
			mac.Write(challenge)
			return w.Svc.LegacyVerify(ctx, app, "ada", id, mac.Sum(nil), meta)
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

// enrolWorld is a WebAuthn world under mfa_required "all": its user (ada)
// has MFA, and bob has none.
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
	_, err := w.Svc.BeginMFAEnrollment(ctx, app, token, meta)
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

	setup, err := w.Svc.BeginMFAEnrollment(ctx, w.app, token, meta)
	must(t, err)
	if setup.Secret == "" || !strings.HasPrefix(setup.URI, "otpauth://totp/") || setup.ExpiresIn != 600 {
		t.Fatalf("setup %+v", setup)
	}
	first := w.mfaRecordOf(bob)
	if first == nil || first.ConfirmedAt != nil {
		t.Fatalf("want an unconfirmed MFA record, got %+v", first)
	}
	again, err := w.Svc.BeginMFAEnrollment(ctx, w.app, token, meta)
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
		"another application": begin(otherApp, token),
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
