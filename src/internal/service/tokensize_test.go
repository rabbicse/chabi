package service_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
)

// hugeRole holds more permission names than a token of jwt.MaxTokenBytes can
// carry.
func (w *world) hugeRole() *domain.Role {
	w.t.Helper()
	names := make([]string, 200)
	for i := range names {
		names[i] = fmt.Sprintf("huge%03d:%s", i, strings.Repeat("x", 90))
	}
	return w.role(w.tenant.ID, "huge", names...)
}

func (w *world) deviceCount(u *domain.User) int {
	w.t.Helper()
	_, n, err := w.Store.ListDevices(ctx, u.TenantID, u.ID, store.Page{})
	must(w.t, err)
	return n
}

// codeApp is an application that can use the authorization code flow.
func (w *world) codeApp() *domain.Application {
	w.t.Helper()
	app, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{
		Name: ptr("code"), Type: ptr(domain.AppPublic), RedirectURIs: ptr([]string{oauthCallback}),
	}, meta)
	must(w.t, err)
	return app.Application
}

func TestOversizeTokenLoginOpensNothing(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	r := w.hugeRole()
	must(t, w.Svc.AssignRole(ctx, w.tenant.ID, u.ID, r.ID, meta))

	tok, _, err := w.Svc.Login(ctx, w.app, u.Email, password, meta)
	wantErr(t, err, domain.ErrTokenTooLarge)
	if tok != nil || w.sessionsOf(u.ID) != 0 || w.deviceCount(u) != 0 || w.events("user.login.succeeded") != 0 {
		t.Fatalf("tokens %v, %d sessions, %d devices", tok, w.sessionsOf(u.ID), w.deviceCount(u))
	}

	req, _ := authRequest(w.codeApp())
	_, err = w.Svc.AuthorizeWithPassword(ctx, req, u.Email, password, "", meta)
	wantErr(t, err, domain.ErrTokenTooLarge)
	if w.sessionsOf(u.ID) != 0 {
		t.Fatal("a refused authorization left a session")
	}

	// A wrong password is answered as for anyone else.
	_, _, err = w.Svc.Login(ctx, w.app, u.Email, "wrong-password-123", meta)
	wantErr(t, err, domain.ErrInvalidCredentials)
}

func TestOversizeTokenRefreshKeepsTheRefreshToken(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	tok := w.login(u.Email)
	r := w.hugeRole()
	must(t, w.Svc.AssignRole(ctx, w.tenant.ID, u.ID, r.ID, meta))

	for range 2 {
		_, err := w.Svc.Refresh(ctx, w.app, tok.RefreshToken, meta)
		wantErr(t, err, domain.ErrTokenTooLarge)
	}
	if w.events("token.reuse_detected") != 0 {
		t.Fatal("the refused refresh spent the token")
	}
	must(t, w.Svc.UnassignRole(ctx, w.tenant.ID, u.ID, r.ID, meta))
	next, err := w.Svc.Refresh(ctx, w.app, tok.RefreshToken, meta)
	must(t, err)
	w.claims(next.AccessToken)
}

// Roles added between the authorization and the token request: the code is
// spent, so the session it opened is ended.
func TestOversizeTokenCodeExchangeEndsTheSession(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	app := w.codeApp()
	req, verifier := authRequest(app)
	a, err := w.Svc.AuthorizeWithPassword(ctx, req, u.Email, password, "", meta)
	must(t, err)
	must(t, w.Svc.AssignRole(ctx, w.tenant.ID, u.ID, w.hugeRole().ID, meta))

	_, _, err = w.Svc.ExchangeCode(ctx, app, a.Code, a.RedirectURI, verifier, meta)
	wantErr(t, err, domain.ErrTokenTooLarge)
	list, _, err := w.Store.ListSessions(ctx, u.TenantID, store.SessionFilter{UserID: u.ID, ActiveOnly: true, Now: w.Clock.Now()}, store.Page{})
	must(t, err)
	if len(list) != 0 {
		t.Fatalf("%d sessions left open", len(list))
	}
}

func TestOversizeTokenMachineGrant(t *testing.T) {
	w := newWorld(t, nil)
	must(t, w.Svc.AssignApplicationRole(ctx, w.tenant.ID, w.app.ID, w.hugeRole().ID, meta))
	tok, _, err := w.Svc.ClientCredentialsGrant(ctx, w.app, "", meta)
	wantErr(t, err, domain.ErrTokenTooLarge)
	if tok != nil || w.events("token.client_credentials") != 0 {
		t.Fatal("a refused grant issued something")
	}
	// Narrowing the scope makes the token fit.
	tok, _, err = w.Svc.ClientCredentialsGrant(ctx, w.app, "huge000:"+strings.Repeat("x", 90), meta)
	must(t, err)
	w.claims(tok.AccessToken)
}

// The second step must not use up the mfa_token or the code.
func TestOversizeTokenMFAKeepsTheCode(t *testing.T) {
	w := newSSOWorldWith(t, withMFA)
	u := w.user
	secret := w.enrolMFA(u)
	_, _, err := w.Svc.Login(ctx, w.app, u.Email, password, meta)
	mfaToken := challengeFrom(t, true, err)
	r := w.hugeRole()
	must(t, w.Svc.AssignRole(ctx, w.tenant.ID, u.ID, r.ID, meta))
	sessions := w.sessionsOf(u.ID)

	code := totp(secret, w)
	_, _, err = w.Svc.LoginMFA(ctx, w.app, mfaToken, code, meta)
	wantErr(t, err, domain.ErrTokenTooLarge)
	_, _, err = w.Svc.Login(ctx, w.app, u.Email, password, meta)
	wantErr(t, err, domain.ErrTokenTooLarge)
	if w.sessionsOf(u.ID) != sessions {
		t.Fatal("a refused sign-in left a session")
	}

	must(t, w.Svc.UnassignRole(ctx, w.tenant.ID, u.ID, r.ID, meta))
	_, _, err = w.Svc.LoginMFA(ctx, w.app, mfaToken, code, meta)
	must(t, err)
}

func TestOversizeTokenSharedSignIn(t *testing.T) {
	w := newSSOWorld(t)
	a := w.start(w.user)
	w.redeem(a.Code)
	sessions := w.sessionsOf(w.user.ID)
	r := w.hugeRole()
	must(t, w.Svc.AssignRole(ctx, w.tenant.ID, w.user.ID, r.ID, meta))

	_, err := w.use(a.SSOToken)
	wantErr(t, err, domain.ErrTokenTooLarge)
	if w.sessionsOf(w.user.ID) != sessions || w.ended(w.shared(a.SSOToken)) {
		t.Fatal("a refused use changed something")
	}
	_, err = w.sso(w.req(), creds(w.user))
	wantErr(t, err, domain.ErrTokenTooLarge)
	if w.sessionsOf(w.user.ID) != sessions {
		t.Fatal("a refused sign-in left a session")
	}

	must(t, w.Svc.UnassignRole(ctx, w.tenant.ID, w.user.ID, r.ID, meta))
	_, err = w.use(a.SSOToken)
	must(t, err)
}

// Turning MFA on answers the recovery codes only if the sign-in finishes, so
// it must not happen for a user whose token cannot be issued.
func TestOversizeTokenEnrollmentChangesNothing(t *testing.T) {
	w := newSSOWorldWith(t, withMFA)
	w.setPolicy(w.tenant.ID, mfaRule("all"))
	_, _, err := w.Svc.Login(ctx, w.app, w.user.Email, password, meta)
	token := enrollmentFrom(t, true, err)
	secret := w.enrolSetup(w.app, token)
	r := w.hugeRole()
	must(t, w.Svc.AssignRole(ctx, w.tenant.ID, w.user.ID, r.ID, meta))

	_, _, err = w.Svc.LoginSecondStep(ctx, w.app, enrolIn(token, w.codeOf(secret)), meta)
	wantErr(t, err, domain.ErrTokenTooLarge)
	_, _, err = w.Svc.Login(ctx, w.app, w.user.Email, password, meta)
	wantErr(t, err, domain.ErrTokenTooLarge)
	if rec := w.mfaRecordOf(w.user); rec == nil || rec.ConfirmedAt != nil || w.sessionsOf(w.user.ID) != 0 {
		t.Fatal("a refused enrolment turned MFA on or opened a session")
	}

	must(t, w.Svc.UnassignRole(ctx, w.tenant.ID, w.user.ID, r.ID, meta))
	tok, _, err := w.Svc.LoginSecondStep(ctx, w.app, enrolIn(token, w.codeOf(secret)), meta)
	must(t, err)
	if len(tok.RecoveryCodes) == 0 {
		t.Fatal("no recovery codes")
	}
}

// A refused sign-in still had the right password, so it must not add up to a
// lock.
func TestOversizeTokenDoesNotCountTowardsALock(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	must(t, w.Svc.AssignRole(ctx, w.tenant.ID, u.ID, w.hugeRole().ID, meta))
	for range 2 {
		_, _, err := w.Svc.Login(ctx, w.app, u.Email, "wrong-password-123", meta)
		wantErr(t, err, domain.ErrInvalidCredentials)
	}
	_, _, err := w.Svc.Login(ctx, w.app, u.Email, password, meta)
	wantErr(t, err, domain.ErrTokenTooLarge)
	_, _, err = w.Svc.Login(ctx, w.app, u.Email, "wrong-password-123", meta)
	wantErr(t, err, domain.ErrInvalidCredentials)
	if w.events("user.locked") != 0 {
		t.Fatal("the account was locked")
	}
}
