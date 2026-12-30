package service_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
)

// grantStore runs onUpdateMFA once, just before the next MFA write: the write
// that uses up a code or turns MFA on.
type grantStore struct {
	store.Store
	onUpdateMFA func()
}

func (s *grantStore) UpdateMFA(ctx context.Context, m *domain.MFA) error {
	if hook := s.onUpdateMFA; hook != nil {
		s.onUpdateMFA = nil
		hook()
	}
	return s.Store.UpdateMFA(ctx, m)
}

// Once a code is used or MFA is turned on, the sign-in goes on with the grants
// that were checked: roles added meanwhile cannot refuse it.
func TestOversizeTokenAfterTheSecondStepStarted(t *testing.T) {
	grow := func(t *testing.T, w *ssoWorld, st *grantStore) {
		r := w.hugeRole()
		st.onUpdateMFA = func() { must(t, w.Svc.AssignRole(ctx, w.tenant.ID, w.user.ID, r.ID, meta)) }
	}
	ran := func(t *testing.T, st *grantStore) {
		t.Helper()
		if st.onUpdateMFA != nil {
			t.Fatal("the roles were never added")
		}
	}
	for name, start := range map[string]func(w *ssoWorld) (first error, finish func(mfaToken, code string) error){
		"direct": func(w *ssoWorld) (error, func(string, string) error) {
			_, _, err := w.Svc.Login(ctx, w.app, w.user.Email, password, meta)
			return err, func(mfaToken, code string) error {
				_, _, err := w.Svc.LoginMFA(ctx, w.app, mfaToken, code, meta)
				return err
			}
		},
		"authorize": func(w *ssoWorld) (error, func(string, string) error) {
			req, _ := authRequest(w.codeApp())
			_, err := w.Svc.AuthorizeWithPassword(ctx, req, w.user.Email, password, "", meta)
			return err, func(mfaToken, code string) error {
				_, err := w.Svc.AuthorizeWithMFA(ctx, req, mfaToken, code, "", meta)
				return err
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			st := &grantStore{Store: memory.New()}
			w := newSSOWorldOn(t, st, withMFA)
			secret := w.enrolMFA(w.user)
			err, finish := start(w)
			mfaToken := challengeFrom(t, true, err)
			grow(t, w, st)
			must(t, finish(mfaToken, totp(secret, w)))
			ran(t, st)
		})
	}
	t.Run("shared sign-in", func(t *testing.T) {
		st := &grantStore{Store: memory.New()}
		w := newSSOWorldOn(t, st, withMFA)
		secret := w.enrolMFA(w.user)
		_, err := w.sso(w.req(), creds(w.user))
		var de *domain.Error
		if !errors.As(err, &de) || de.Code != "mfa_required" {
			t.Fatalf("got %v, want mfa_required", err)
		}
		grow(t, w, st)
		_, err = w.sso(w.req(), service.SSOInput{SignIn: service.SignInInput{MFAToken: de.Details["mfa_token"], MFACode: totp(secret, w)}})
		must(t, err)
		ran(t, st)
	})
	t.Run("enrolment", func(t *testing.T) {
		st := &grantStore{Store: memory.New()}
		w := newSSOWorldOn(t, st, withMFA)
		w.setPolicy(w.tenant.ID, mfaRule("all"))
		_, _, err := w.Svc.Login(ctx, w.app, w.user.Email, password, meta)
		token := enrollmentFrom(t, true, err)
		secret := w.enrolSetup(w.app, token)
		grow(t, w, st)
		tok, _, err := w.Svc.LoginSecondStep(ctx, w.app, enrolIn(token, w.codeOf(secret)), meta)
		must(t, err)
		if len(tok.RecoveryCodes) == 0 {
			t.Fatal("no recovery codes")
		}
		ran(t, st)
	})
}

func TestOversizeTokenSharedSignInUseTouchesNothing(t *testing.T) {
	w := newSSOWorld(t)
	a := w.start(w.user)
	before := w.shared(a.SSOToken).LastUsedAt
	w.Clock.Advance(time.Minute)
	must(t, w.Svc.AssignRole(ctx, w.tenant.ID, w.user.ID, w.hugeRole().ID, meta))
	_, err := w.use(a.SSOToken)
	wantErr(t, err, domain.ErrTokenTooLarge)
	if after := w.shared(a.SSOToken).LastUsedAt; !after.Equal(before) {
		t.Fatalf("a refused use moved last_used_at from %v to %v", before, after)
	}
}

// A session whose shared sign-in has ended is unusable whatever its size.
func TestOversizeTokenRefreshOfAnEndedSharedSignIn(t *testing.T) {
	w := newSSOWorld(t)
	a := w.start(w.user)
	tok := w.redeem(a.Code)
	must(t, w.Svc.AssignRole(ctx, w.tenant.ID, w.user.ID, w.hugeRole().ID, meta))
	x := w.shared(a.SSOToken)
	_, err := w.Store.EndSSOSessions(ctx, x.TenantID, store.SSOFilter{ID: x.ID}, w.Clock.Now())
	must(t, err)
	_, err = w.Svc.Refresh(ctx, w.target, tok.RefreshToken, meta)
	wantErr(t, err, domain.ErrInvalidRefreshToken)
}

// Each refusal is one audit event that names the reason and nothing of the
// token.
func TestOversizeTokenIsAudited(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	tok := w.login(u.Email)
	app := w.codeApp()
	req, verifier := authRequest(app)
	a, err := w.Svc.AuthorizeWithPassword(ctx, req, u.Email, password, "", meta)
	must(t, err)
	r := w.hugeRole()
	must(t, w.Svc.AssignRole(ctx, w.tenant.ID, u.ID, r.ID, meta))
	must(t, w.Svc.AssignApplicationRole(ctx, w.tenant.ID, w.app.ID, r.ID, meta))

	for i, refuse := range []func() error{
		func() error { _, _, err := w.Svc.Login(ctx, w.app, u.Email, password, meta); return err },
		func() error { _, err := w.Svc.Refresh(ctx, w.app, tok.RefreshToken, meta); return err },
		func() error {
			_, _, err := w.Svc.ExchangeCode(ctx, app, a.Code, a.RedirectURI, verifier, meta)
			return err
		},
		func() error { _, _, err := w.Svc.ClientCredentialsGrant(ctx, w.app, "", meta); return err },
	} {
		wantErr(t, refuse(), domain.ErrTokenTooLarge)
		events := w.auditEvents(w.tenant.ID, "token.refused")
		if len(events) != i+1 {
			t.Fatalf("refusal %d: %d events", i, len(events))
		}
		for _, e := range events {
			if len(e.Metadata) != 2 || e.Metadata["reason"] != "token_too_large" || e.Metadata["client_id"] == "" {
				t.Fatalf("metadata %v", e.Metadata)
			}
		}
	}
}

func TestOversizeTokenLegacyFlow(t *testing.T) {
	w := newWorld(t, nil)
	app, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("legacy"),
		RedirectURIs: &[]string{oauthCallback}}, meta)
	must(t, err)
	verifier := []byte("0123456789abcdef0123456789abcdef")
	u, err := w.Svc.LegacyRegister(ctx, app.Application, "ada", "ada@example.com",
		base64.RawURLEncoding.EncodeToString([]byte("salt-salt-salt-1")), base64.RawURLEncoding.EncodeToString(verifier), meta)
	must(t, err)
	loginToken := func() string {
		id, challenge, _, err := w.Svc.LegacyChallenge(ctx, app.Application, "ada")
		must(t, err)
		mac := hmac.New(sha256.New, verifier)
		mac.Write(challenge)
		login, err := w.Svc.LegacyVerify(ctx, app.Application, "ada", id, mac.Sum(nil), meta)
		must(t, err)
		return login
	}
	req := service.AuthorizeRequest{ClientID: app.ClientID, RedirectURI: oauthCallback, ResponseType: "code"}
	code, err := w.Svc.LegacyAuthorize(ctx, loginToken(), req, meta)
	must(t, err)
	r := w.hugeRole()
	must(t, w.Svc.AssignRole(ctx, w.tenant.ID, u.ID, r.ID, meta))

	sessions := w.sessionsOf(u.ID)
	_, err = w.Svc.LegacyAuthorize(ctx, loginToken(), req, meta)
	wantErr(t, err, domain.ErrTokenTooLarge)
	if w.sessionsOf(u.ID) != sessions {
		t.Fatal("a refused authorization left a session")
	}
	_, _, err = w.Svc.LegacyExchangeCode(ctx, app.Application, code, oauthCallback, meta)
	wantErr(t, err, domain.ErrTokenTooLarge)
}

func TestOversizeTokenPasskeySignIn(t *testing.T) {
	w := newPasskeyWorld(t, false)
	pk := w.addPasskey("cred-1")
	sessions := w.sessionsOf(w.user.ID)
	must(t, w.Svc.AssignRole(ctx, w.tenant.ID, w.user.ID, w.hugeRole().ID, meta))
	tok, _, err := w.signIn(pk)
	wantErr(t, err, domain.ErrTokenTooLarge)
	if tok != nil || w.sessionsOf(w.user.ID) != sessions {
		t.Fatal("a refused passkey sign-in opened a session")
	}
}

// A provider account that is linked opens no session either, and gets no
// second link.
func TestOversizeTokenLinkedProviderSignIn(t *testing.T) {
	w := newGenericWorld(t)
	w.configureOIDC("acme-sso", signUpOn)
	u, p := w.signedIn("ada@example.com")
	linked, err := w.linkAt(p, "acme-sso", oidcAda)
	must(t, err)
	must(t, w.Svc.AssignRole(ctx, w.tenant.ID, u.ID, w.hugeRole().ID, meta))
	sessions := w.sessionsOf(u.ID)
	for i, c := range []struct {
		name   string
		signIn func() error
	}{
		{"direct", func() error {
			tok, _, err := w.signInAt(w.app, "acme-sso", oidcAda)
			if tok != nil {
				t.Fatal("a refused sign-in returned tokens")
			}
			return err
		}},
		{"code flow", func() error {
			req, _ := authRequest(w.app)
			st, err := w.Svc.StartExternalAuthorize(ctx, req, "acme-sso", socialCallback, appOrigin, meta)
			must(t, err)
			code, state := w.oidc.Consent(st.AuthorizationURL, oidcAda)
			res, err := w.Svc.AuthorizeWithExternal(ctx, req, state, code, appOrigin, meta)
			if res != nil {
				t.Fatal("a refused authorization returned a code")
			}
			return err
		}},
	} {
		wantErr(t, c.signIn(), domain.ErrTokenTooLarge)
		if n := w.failures(w.tenant.ID, "token_too_large"); n != i+1 {
			t.Fatalf("%s: %d audited refusals, want %d", c.name, n, i+1)
		}
		if n := w.sessionsOf(u.ID); n != sessions {
			t.Fatalf("%s: %d sessions, want %d", c.name, n, sessions)
		}
		if ids := w.links(u.ID); len(ids) != 1 || ids[0].ID != linked.ID || w.userCount() != 1 {
			t.Fatalf("%s: links %+v of %d users", c.name, ids, w.userCount())
		}
	}
}

// The second step with a security key must not use up its challenge.
func TestOversizeTokenWebAuthnKeepsTheChallenge(t *testing.T) {
	w := newWebAuthnWorld(t)
	w.addKey("laptop", "cred-1")
	token := w.challenge()
	st := w.startLogin(w.app, token)
	r := w.hugeRole()
	must(t, w.Svc.AssignRole(ctx, w.tenant.ID, w.user.ID, r.ID, meta))
	_, _, err := w.finishLogin(token, st, assertion(st, "cred-1", 1))
	wantErr(t, err, domain.ErrTokenTooLarge)

	must(t, w.Svc.UnassignRole(ctx, w.tenant.ID, w.user.ID, r.ID, meta))
	_, _, err = w.finishLogin(token, st, assertion(st, "cred-1", 1))
	must(t, err)
}
