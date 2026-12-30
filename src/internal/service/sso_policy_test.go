package service_test

import (
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/service/ssotest"
	"github.com/rabbicse/chabi/src/internal/store/memory"
)

// The tenant's MFA rule and single sign-on (rule R18 of the review checklist).
// The suite runs the first and the last of these on every store
// (ssotest, MFARule). Single sign-on is not ready to use and has not been
// independently reviewed.

// TestSSOPromptNoneUnderTheMFARule: with prompt=none, a shared sign-in opened
// without a second factor is refused with login_required and the address where
// the application expects it, and nothing is opened or ended. One opened with
// a second factor gets a code, and the ID token says so, with the time of the
// shared sign-in.
func TestSSOPromptNoneUnderTheMFARule(t *testing.T) {
	silent := func(w *ssoWorld) service.AuthorizeRequest {
		req := w.req()
		req.Prompt, req.State = "none", "state-1"
		return req
	}

	t.Run("password", func(t *testing.T) {
		w := newEnrolSSOWorld(t, nil)
		a := w.start(w.user)
		x := w.shared(a.SSOToken)
		w.setPolicy(w.tenant.ID, mfaRule("all"))
		w.Clock.Advance(time.Minute)

		before, coded := w.sessionsOf(w.user.ID), false
		w.st.at(beforeCode, func() { coded = true })
		b, err := w.sso(silent(w), tokenOnly(a.SSOToken))
		w.st.at(beforeCode, nil)
		wantPromptError(t, err, domain.ErrLoginRequired, silent(w))
		wantSharedErrorsUntouched(t)
		if b != nil || coded || w.sessionsOf(w.user.ID) != before {
			t.Fatalf("a refused prompt=none answered %v, made a code %v, or opened a session", b != nil, coded)
		}
		if w.ended(x) || w.events("sso.ended") != 0 {
			t.Fatal("the refusal ended the shared sign-in")
		}
		// Only the rule stood in the way.
		w.setPolicy(w.tenant.ID, mfaRule("off"))
		b, err = w.sso(silent(w), tokenOnly(a.SSOToken))
		must(t, err)
		w.redeem(b.Code)
	})

	t.Run("password_and_totp", func(t *testing.T) {
		w := newEnrolSSOWorld(t, nil)
		secret := w.enrolMFA(w.user)
		a := w.signInWithMFA(w.req(), "", secret)
		signedIn := w.shared(a.SSOToken).AuthTime
		w.setPolicy(w.tenant.ID, mfaRule("all"))
		w.Clock.Advance(10 * time.Minute)

		b, err := w.sso(silent(w), tokenOnly(a.SSOToken))
		must(t, err)
		if b.SSOToken != "" || !b.AuthTime.Equal(signedIn) {
			t.Fatal("a use returned an sso_token or moved auth_time")
		}
		wantAMR(t, w.world, w.target, w.redeem(b.Code), []string{domain.AuthPassword, domain.AuthTOTP},
			[]string{"pwd", "otp", "mfa"}, signedIn, true)
	})
}

// TestMFARuleTurnedOnDuringSSO: the rule is turned on at each step of a use, a
// sign-in or a code exchange that has no second factor and has already passed
// the check of the rule. The call itself can still answer with a code, as when
// a shared logout runs at that moment, but the code cannot be exchanged; and
// tokens already on their way are refused at their next check.
func TestMFARuleTurnedOnDuringSSO(t *testing.T) {
	// noTokens checks that the code of b, if there is one, gives no tokens.
	noTokens := func(t *testing.T, w *ssotest.World, b *service.SSOAuthorization) {
		t.Helper()
		if b == nil {
			return
		}
		tok, err := w.Exchange(b.Code)
		wantErr(t, err, domain.ErrInvalidGrant)
		if tok != nil {
			t.Fatal("a refused exchange returned tokens")
		}
	}

	for _, step := range []ssotest.Step{ssotest.AfterTouch, ssotest.BeforeCreateSession, ssotest.AfterCreateSession, ssotest.BeforeCode} {
		t.Run(string(step), func(t *testing.T) {
			w := ssotest.NewWorld(t, memory.New(), ssotest.WithMFA)
			a := w.Start(w.User)
			x := w.Shared(a.SSOToken)
			ran := false
			w.Steps.At(step, func() { ran = true; w.RequireMFA("all") })
			b, err := w.Silent(a.SSOToken)
			if !ran {
				t.Fatalf("the use never reached %s, so the rule was not turned on", step)
			}
			if (err == nil) != (b != nil) {
				t.Fatalf("the use answered %v and %s", b != nil, ssotest.Code(err))
			}
			noTokens(t, w, b)
			if _, err = w.Silent(a.SSOToken); ssotest.Code(err) != "login_required" {
				t.Fatalf("the next use answered %s, want login_required", ssotest.Code(err))
			}
			if w.Ended(x) {
				t.Fatal("turning the rule on ended the shared sign-in")
			}
		})
	}

	// A first sign-in in flight. The tenant changed since it was read, so the
	// new shared sign-in, whose token nobody gets, is ended.
	t.Run(string(ssotest.BeforeCreateSSO), func(t *testing.T) {
		w := ssotest.NewWorld(t, memory.New(), ssotest.WithMFA)
		coded := false
		w.Steps.At(ssotest.BeforeCode, func() { coded = true })
		w.Steps.At(ssotest.BeforeCreateSSO, func() { w.RequireMFA("all") })
		b, err := w.SSO(w.Req(), w.Again(w.User, ""))
		wantPromptError(t, err, domain.ErrLoginRequired, w.Req())
		if b != nil || coded {
			t.Fatal("a refused sign-in returned an answer or stored a code")
		}
		started := w.Steps.Started()
		if len(started) != 1 {
			t.Fatalf("%d shared sign-ins were started, want 1", len(started))
		}
		x, err := w.Steps.GetSSOSession(ctx, w.Tenant.ID, started[0])
		must(t, err)
		if x.EndedAt == nil {
			t.Fatal("the new shared sign-in was not ended")
		}
		w.NoneSurvive(x, nil)
	})

	// Signing in again with the old token. The shared sign-in existed before,
	// so the change of the tenant does not end it: the caller gets the new
	// token, and can end the shared sign-in with it, but it opens nothing.
	t.Run(string(ssotest.BeforeRenew), func(t *testing.T) {
		w := ssotest.NewWorld(t, memory.New(), ssotest.WithMFA)
		a := w.Start(w.User)
		x := w.Shared(a.SSOToken)
		w.Steps.At(ssotest.BeforeRenew, func() { w.RequireMFA("all") })
		b, err := w.SSO(w.Req(), w.Again(w.User, a.SSOToken))
		must(t, err)
		if b.SSOToken == "" {
			t.Fatal("the renewal kept the new token to itself")
		}
		noTokens(t, w, b)
		if _, err = w.Silent(b.SSOToken); ssotest.Code(err) != "login_required" {
			t.Fatalf("a use of the renewed shared sign-in answered %s, want login_required", ssotest.Code(err))
		}
		must(t, w.Logout(b.SSOToken))
		if !w.Ended(x) {
			t.Fatal("the new token does not end the shared sign-in")
		}
		w.NoneSurvive(x, nil)
	})

	// The exchange has passed its check of the rule and returns tokens. They
	// fail at their next check.
	t.Run(string(ssotest.BeforeTokens), func(t *testing.T) {
		w := ssotest.NewWorld(t, memory.New(), ssotest.WithMFA)
		a := w.Start(w.User)
		ran := false
		w.Steps.At(ssotest.BeforeTokens, func() { ran = true; w.RequireMFA("all") })
		tok, err := w.Exchange(a.Code)
		if !ran {
			t.Fatal("the exchange never reached before-tokens, so the rule was not turned on")
		}
		must(t, err)
		if _, err := w.Svc.Authenticate(ctx, tok.AccessToken); ssotest.Code(err) != "invalid_token" {
			t.Fatalf("the access token answered %s, want invalid_token", ssotest.Code(err))
		}
		if w.StillOpen(tok) {
			t.Fatal("the refresh token still works")
		}
	})
}

// TestSSOEnrollmentReplacesTheSharedSignIn: the browser's shared sign-in has
// no second factor when the rule is turned on. Signing in again with the old
// sso_token asks for enrolment and changes nothing; the first code of the new
// authenticator ends the old shared sign-in with its session, and answers with
// a code and the token of a new one, which a shared logout ends.
func TestSSOEnrollmentReplacesTheSharedSignIn(t *testing.T) {
	w := newEnrolSSOWorld(t, nil)
	a := w.start(w.user)
	x := w.shared(a.SSOToken)
	first := w.redeem(a.Code)
	w.setPolicy(w.tenant.ID, mfaRule("all"))
	w.Clock.Advance(time.Minute)

	b, err := w.sso(w.req(), again(w.user, a.SSOToken))
	token := enrollmentFrom(t, b == nil, err)
	secret := w.enrolSetup(w.signIn, token)
	if created, renewed := w.st.counts(); created != 1 || renewed != 0 || w.ended(x) || w.revoked(first.SessionID) {
		t.Fatal("asking for enrolment changed the shared sign-in or its session")
	}

	b, err = w.sso(w.req(), service.SSOInput{SSOToken: a.SSOToken, SignIn: enrolIn(token, totp(secret, w))})
	must(t, err)
	if b.SSOToken == "" || b.SSOToken == a.SSOToken || b.Code == "" || len(b.RecoveryCodes) != 10 {
		t.Fatal("enrolment did not return a new sso_token, a code and ten recovery codes")
	}
	y := w.shared(b.SSOToken)
	if y.ID == x.ID || w.ended(y) {
		t.Fatal("the new sso_token does not name a new shared sign-in that works")
	}
	if created, renewed := w.st.counts(); created != 2 || renewed != 0 {
		t.Fatalf("%d shared sign-ins created and %d renewed, want 2 and 0", created, renewed)
	}
	if !w.ended(x) || !w.revoked(first.SessionID) {
		t.Fatal("the old shared sign-in, or its session, is still open")
	}
	_, err = w.use(a.SSOToken)
	wantSSOCode(t, err, "login_required")

	second := w.redeem(b.Code)
	if w.session(second.SessionID).SSOSessionID != y.ID || w.revoked(second.SessionID) {
		t.Fatal("the new session is not an open session of the new shared sign-in")
	}
	// The old token ends nothing now; the new one ends the new shared sign-in.
	must(t, w.logout(a.SSOToken))
	if w.ended(y) {
		t.Fatal("a logout with the old token ended the new shared sign-in")
	}
	must(t, w.logout(b.SSOToken))
	if !w.ended(y) || !w.revoked(second.SessionID) || w.stillOpen(second) {
		t.Fatal("the shared logout did not end the new shared sign-in and its session")
	}
}

// TestSSOOfAnAdministratorThroughAGroup: the rule "admins" covers a user who is
// an administrator only through a group, so a shared sign-in that they opened
// without a second factor opens nothing while they are in it.
func TestSSOOfAnAdministratorThroughAGroup(t *testing.T) {
	w := newEnrolSSOWorld(t, nil)
	g := w.groupWith("staff", w.role(w.tenant.ID, "boss", domain.PermissionAdmin))
	w.setPolicy(w.tenant.ID, mfaRule("admins"))
	a := w.start(w.user)
	x := w.shared(a.SSOToken)
	b, err := w.use(a.SSOToken)
	must(t, err) // not an administrator yet
	w.redeem(b.Code)

	w.join(w.user, g)
	before := w.sessionsOf(w.user.ID)
	b, err = w.use(a.SSOToken)
	wantSSOCode(t, err, domain.ErrLoginRequired.Code)
	if b != nil || w.sessionsOf(w.user.ID) != before {
		t.Fatalf("a refused use answered %v, or opened a session", b != nil)
	}
	if w.ended(x) {
		t.Fatal("the refusal ended the shared sign-in")
	}

	// Only the group stood in the way.
	w.leave(w.user, g)
	b, err = w.use(a.SSOToken)
	must(t, err)
	w.redeem(b.Code)
}
