package ssotest

import (
	"encoding/base32"
	"errors"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/jwt"
)

// The tenant's MFA rule (mfa_required in the tenant's policy) and shared
// sign-ins. Single sign-on is not ready to use and has not been independently
// reviewed.

// WithMFA gives the service an MFA key. Without one nobody can set MFA up, and
// a tenant cannot require it.
func WithMFA(o *service.Options) { o.MFAKey = strings.Repeat("s", 32) }

// RequireMFA sets the tenant's MFA rule: "off", "admins" or "all".
func (w *World) RequireMFA(rule string) {
	w.T.Helper()
	_, err := w.Svc.UpdateTenantPolicy(ctx, w.Tenant.ID, service.TenantPolicyInput{MFARequired: &rule}, Meta)
	w.must("set the tenant's MFA rule to "+rule, err)
}

// Silent is a use of the shared sign-in with prompt=none.
func (w *World) Silent(token string) (*service.SSOAuthorization, error) {
	req := w.Req()
	req.Prompt = "none"
	return w.SSO(req, service.SSOInput{SSOToken: token})
}

// errorDetail checks that err is the domain error with this code and that it
// carries the detail key, and returns the detail.
func (w *World) errorDetail(step string, err error, code, key string) string {
	w.T.Helper()
	wantCode(w.T, step, err, code)
	var de *domain.Error
	if !errors.As(err, &de) || de.Details[key] == "" {
		w.T.Fatalf("%s: %s carries no %s", step, code, key)
	}
	return de.Details[key]
}

// secretOf decodes the secret that setup shows to the user.
func (w *World) secretOf(setup *service.TOTPSetup) []byte {
	w.T.Helper()
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.Secret)
	if err != nil {
		w.T.Fatal("the authenticator secret is not base32")
	}
	return secret
}

// EnrollMFA turns MFA on for u from an ordinary session, and returns the
// authenticator's secret. It moves the clock past the code it used.
func (w *World) EnrollMFA(u *domain.User) []byte {
	w.T.Helper()
	p := w.principal(w.login(u))
	setup, err := w.Svc.BeginTOTP(ctx, p, Password, Meta)
	w.must("start setting up MFA", err)
	secret := w.secretOf(setup)
	_, err = w.Svc.ConfirmTOTP(ctx, p, testutil.TOTP(w.Clock, secret), Meta)
	w.must("turn MFA on", err)
	w.Clock.Advance(time.Minute)
	return secret
}

// StartWithMFA signs u in through the sign-in app with the password and a
// code of the authenticator.
func (w *World) StartWithMFA(u *domain.User, secret []byte) *service.SSOAuthorization {
	w.T.Helper()
	_, err := w.SSO(w.Req(), w.Again(u, ""))
	token := w.errorDetail("the password of a user with MFA", err, "mfa_required", "mfa_token")
	a, err := w.SSO(w.Req(), service.SSOInput{SignIn: service.SignInInput{MFAToken: token, MFACode: testutil.TOTP(w.Clock, secret)}})
	w.must("the second step", err)
	return a
}

// BeginEnrollment signs u in again with the old sso_token and the password,
// which must ask for enrolment, and sets up an authenticator. It returns the
// second step, ready to send with the same old token.
func (w *World) BeginEnrollment(u *domain.User, token string) service.SSOInput {
	w.T.Helper()
	a, err := w.SSO(w.Req(), w.Again(u, token))
	enrollment := w.errorDetail("the password of a user who must set up MFA", err, "mfa_enrollment_required", "enrollment_token")
	if a != nil {
		w.T.Fatal("a sign-in that asks for enrolment returned an answer")
	}
	setup, err := w.Svc.BeginMFAEnrollment(ctx, w.SignIn, enrollment)
	w.must("start enrolment", err)
	return service.SSOInput{SSOToken: token,
		SignIn: service.SignInInput{EnrollmentToken: enrollment, MFACode: testutil.TOTP(w.Clock, w.secretOf(setup))}}
}

// wantLoginRequiredAt checks that err is login_required with a redirect_to
// that leads back to the target application.
func (w *World) wantLoginRequiredAt(step string, err error) {
	w.T.Helper()
	to, perr := url.Parse(w.errorDetail(step, err, "login_required", "redirect_to"))
	if perr != nil || to.Query().Get("error") != "login_required" || !strings.HasPrefix(to.String(), Redirect+"?") {
		w.T.Fatalf("%s: redirect_to does not lead back to the application with login_required", step)
	}
}

// wantSecondFactor checks that tok's ID token says that a second factor was
// checked, at the time of the sign-in and not of the use.
func (w *World) wantSecondFactor(tok *service.Tokens, at time.Time) {
	w.T.Helper()
	if tok.IDToken == "" {
		w.T.Fatal("the exchange returned no ID token")
	}
	c, err := jwt.Verify(tok.IDToken, w.Svc.Keys().PublicKey, jwt.Validation{Issuer: "https://id.test",
		Audience: w.Target.ClientID, Now: w.Clock.Now})
	if err != nil {
		w.T.Fatal("the ID token does not verify")
	}
	if !slices.Contains(c.AMR, "mfa") || c.AuthTime != at.Unix() {
		w.T.Fatalf("the ID token has amr %q and auth_time %d, want mfa in amr and the sign-in's %d", c.AMR, c.AuthTime, at.Unix())
	}
}

// MFARule: once the tenant requires a second factor, a shared sign-in without
// one opens nothing, also with prompt=none, and does not end; one with a
// second factor works as before. If the rule is turned on during a use, just
// before the code is stored, the code cannot be exchanged. Enrolment at
// sign-in replaces the old shared sign-in by a new one, and if the new token
// is not delivered, the new one ends too.
func testMFARule(t *testing.T, open Open) {
	t.Run("password_only", func(t *testing.T) {
		w := NewWorld(t, open(t), WithMFA)
		a := w.Start(w.User)
		x := w.Shared(a.SSOToken)
		first := w.Redeem(a.Code)
		w.RequireMFA("all")
		w.Clock.Advance(time.Minute)

		before, coded := w.SessionsOf(w.User.ID), false
		w.Steps.At(BeforeCode, func() { coded = true })
		b, err := w.Silent(a.SSOToken)
		w.Steps.At(BeforeCode, nil)
		w.wantLoginRequiredAt("prompt=none with a shared sign-in that had no second factor", err)
		if b != nil || coded || w.SessionsOf(w.User.ID) != before {
			t.Fatal("a refused prompt=none returned an answer, or left a session or a code")
		}
		if w.Ended(x) || len(w.endedEvents()) != 0 {
			t.Fatal("the refusal ended the shared sign-in")
		}
		if w.StillOpen(first) {
			t.Fatal("the session from before the rule can still refresh")
		}

		// Nothing was revoked: without the rule, both work again.
		w.RequireMFA("off")
		b, err = w.Silent(a.SSOToken)
		w.must("prompt=none after the rule was turned off", err)
		w.Redeem(b.Code)
		if !w.StillOpen(first) {
			t.Fatal("the session from before the rule did not come back when the rule was turned off")
		}
	})

	// The use has passed its own check of the rule and saved its session, so
	// it answers with a code. The exchange checks the rule again.
	t.Run("rule_on_before_code", func(t *testing.T) {
		w := NewWorld(t, open(t), WithMFA)
		a := w.Start(w.User)
		x := w.Shared(a.SSOToken)
		ran := false
		w.Steps.At(BeforeCode, func() { ran = true; w.RequireMFA("all") })
		b, err := w.Silent(a.SSOToken)
		if !ran {
			t.Fatal("the use never reached before-code, so the rule was not turned on")
		}
		w.must("prompt=none with the rule turned on just before the code is stored", err)
		tok, err := w.Exchange(b.Code)
		wantCode(t, "exchange of a code from before the rule", err, "invalid_grant")
		if tok != nil {
			t.Fatal("a refused exchange returned tokens")
		}
		b, err = w.Silent(a.SSOToken)
		w.wantLoginRequiredAt("the next prompt=none", err)
		if b != nil || w.Ended(x) {
			t.Fatal("the next prompt=none returned an answer, or the rule ended the shared sign-in")
		}
	})

	t.Run("password_and_totp", func(t *testing.T) {
		w := NewWorld(t, open(t), WithMFA)
		secret := w.EnrollMFA(w.User)
		a := w.StartWithMFA(w.User, secret)
		w.RequireMFA("all")
		w.Clock.Advance(10 * time.Minute)
		b, err := w.Silent(a.SSOToken)
		w.must("prompt=none with a shared sign-in that had a second factor", err)
		w.wantSecondFactor(w.Redeem(b.Code), a.AuthTime)
	})

	t.Run("enrolment", func(t *testing.T) {
		w := NewWorld(t, open(t), WithMFA)
		a := w.Start(w.User)
		x := w.Shared(a.SSOToken)
		first := w.Redeem(a.Code)
		w.RequireMFA("all")
		w.Clock.Advance(time.Minute)

		in := w.BeginEnrollment(w.User, a.SSOToken)
		if w.Ended(x) || len(w.Steps.Started()) != 1 {
			t.Fatal("asking for enrolment ended or started a shared sign-in")
		}
		b, err := w.SSO(w.Req(), in)
		w.must("finish enrolment", err)
		if b.SSOToken == "" || b.SSOToken == a.SSOToken || b.Code == "" {
			t.Fatal("enrolment returned no new sso_token or no code")
		}
		y := w.Shared(b.SSOToken)
		if y.ID == x.ID || w.Ended(y) {
			t.Fatal("the new sso_token does not name a new shared sign-in that works")
		}
		if !w.Ended(x) || w.session(first.SessionID).RevokedAt == nil {
			t.Fatal("the old shared sign-in, or its session, is still open after enrolment")
		}
		second := w.Redeem(b.Code)
		w.wantSecondFactor(second, y.AuthTime)
		_, err = w.Silent(b.SSOToken)
		w.must("prompt=none with the new sso_token", err)

		w.must("shared logout with the old token", w.Logout(a.SSOToken))
		if w.Ended(y) {
			t.Fatal("a logout with the old token ended the new shared sign-in")
		}
		w.must("shared logout with the new token", w.Logout(b.SSOToken))
		if !w.Ended(y) || w.StillOpen(second) {
			t.Fatal("the shared logout did not end the new shared sign-in and its session")
		}
		w.wantNoLiveSSO()
	})

	t.Run("enrolment_not_delivered", func(t *testing.T) {
		w := NewWorld(t, open(t), WithMFA)
		w.RequireMFA("all")
		in := w.BeginEnrollment(w.User, "")
		ran := false
		w.Steps.At(AfterCreateSession, func() { ran = true; w.turnOffTarget() })
		b, err := w.SSO(w.Req(), in)
		if !ran {
			t.Fatal("the sign-in never reached after-create-session, so nothing failed")
		}
		wantNotAllowed(t, "enrolment with a target turned off meanwhile", err)
		if b != nil {
			t.Fatal("a failed sign-in returned an answer")
		}
		started := w.Steps.Started()
		if len(started) != 1 {
			t.Fatalf("%d shared sign-ins were started, want 1", len(started))
		}
		x, err := w.raw.GetSSOSession(ctx, w.Tenant.ID, started[0])
		w.must("read the shared sign-in", err)
		if x.EndedAt == nil {
			t.Fatal("the shared sign-in whose token was not delivered is not ended")
		}
		// Turning MFA on ends the user's shared sign-ins first, and is audited
		// even when there were none; the event for x is the other one.
		undelivered := 0
		for _, e := range w.endedEvents() {
			if e.Metadata["reason"] == undeliveredReason && e.Metadata["sso_session_id"] == x.ID {
				undelivered++
			}
		}
		if undelivered != 1 {
			t.Fatalf("%d sso.ended events with reason %q for the new shared sign-in, want 1", undelivered, undeliveredReason)
		}
		w.NoneSurvive(x, nil)
	})
}
