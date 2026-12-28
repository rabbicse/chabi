package ssotest

import (
	"context"
	"errors"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

// A sign-in that created a shared sign-in, or replaced its token, and then
// failed: nobody was given the new token, so the shared sign-in must end.
// Single sign-on is not ready to use and has not been independently reviewed.

// undeliveredReason is the reason in the sso.ended event of a shared sign-in
// that ended because its new token was not delivered.
const undeliveredReason = "sign_in_not_finished"

// endedEvents returns the tenant's sso.ended events.
func (w *World) endedEvents() []*domain.AuditEvent {
	w.T.Helper()
	list, _, err := w.raw.ListAuditEvents(ctx, w.Tenant.ID, store.AuditFilter{Type: "sso.ended"}, store.Page{})
	w.must("list the sso.ended events", err)
	return list
}

// wantUndelivered checks that one sso.ended event was recorded, for x and
// with undeliveredReason, and returns it.
func (w *World) wantUndelivered(x *domain.SSOSession) *domain.AuditEvent {
	w.T.Helper()
	list := w.endedEvents()
	if len(list) != 1 {
		w.T.Fatalf("%d sso.ended events, want 1", len(list))
	}
	if md := list[0].Metadata; md["reason"] != undeliveredReason || md["sso_session_id"] != x.ID {
		w.T.Fatalf("the sso.ended event has reason %q, want %q for the shared sign-in", md["reason"], undeliveredReason)
	}
	return list[0]
}

// turnOffTarget turns single sign-on off for the target application, as an
// administrator would while the sign-in runs.
func (w *World) turnOffTarget() {
	w.must("turn single sign-on off for the target", w.Svc.SetApplicationSSO(ctx, w.Tenant.ID, w.Target.ID, false, Meta))
}

// wantTimeout checks that err is the failure that FailOnce arranged.
func wantTimeout(t *testing.T, step string, err error) {
	t.Helper()
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%s: got %s, want the error of the store call that failed", step, Code(err))
	}
}

func wantNotAllowed(t *testing.T, step string, err error) {
	t.Helper()
	wantCode(t, step, err, "sso_not_allowed")
}

// wantNoTokenWorks checks that x, as it was before a renewal, can be used with
// neither its old token nor the token it has now. The test never sees the new
// token, so for that one it asks the store what a use would ask.
func (w *World) wantNoTokenWorks(x *domain.SSOSession, oldToken string) {
	w.T.Helper()
	b, err := w.Use(oldToken)
	if c := Code(err); b != nil || (c != "login_required" && c != "sso_not_allowed") {
		w.T.Fatalf("use with the old token: got %s, want login_required or sso_not_allowed", c)
	}
	now, err := w.raw.GetSSOSession(ctx, x.TenantID, x.ID)
	w.must("read the shared sign-in", err)
	for _, hash := range []string{x.TokenHash, now.TokenHash} {
		if err := w.raw.TouchSSOSession(ctx, x.TenantID, x.ID, hash, w.Clock.Now()); !errors.Is(err, domain.ErrConflict) {
			w.T.Fatalf("a use of the shared sign-in after it ended: the store answered %s, want conflict", Code(err))
		}
	}
}

// renewed reports whether x, as it was before a renewal, has another token now.
func (w *World) renewed(x *domain.SSOSession) bool {
	w.T.Helper()
	now, err := w.raw.GetSSOSession(ctx, x.TenantID, x.ID)
	w.must("read the shared sign-in", err)
	return now.TokenHash != x.TokenHash
}

// UndeliveredToken: when a step after a sign-in created or replaced the
// token fails, or the renewal itself does not say whether it was stored, the
// shared sign-in ends with its sessions. The sign-in app still holds the old
// token at most, and a logout with that one answers no error and ends nothing.
// A use hands out no new token, so its failure ends nothing.
func testUndeliveredToken(t *testing.T, open Open) {
	// Signing in again with the old token, which replaces it.
	renewals := []struct {
		name string
		step Step
		fail func(w *World)
		want func(t *testing.T, step string, err error)
		// kept says that the store still has the old token.
		kept bool
	}{
		{"renewal_target_changed", AfterCreateSession, (*World).turnOffTarget, wantNotAllowed, false},
		{"renewal_read_failed", AfterCreateSession, func(w *World) { w.Steps.FailOnce("GetTenant") }, wantTimeout, false},
		{"renewal_code_not_stored", AfterCreateSession, func(w *World) { w.Steps.FailOnce("CreateAuthorizationCode") }, wantTimeout, false},
		{"renewal_session_not_stored", AfterRenew, func(w *World) { w.Steps.FailOnce("CreateSession") }, wantTimeout, false},
		// The service cannot tell these two apart, so it treats them alike.
		{"renewal_answer_lost", BeforeRenew, func(w *World) { w.Steps.LoseAnswerOnce() }, wantTimeout, false},
		{"renewal_not_stored", BeforeRenew, func(w *World) { w.Steps.FailOnce("RenewSSOSession") }, wantTimeout, true},
	}
	for _, c := range renewals {
		t.Run(c.name, func(t *testing.T) {
			w := NewWorld(t, open(t), nil)
			a := w.Start(w.User)
			x := w.Shared(a.SSOToken)
			first := w.Redeem(a.Code)
			ran := false
			w.Steps.At(c.step, func() { ran = true; c.fail(w) })
			b, err := w.SSO(w.Req(), w.Again(w.User, a.SSOToken))
			if !ran {
				t.Fatalf("the sign-in never reached %s, so nothing failed", c.step)
			}
			c.want(t, "sign in again with a failure at "+string(c.step), err)
			if b != nil {
				t.Fatal("a failed sign-in returned an answer")
			}
			if w.renewed(x) == c.kept {
				t.Fatalf("the store still has the old token: %v, want %v", !c.kept, c.kept)
			}
			w.wantUndelivered(x)
			// What the sign-in app can still do, with the token it holds.
			w.must("shared logout with the old token", w.Logout(a.SSOToken))
			if !w.Ended(x) {
				t.Fatal("the shared sign-in whose new token was not delivered is not ended")
			}
			w.NoneSurvive(x, nil)
			if w.StillOpen(first) {
				t.Fatal("a session of the shared sign-in whose new token was not delivered can still refresh")
			}
			w.wantNoTokenWorks(x, a.SSOToken)
		})
	}

	// The request itself was cancelled, as when the sign-in app gave up
	// waiting: the most likely way for a token not to arrive. The shared
	// sign-in must end all the same.
	cancelled := []struct {
		name string
		step Step
		// next is the store call that comes after step. The memory store
		// does not look at the context, so the call is made to fail there too.
		next string
	}{
		{"renewal_request_cancelled", AfterCreateSession, "CheckSSOSession"},
		{"renewal_request_cancelled_after_renew", AfterRenew, "CreateSession"},
		{"renewal_request_cancelled_before_code", BeforeCode, "CreateAuthorizationCode"},
	}
	for _, c := range cancelled {
		t.Run(c.name, func(t *testing.T) {
			w := NewWorld(t, open(t), nil)
			a := w.Start(w.User)
			x := w.Shared(a.SSOToken)
			first := w.Redeem(a.Code)
			rctx, cancel := context.WithCancel(ctx)
			defer cancel()
			w.Steps.At(c.step, func() { cancel(); w.Steps.FailOnce(c.next) })
			b, err := w.Svc.SSOAuthorize(rctx, w.SignIn, w.Req(), w.Again(w.User, a.SSOToken), "", Meta)
			if err == nil || b != nil || rctx.Err() == nil {
				t.Fatalf("a cancelled sign-in answered %s, want an error and no answer", Code(err))
			}
			if !w.Ended(x) {
				t.Fatal("the shared sign-in of a cancelled sign-in is not ended")
			}
			w.NoneSurvive(x, nil)
			if w.StillOpen(first) {
				t.Fatal("a session of the shared sign-in of a cancelled sign-in can still refresh")
			}
			w.wantUndelivered(x)
			w.wantNoTokenWorks(x, a.SSOToken)
		})
	}

	// Cancelled while the renewal runs. The renewal is finished all the same,
	// and then the sign-in either completes (on a store that does not look at
	// the context) or ends the shared sign-in. In neither does the old token
	// work, or anything else that nobody can log out of.
	t.Run("renewal_cancelled_while_storing", func(t *testing.T) {
		w := NewWorld(t, open(t), nil)
		a := w.Start(w.User)
		x := w.Shared(a.SSOToken)
		first := w.Redeem(a.Code)
		rctx, cancel := context.WithCancel(ctx)
		defer cancel()
		w.Steps.At(BeforeRenew, cancel)
		b, err := w.Svc.SSOAuthorize(rctx, w.SignIn, w.Req(), w.Again(w.User, a.SSOToken), "", Meta)
		if rctx.Err() == nil {
			t.Fatal("the sign-in never reached before-renew, so nothing was cancelled")
		}
		if !w.renewed(x) {
			t.Fatal("the renewal was given up with the request, so nobody can know whether it was stored")
		}
		if err == nil {
			if b == nil || b.SSOToken == "" || w.Ended(x) {
				t.Fatal("a sign-in that completed returned no sso_token, or its shared sign-in is ended")
			}
			_, err = w.Use(b.SSOToken)
			w.must("use the new token", err)
			_, err = w.Use(a.SSOToken)
			wantCode(t, "use the old token", err, "login_required")
			return
		}
		if b != nil {
			t.Fatal("a failed sign-in returned an answer")
		}
		if !w.Ended(x) {
			t.Fatal("a sign-in cancelled during the renewal neither completed nor ended the shared sign-in")
		}
		w.NoneSurvive(x, nil)
		if w.StillOpen(first) {
			t.Fatal("a session of the shared sign-in of a cancelled sign-in can still refresh")
		}
		w.wantUndelivered(x)
		w.wantNoTokenWorks(x, a.SSOToken)
	})

	// The end itself fails: the caller is told that, not the first error,
	// and the event says it is incomplete. The new session is still revoked.
	t.Run("renewal_end_failed", func(t *testing.T) {
		w := NewWorld(t, open(t), nil)
		a := w.Start(w.User)
		x := w.Shared(a.SSOToken)
		w.Steps.At(AfterCreateSession, func() { w.turnOffTarget(); w.Steps.FailOnce("EndSSOSessions") })
		b, err := w.SSO(w.Req(), w.Again(w.User, a.SSOToken))
		wantTimeout(t, "sign in again when the shared sign-in cannot be ended", err)
		if b != nil {
			t.Fatal("a failed sign-in returned an answer")
		}
		if w.wantUndelivered(x).Metadata["incomplete"] != "true" {
			t.Fatal("the sso.ended event does not say that the end is incomplete")
		}
		if n := w.liveSessionsOf(x); n != 1 {
			t.Fatalf("%d live sessions from the shared sign-in, want only the first one", n)
		}
	})

	// A first sign-in, which creates the shared sign-in.
	starts := []struct {
		name string
		fail func(w *World)
		want func(t *testing.T, step string, err error)
	}{
		{"start_target_changed", (*World).turnOffTarget, wantNotAllowed},
		{"start_read_failed", func(w *World) { w.Steps.FailOnce("GetTenant") }, wantTimeout},
	}
	for _, c := range starts {
		t.Run(c.name, func(t *testing.T) {
			w := NewWorld(t, open(t), nil)
			ran := false
			w.Steps.At(AfterCreateSession, func() { ran = true; c.fail(w) })
			a, err := w.SSO(w.Req(), w.Again(w.User, ""))
			if !ran {
				t.Fatal("the sign-in never reached after-create-session, so nothing failed")
			}
			c.want(t, "first sign-in with a failure at after-create-session", err)
			if a != nil {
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
			w.NoneSurvive(x, nil)
			w.wantUndelivered(x)
		})
	}

	// A use: the sign-in app still holds the token, so only the session that
	// the use opened, if any, is revoked.
	uses := []struct {
		name string
		step Step
		call string
	}{
		{"use_read_failed", AfterCreateSession, "GetTenant"},
		{"use_code_not_stored", AfterCreateSession, "CreateAuthorizationCode"},
		{"use_session_not_stored", AfterTouch, "CreateSession"},
	}
	for _, c := range uses {
		t.Run(c.name, func(t *testing.T) {
			w := NewWorld(t, open(t), nil)
			a := w.Start(w.User)
			x := w.Shared(a.SSOToken)
			first := w.Redeem(a.Code)
			ran := false
			w.Steps.At(c.step, func() { ran = true; w.Steps.FailOnce(c.call) })
			b, err := w.Use(a.SSOToken)
			if !ran {
				t.Fatalf("the use never reached %s, so nothing failed", c.step)
			}
			wantTimeout(t, "use with a failed "+c.call, err)
			if b != nil {
				t.Fatal("a failed use returned an answer")
			}
			if w.Ended(x) {
				t.Fatal("a use that failed ended the shared sign-in")
			}
			if n := w.liveSessionsOf(x); n != 1 {
				t.Fatalf("%d live sessions from the shared sign-in, want only the first one", n)
			}
			if n := len(w.endedEvents()); n != 0 {
				t.Fatalf("%d sso.ended events after a use that failed, want 0", n)
			}
			if !w.StillOpen(first) {
				t.Fatal("a use that failed closed the first session")
			}
			_, err = w.Use(a.SSOToken)
			w.must("use again after the failure", err)
		})
	}
}
