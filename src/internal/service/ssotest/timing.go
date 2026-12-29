package ssotest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
)

// The timing groups: a second request runs at one named store call of a
// sign-in, a use or a logout (Steps.At), or several requests run freely at
// once. Each group is the form, for any store, of a test that the service
// has on the memory store only. Single sign-on is not ready to use and has
// not been independently reviewed.

// NewPassword is what a password change of the suite changes Password to.
const NewPassword = "a new password 123"

// login opens an ordinary session for u, with the password and no shared
// sign-in, in the application that does not use single sign-on.
func (w *World) login(u *domain.User) *service.Tokens {
	w.T.Helper()
	tok, _, err := w.Svc.Login(ctx, w.Other, u.Email, Password, Meta)
	w.must("sign in with the password, outside single sign-on", err)
	return tok
}

// principal is the caller that tok's access token names.
func (w *World) principal(tok *service.Tokens) *service.Principal {
	w.T.Helper()
	p, err := w.Svc.Authenticate(ctx, tok.AccessToken)
	w.must("read the caller of an access token", err)
	return p
}

// active reports whether an introspection of the access token answers that
// it is active.
func (w *World) active(access string) bool {
	w.T.Helper()
	in, err := w.Svc.Introspect(ctx, w.SignIn, access)
	w.must("introspect the access token", err)
	return in.Active
}

// liveSessionsOf counts the stored sessions opened from x that are not
// revoked.
func (w *World) liveSessionsOf(x *domain.SSOSession) int {
	w.T.Helper()
	list, _, err := w.raw.ListSessions(ctx, w.Tenant.ID, store.SessionFilter{UserID: x.UserID}, store.Page{})
	w.must("list the user's sessions", err)
	n := 0
	for _, s := range list {
		if s.SSOSessionID == x.ID && s.RevokedAt == nil {
			n++
		}
	}
	return n
}

// wantNoLiveSSO checks that every session the user has from a shared sign-in
// is revoked and that its shared sign-in has ended.
func (w *World) wantNoLiveSSO() {
	w.T.Helper()
	list, _, err := w.raw.ListSessions(ctx, w.Tenant.ID, store.SessionFilter{UserID: w.User.ID}, store.Page{})
	w.must("list the user's sessions", err)
	seen := 0
	for _, s := range list {
		if s.SSOSessionID == "" {
			continue
		}
		seen++
		x, err := w.raw.GetSSOSession(ctx, w.Tenant.ID, s.SSOSessionID)
		w.must("read the shared sign-in of a session", err)
		if s.RevokedAt == nil || x.EndedAt == nil {
			w.T.Fatalf("session %s (revoked: %t) or its shared sign-in (ended: %t) survived", s.ID, s.RevokedAt != nil, x.EndedAt != nil)
		}
	}
	if seen == 0 {
		w.T.Fatal("no session was opened from a shared sign-in, so nothing was checked")
	}
}

// useSteps are the store calls of a use at which another request can run.
var useSteps = []Step{AfterTouch, BeforeCreateSession, AfterCreateSession, BeforeCode}

// LogoutDuringUse: a shared logout that runs at any step of a use of the same
// shared sign-in leaves no session from it working.
//
// The step before-code is the residual that is accepted and not closed: the
// check that the shared sign-in still holds runs after the session is saved
// and before the code is stored, so a logout between the two lets the use
// return a code. The logout has already revoked the session, so the code
// cannot be exchanged. This group shows that on every store; it does not
// close the window.
func testLogoutDuringUse(t *testing.T, open Open) {
	for _, step := range useSteps {
		t.Run(string(step), func(t *testing.T) {
			w := NewWorld(t, open(t), nil)
			a := w.Start(w.User)
			x := w.Shared(a.SSOToken)
			first := w.Redeem(a.Code)
			ran := false
			var logoutErr error
			w.Steps.At(step, func() { ran, logoutErr = true, w.Logout(a.SSOToken) })
			b, err := w.Use(a.SSOToken)
			if !ran {
				t.Fatalf("the use never reached %s, so the logout did not run", step)
			}
			w.must("shared logout at "+string(step), logoutErr)
			if step != BeforeCode {
				// The logout ended it before the check after saving the
				// session.
				wantCode(t, "use with a logout at "+string(step), err, "login_required")
				if b != nil {
					t.Fatal("a refused use returned an answer")
				}
			} else {
				w.must("use with a logout just before the code is stored", err)
				if b == nil || b.Code == "" {
					t.Fatal("the use returned no code")
				}
			}
			if !w.Ended(x) {
				t.Fatal("the shared sign-in is not ended")
			}
			if w.StillOpen(first) {
				t.Fatal("the first session can still refresh after the logout")
			}
			w.NoneSurvive(x, b)
		})
	}
}

// LogoutDuringRenewal: the same for signing in again with the old token,
// which renews the shared sign-in while a logout that had already found it
// ends it. The logout's two steps go straight to the store (EndByID), as a
// logout that read the old token just before the renewal would.
func testLogoutDuringRenewal(t *testing.T, open Open) {
	cases := []struct {
		step     Step
		getsCode bool
	}{
		{BeforeRenew, false}, // the renewal finds it ended
		{AfterRenew, false},
		{AfterCreateSession, false}, // the check after saving the session finds it ended
		{BeforeCode, true},          // the residual of LogoutDuringUse: the logout revokes the saved session
	}
	for _, c := range cases {
		t.Run(string(c.step), func(t *testing.T) {
			w := NewWorld(t, open(t), nil)
			a := w.Start(w.User)
			x := w.Shared(a.SSOToken)
			sessions := w.SessionsOf(w.User.ID)
			ran := false
			w.Steps.At(c.step, func() { ran = true; w.EndByID(x) })
			b, err := w.SSO(w.Req(), w.Again(w.User, a.SSOToken))
			if !ran {
				t.Fatalf("the sign-in never reached %s, so the logout did not run", c.step)
			}
			if c.step == BeforeRenew {
				// The shared sign-in had ended before the renewal reached
				// the store, so the store must refuse the renewal itself:
				// the record keeps its token and its times, and no session
				// is opened. Without this the later checks of the service
				// would hide a store that renews an ended shared sign-in.
				got, err := w.raw.GetSSOSession(ctx, x.TenantID, x.ID)
				w.must("read the shared sign-in", err)
				if got.TokenHash != x.TokenHash || !got.AuthTime.Equal(x.AuthTime) || !got.ExpiresAt.Equal(x.ExpiresAt) || !got.LastUsedAt.Equal(x.LastUsedAt) {
					t.Fatal("the renewal changed a shared sign-in that had already ended")
				}
				if n := w.SessionsOf(w.User.ID); n != sessions {
					t.Fatalf("a renewal of an ended shared sign-in opened %d sessions, want 0", n-sessions)
				}
			}
			if c.getsCode {
				w.must("sign in again with a logout just before the code is stored", err)
				if b == nil || b.Code == "" {
					t.Fatal("the sign-in returned no code")
				}
			} else {
				wantCode(t, "sign in again with a logout at "+string(c.step), err, "login_required")
				if b != nil {
					t.Fatal("a refused sign-in returned an answer")
				}
			}
			if !w.Ended(x) {
				t.Fatal("the shared sign-in was made to work again")
			}
			if got := w.Steps.Started(); len(got) != 1 {
				t.Fatalf("%d shared sign-ins were started, want 1", len(got))
			}
			w.NoneSurvive(x, b)
			_, err = w.Use(a.SSOToken)
			wantCode(t, "use with the old token afterwards", err, "login_required")
			if b != nil {
				_, err = w.Use(b.SSOToken)
				wantCode(t, "use with the new token afterwards", err, "login_required")
			}
		})
	}
}

// LogoutDuringExchange: a logout while tokens are being issued, and a token
// request in the middle of a logout.
func testLogoutDuringExchange(t *testing.T, open Open) {
	// The same window as LogoutDuringUse/before-code, one step later: the
	// exchange has checked the session and its shared sign-in, and the
	// logout runs before the refresh token is stored. Whatever the exchange
	// answers, Chabi refuses what it returned afterwards.
	t.Run(string(BeforeTokens), func(t *testing.T) {
		w := NewWorld(t, open(t), nil)
		a := w.Start(w.User)
		x := w.Shared(a.SSOToken)
		ran := false
		var logoutErr error
		w.Steps.At(BeforeTokens, func() { ran, logoutErr = true, w.Logout(a.SSOToken) })
		tok, err := w.Exchange(a.Code)
		if !ran {
			t.Fatal("the exchange never reached before-tokens, so the logout did not run")
		}
		w.must("shared logout at before-tokens", logoutErr)
		if (err == nil) != (tok != nil) {
			t.Fatalf("the exchange answered %s and tokens: %t", Code(err), tok != nil)
		}
		if tok != nil {
			if tok.RefreshToken == "" {
				t.Fatal("the exchange returned no refresh token")
			}
			if tok.AccessToken == "" {
				t.Fatal("the exchange returned no access token")
			}
			_, err := w.Svc.Refresh(ctx, w.Target, tok.RefreshToken, Meta)
			wantCode(t, "refresh with the token of an exchange that raced the logout", err, "invalid_refresh_token")
			if _, err := w.Svc.Authenticate(ctx, tok.AccessToken); !errors.Is(err, domain.ErrInvalidToken) {
				t.Fatalf("the access token of an exchange that raced the logout: got %s, want invalid_token", Code(err))
			}
			if w.active(tok.AccessToken) {
				t.Fatal("the access token of an exchange that raced the logout is introspected as active")
			}
		}
		if !w.Ended(x) {
			t.Fatal("the shared sign-in is not ended")
		}
		w.NoneSurvive(x, nil)
	})

	// A shared logout has two steps: it ends the shared sign-in, then
	// revokes the sessions opened from it. Between the two the sessions are
	// not revoked yet, and only the check of the shared sign-in that every
	// check of a session makes (code exchange, refresh, access token,
	// introspection) refuses them. This is the case that fails if that check
	// is taken away; after a finished logout the revoked sessions hide it.
	t.Run(string(AfterEnd), func(t *testing.T) {
		w := NewWorld(t, open(t), nil)
		a := w.Start(w.User)
		x := w.Shared(a.SSOToken)
		first := w.Redeem(a.Code)
		b, err := w.Use(a.SSOToken)
		w.must("use the shared sign-in", err)
		if n := w.liveSessionsOf(x); n != 2 {
			t.Fatalf("%d live sessions from the shared sign-in before the logout, want 2", n)
		}
		if _, err := w.Svc.Authenticate(ctx, first.AccessToken); err != nil {
			t.Fatalf("the access token before the logout: got %s, want no error", Code(err))
		}
		if !w.active(first.AccessToken) {
			t.Fatal("the access token is not active before the logout")
		}

		ran, live, active := false, -1, true
		var exchangeErr, refreshErr, accessErr, useErr error
		w.Steps.At(AfterEnd, func() {
			ran = true
			live = w.liveSessionsOf(x)
			_, exchangeErr = w.Exchange(b.Code)
			_, accessErr = w.Svc.Authenticate(ctx, first.AccessToken)
			active = w.active(first.AccessToken)
			_, refreshErr = w.Svc.Refresh(ctx, w.Target, first.RefreshToken, Meta)
			_, useErr = w.Use(a.SSOToken)
		})
		w.must("shared logout", w.Logout(a.SSOToken))
		if !ran {
			t.Fatal("the logout never reached after-end, so nothing ran in the middle of it")
		}
		if live != 2 {
			t.Fatalf("%d sessions from the shared sign-in were not revoked in the middle of the logout, want 2: the step is not the one between ending and revoking", live)
		}
		wantCode(t, "exchange in the middle of the logout", exchangeErr, "invalid_grant")
		wantCode(t, "the access token in the middle of the logout", accessErr, "invalid_token")
		if active {
			t.Fatal("the access token is introspected as active in the middle of the logout")
		}
		wantCode(t, "refresh in the middle of the logout", refreshErr, "invalid_refresh_token")
		wantCode(t, "use in the middle of the logout", useErr, "login_required")
		if !w.Ended(x) {
			t.Fatal("the shared sign-in is not ended")
		}
		w.NoneSurvive(x, nil)
	})
}

// TwoRenewalsAtOnce: of two renewals with the same old token, only one
// succeeds; the other answers login_required and opens nothing.
func testTwoRenewalsAtOnce(t *testing.T, open Open) {
	w := NewWorld(t, open(t), nil)
	a := w.Start(w.User)
	x := w.Shared(a.SSOToken)
	ran := false
	var second *service.SSOAuthorization
	var secondErr error
	w.Steps.At(BeforeRenew, func() {
		ran = true
		second, secondErr = w.SSO(w.Req(), w.Again(w.User, a.SSOToken))
	})
	before := w.SessionsOf(w.User.ID)
	first, err := w.SSO(w.Req(), w.Again(w.User, a.SSOToken))
	if !ran {
		t.Fatal("the first renewal never reached before-renew, so the second did not run")
	}
	w.must("the renewal that ran first", secondErr)
	wantCode(t, "the renewal that ran second", err, "login_required")
	if first != nil {
		t.Fatal("the losing renewal returned an answer")
	}
	if second == nil || second.SSOToken == "" || second.SSOToken == a.SSOToken || second.Code == "" {
		t.Fatal("the winning renewal returned no new sso_token or no code")
	}
	if w.Shared(second.SSOToken).ID != x.ID {
		t.Fatal("the winning renewal did not renew the shared sign-in")
	}
	if got := w.SessionsOf(w.User.ID); got != before+1 {
		t.Fatalf("the two renewals opened %d sessions, want 1", got-before)
	}
	if got := w.Steps.Started(); len(got) != 1 {
		t.Fatalf("%d shared sign-ins were started, want 1", len(got))
	}
	_, err = w.Use(a.SSOToken)
	wantCode(t, "use with the old token after the renewal", err, "login_required")
	w.Redeem(second.Code)
}

// ManyRenewalsAtOnce: the same with goroutines that all read the old token
// before any of them renews.
func testManyRenewalsAtOnce(t *testing.T, open Open) {
	const n = 6
	w := NewWorld(t, open(t), nil)
	a := w.Start(w.User)
	x := w.Shared(a.SSOToken)
	before := w.SessionsOf(w.User.ID)

	// Each of the first n lookups waits until all n have read: the nth
	// opens the gate. A request can only pass the gate once it is open, so
	// a request that returns while the gate is still shut has not looked
	// the old token up. It opens the gate itself, so that the others do not
	// wait for a lookup that will never come, and the test fails below with
	// the code it answered. Nothing here waits for a time to pass.
	all := make(chan struct{})
	var open1 sync.Once
	early := ""
	var lookups atomic.Int32
	w.Steps.gateLookups(func() {
		got := lookups.Add(1)
		if got > n {
			return
		}
		if got == n {
			open1.Do(func() { close(all) })
		}
		<-all
	})
	type answer struct {
		a   *service.SSOAuthorization
		err error
	}
	answers := make(chan answer, n)
	for range n {
		go func() {
			b, err := w.SSO(w.Req(), w.Again(w.User, a.SSOToken))
			// Does nothing if the nth lookup has opened the gate.
			open1.Do(func() { early = Code(err); close(all) })
			answers <- answer{b, err}
		}()
	}
	var winner *service.SSOAuthorization
	won := 0
	for range n {
		got := <-answers
		switch {
		case got.err == nil:
			won++
			winner = got.a
		case !errors.Is(got.err, domain.ErrLoginRequired):
			t.Errorf("a losing renewal answered %s, want login_required", Code(got.err))
		case got.a != nil:
			t.Error("a losing renewal returned an answer")
		}
	}
	w.Steps.gateLookups(nil)
	if early != "" {
		t.Fatalf("a renewal returned before it reached its lookup of the old token (step %s): it answered %s", BeforeLookup, early)
	}
	if t.Failed() {
		t.FailNow()
	}
	if got := lookups.Load(); got != n {
		t.Fatalf("%d lookups of the old token, want %d", got, n)
	}
	if won != 1 {
		t.Fatalf("%d renewals succeeded, want 1", won)
	}
	if winner.SSOToken == "" || winner.SSOToken == a.SSOToken || winner.Code == "" {
		t.Fatal("the winning renewal returned no new sso_token or no code")
	}
	if w.Shared(winner.SSOToken).ID != x.ID {
		t.Fatal("the winning renewal did not renew the shared sign-in")
	}
	if got := w.SessionsOf(w.User.ID); got != before+1 {
		t.Fatalf("%d renewals opened %d sessions, want 1", n, got-before)
	}
	if got := w.Steps.Started(); len(got) != 1 {
		t.Fatalf("%d shared sign-ins were started, want 1", len(got))
	}
	_, err := w.Use(a.SSOToken)
	wantCode(t, "use with the old token after the renewal", err, "login_required")
	w.Redeem(winner.Code)
}

// ChangeDuringSignIn: a change that ends shared sign-ins, made after a
// sign-in checked it but before the new shared sign-in is stored, has
// finished its end step too early to end it. The checks after saving the
// session catch it: the new shared sign-in is ended, its session revoked,
// and there is no code. With before-renew the sign-in is one that signs in
// again with the old token.
func testChangeDuringSignIn(t *testing.T, open Open) {
	cases := []struct {
		name   string
		change func(w *World)
		want   string
	}{
		{"sign-in app changed", func(w *World) {
			w.must("make another application the sign-in app", w.Svc.SetTenantSSOApplication(ctx, w.Tenant.ID, w.Other.ID, Meta))
		}, "sso_not_allowed"},
		// Setting the same app again ends every shared sign-in too, but
		// leaves the tenant's sign-in app as the sign-in read it: only the
		// tenant's change time shows it. The clock moves first, or that time
		// would not.
		{"sign-in app set again", func(w *World) {
			w.Clock.Advance(time.Second)
			w.must("set the same sign-in app again", w.Svc.SetTenantSSOApplication(ctx, w.Tenant.ID, w.SignIn.ID, Meta))
		}, "login_required"},
		{"sign-in app cleared and set again", func(w *World) {
			w.Clock.Advance(time.Second)
			w.must("clear the sign-in app", w.Svc.SetTenantSSOApplication(ctx, w.Tenant.ID, "", Meta))
			w.must("set the sign-in app back", w.Svc.SetTenantSSOApplication(ctx, w.Tenant.ID, w.SignIn.ID, Meta))
		}, "login_required"},
		{"sign-in app cleared", func(w *World) {
			w.must("clear the sign-in app", w.Svc.SetTenantSSOApplication(ctx, w.Tenant.ID, "", Meta))
		}, "sso_not_allowed"},
		{"sign-in app disabled", func(w *World) {
			_, err := w.Svc.UpdateApplication(ctx, w.Tenant.ID, w.SignIn.ID, service.ApplicationInput{Status: ptr(domain.StatusDisabled)}, Meta)
			w.must("disable the sign-in app", err)
		}, "sso_not_allowed"},
		{"tenant suspended", func(w *World) {
			_, err := w.Svc.UpdateTenant(ctx, w.Tenant.ID, service.TenantInput{Status: ptr(domain.StatusSuspended)}, Meta)
			w.must("suspend the tenant", err)
		}, "sso_not_allowed"},
		{"password changed", func(w *World) {
			p := w.principal(w.login(w.User))
			w.must("change the password", w.Svc.ChangePassword(ctx, p, Password, NewPassword, Meta))
		}, "login_required"},
		// Behind the service's back: nothing ends the user's shared
		// sign-ins, and only the check of the user sees it.
		{"user disabled", func(w *World) {
			u, err := w.raw.GetUser(ctx, w.Tenant.ID, w.User.ID)
			w.must("read the user", err)
			u.Status = domain.StatusDisabled
			w.must("disable the user in the store", w.raw.UpdateUser(ctx, u, time.Time{}))
		}, "login_required"},
	}
	for _, c := range cases {
		for _, step := range []Step{BeforeCreateSSO, BeforeRenew} {
			t.Run(strings.ReplaceAll(c.name, " ", "_")+"/"+string(step), func(t *testing.T) {
				w := NewWorld(t, open(t), nil)
				in, want := w.Again(w.User, ""), c.want
				if step == BeforeRenew {
					in.SSOToken = w.Start(w.User).SSOToken
					// A change that ends every shared sign-in ended the old
					// one, so the renewal itself fails; after any other, the
					// check of the renewed one answers the same.
					want = "login_required"
				}
				ran := false
				w.Steps.At(step, func() { ran = true; c.change(w) })
				a, err := w.SSO(w.Req(), in)
				if !ran {
					t.Fatalf("the sign-in never reached %s, so the change did not run", step)
				}
				wantCode(t, "sign-in with the change at "+string(step), err, want)
				if a != nil {
					t.Fatal("a refused sign-in returned an answer")
				}
				w.wantNoLiveSSO()
			})
		}
	}
}

// SecurityChangeDuringUse: the user changes the password, from an ordinary
// session of their own, at each step of a use of their shared sign-in.
// Afterwards the shared sign-in is ended, and neither the session that the
// use opened nor a code that it returned works. At before-code the use
// returns a code, as in LogoutDuringUse.
func testSecurityChangeDuringUse(t *testing.T, open Open) {
	for _, step := range useSteps {
		t.Run(string(step), func(t *testing.T) {
			w := NewWorld(t, open(t), nil)
			a := w.Start(w.User)
			x := w.Shared(a.SSOToken)
			first := w.Redeem(a.Code)
			p := w.principal(w.login(w.User))
			ran := false
			var changeErr error
			w.Steps.At(step, func() {
				ran, changeErr = true, w.Svc.ChangePassword(ctx, p, Password, NewPassword, Meta)
			})
			b, err := w.Use(a.SSOToken)
			if !ran {
				t.Fatalf("the use never reached %s, so the password change did not run", step)
			}
			w.must("change the password at "+string(step), changeErr)
			if step != BeforeCode {
				wantCode(t, "use with a password change at "+string(step), err, "login_required")
				if b != nil {
					t.Fatal("a refused use returned an answer")
				}
			} else {
				w.must("use with a password change just before the code is stored", err)
				if b == nil || b.Code == "" {
					t.Fatal("the use returned no code")
				}
			}
			if !w.Ended(x) {
				t.Fatal("the shared sign-in is not ended")
			}
			if w.StillOpen(first) {
				t.Fatal("the first session can still refresh after the password change")
			}
			w.NoneSurvive(x, b)
			w.wantNoLiveSSO()
			_, err = w.Use(a.SSOToken)
			wantCode(t, "use after the password change", err, "login_required")
		})
	}
}

// logoutCall marks the context of the logout in LogoutAgainstManyUses.
type logoutCall struct{}

// ManyUsesRounds is how many times LogoutAgainstManyUses runs its body, each
// time on a new shared sign-in: each of its 21 ways to start the logout twice.
// On the memory store, with a logout that revoked the sessions before it
// ended the shared sign-in, 21 rounds and 42 rounds each failed in 100 runs
// of 100, with and without the race detector.
const ManyUsesRounds = 42

// LogoutAgainstManyUses: eight uses and one shared logout of the same shared
// sign-in, all at once. It checks the end state and no order: once all have
// returned, the shared sign-in is ended, every session opened from it is
// revoked, no code that a use returned can be exchanged, and every use
// answered a code or login_required.
//
// A logout makes far fewer store calls than a use, so on a slow store a
// logout that starts with the uses always ends the shared sign-in before any
// of them gets a code, and nothing is tested. So the logout is held just
// before its first write until some of the uses have got far enough, and how
// many and how far changes from round to round. Only the progress of the uses
// is counted; nothing waits for a time to pass.
//
//   - Six uses start with the logout. The logout goes on when k of them have
//     reached a step: after-touch (they are about to store their sessions),
//     before-check (they are about to check the shared sign-in again) or
//     before-code (their checks have passed, so those k get a code). k runs
//     from 0, a logout that is not held, to all six.
//   - The other two start when the logout goes on, so they run while it
//     writes. They have two writes of their own to make before their check,
//     and the logout has one before that check refuses them.
//
// So in a round with before-code and k above 0, some use gets a code whatever
// the store's speed, and some use is refused unless the logout's one write
// takes longer than most of a whole use, in both of the late ones. If not one
// round had both answers, the group fails: it has not tested what it is for.
func testLogoutAgainstManyUses(t *testing.T, open Open) {
	const uses, early = 8, 6
	steps := []Step{AfterTouch, BeforeCheck, BeforeCode}
	w := NewWorld(t, open(t), nil)
	type answer struct {
		a   *service.SSOAuthorization
		err error
	}
	// How the uses of all rounds were answered, and in how many rounds some
	// got a code and some were refused: among all uses, and among the early
	// ones alone.
	gotCode, refused, mixedRounds, mixedEarly := 0, 0, 0, 0
	for round := 1; round <= ManyUsesRounds; round++ {
		// A new user each round, so that the checks of a round read only
		// that round's sessions.
		u := w.Register(fmt.Sprintf("round-%d@example.com", round))
		a := w.Start(u)
		x := w.Shared(a.SSOToken)
		first := w.Redeem(a.Code)

		// This round's logout goes on when k of the early uses have reached
		// step. If fewer than k ever do, it goes on when all of them have
		// returned, so a use that fails early cannot hold it for ever.
		step, k := steps[round%len(steps)], int32(round/len(steps)%(early+1))
		var reached, returned atomic.Int32
		goOn := make(chan struct{})
		var open1 sync.Once
		release := func() { open1.Do(func() { close(goOn) }) }
		if k == 0 {
			release()
		}
		w.Steps.gateStep(step, func(context.Context) {
			if reached.Add(1) >= k {
				release()
			}
		})
		// The late uses start when the logout goes on to its first write,
		// or when it has returned without one. Only the logout is held there:
		// a use that ended the shared sign-in would otherwise wait for itself.
		late := make(chan struct{})
		var open2 sync.Once
		startLate := func() { open2.Do(func() { close(late) }) }
		w.Steps.gateStep(BeforeEnd, func(c context.Context) {
			if c.Value(logoutCall{}) == nil {
				return
			}
			<-goOn
			startLate()
		})

		start := make(chan struct{})
		var done sync.WaitGroup
		answers := make([]answer, uses)
		var logoutErr error
		done.Add(uses + 1)
		for i := range uses {
			go func() {
				defer done.Done()
				if i >= early {
					<-late
				} else {
					<-start
				}
				answers[i].a, answers[i].err = w.Use(a.SSOToken)
				if i < early && returned.Add(1) == early {
					release()
				}
			}()
		}
		go func() {
			defer done.Done()
			<-start
			logoutErr = w.Svc.SSOLogout(context.WithValue(ctx, logoutCall{}, true), w.SignIn, a.SSOToken, "", Meta)
			startLate()
		}()
		close(start)
		done.Wait()
		w.Steps.gateStep(step, nil)
		w.Steps.gateStep(BeforeEnd, nil)

		if logoutErr != nil {
			t.Fatalf("round %d: the shared logout answered %s, want no error", round, Code(logoutErr))
		}
		if !w.Ended(x) {
			t.Fatalf("round %d: the shared sign-in is not ended", round)
		}
		codes, earlyCodes := 0, 0
		for i, got := range answers {
			switch {
			case got.err == nil && got.a != nil && got.a.Code != "":
				codes++
				if i < early {
					earlyCodes++
				}
			case errors.Is(got.err, domain.ErrLoginRequired) && got.a == nil:
			default:
				t.Fatalf("round %d: use %d answered %s, want a code or login_required", round, i+1, Code(got.err))
			}
		}
		gotCode, refused = gotCode+codes, refused+uses-codes
		if codes > 0 && codes < uses {
			mixedRounds++
		}
		if earlyCodes > 0 && earlyCodes < early {
			mixedEarly++
		}
		// The sessions first: a code that is exchanged after its session
		// survived would revoke nothing and hide it.
		w.NoneSurvive(x, nil)
		for i, got := range answers {
			if got.a == nil {
				continue
			}
			if _, err := w.Exchange(got.a.Code); !errors.Is(err, domain.ErrInvalidGrant) {
				t.Fatalf("round %d: the code of use %d: exchange answered %s, want invalid_grant", round, i+1, Code(err))
			}
		}
		if w.StillOpen(first) {
			t.Fatalf("round %d: the first session can still refresh after the logout", round)
		}
		_, err := w.Use(a.SSOToken)
		wantCode(t, "use after the logout", err, "login_required")
	}
	t.Logf("%d rounds of %d uses against one logout: %d uses got a code, %d got login_required; in %d rounds some got one and some the other, in %d of them among the %d that started with the logout",
		ManyUsesRounds, uses, gotCode, refused, mixedRounds, mixedEarly, early)
	if mixedRounds == 0 {
		t.Fatal("in no round did some uses get a code and some login_required: the logout never ran against the uses, so nothing was tested")
	}
}
