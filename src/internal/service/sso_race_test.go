package service_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
)

// Timing: another request runs at one step of a sign-in through the sign-in
// app, using ssoStore's hooks to pause the sign-in there.

// endByID does what a shared logout does once it has found the shared
// sign-in: end it, then revoke its sessions. A logout that read the old token
// just before a renewal changed it gets this far.
func (w *ssoWorld) endByID(x *domain.SSOSession) {
	w.t.Helper()
	f := store.SSOFilter{ID: x.ID}
	_, err := w.Store.EndSSOSessions(ctx, w.tenant.ID, f, w.Clock.Now())
	must(w.t, err)
	_, err = w.Store.RevokeSSOSessions(ctx, w.tenant.ID, f, w.Clock.Now())
	must(w.t, err)
}

// noneSurvive checks that no session opened from x works, and that a
// returned code, if any, cannot be exchanged.
func (w *ssoWorld) noneSurvive(x *domain.SSOSession, a *service.SSOAuthorization) {
	w.t.Helper()
	if a != nil {
		if _, err := w.exchange(a.Code); !errors.Is(err, domain.ErrInvalidGrant) {
			w.t.Fatalf("the code of a sign-in that raced a logout was exchanged: %v", err)
		}
	}
	list, _, err := w.Store.ListSessions(ctx, w.tenant.ID, store.SessionFilter{UserID: x.UserID}, store.Page{})
	must(w.t, err)
	for _, s := range list {
		if s.SSOSessionID == x.ID && s.RevokedAt == nil {
			w.t.Fatalf("session %s from the ended shared sign-in survived", s.ID)
		}
	}
}

// A shared logout that runs at any step of a sign-in with the same shared
// sign-in leaves no session from it working (Review Focus 1).
func TestSSOLogoutDuringUse(t *testing.T) {
	for _, step := range []string{afterTouch, beforeCreateSession, afterCreateSession, beforeCode} {
		t.Run(step, func(t *testing.T) {
			w := newSSOWorld(t)
			a := w.start(w.user)
			x := w.shared(a.SSOToken)
			first := w.redeem(a.Code)
			w.st.at(step, func() { must(t, w.logout(a.SSOToken)) })
			b, err := w.use(a.SSOToken)
			if step != beforeCode {
				// The logout ended it before the check after saving the session.
				wantSSOCode(t, err, "login_required")
			} else if err != nil {
				t.Fatal(err)
			}
			if !w.ended(x) || w.stillOpen(first) {
				t.Fatal("the logout did not finish")
			}
			w.noneSurvive(x, b)
		})
	}
}

// The same for signing in again with the old token, which renews the shared
// sign-in while a logout that had already found it ends it.
func TestSSOLogoutDuringRenewal(t *testing.T) {
	cases := map[string]bool{ // step: whether the sign-in still gets a code
		beforeRenew:        false, // the renewal finds it ended
		afterRenew:         false,
		afterCreateSession: false, // the check after saving the session finds it ended
		beforeCode:         true,  // the logout revokes the saved session
	}
	for step, getsCode := range cases {
		t.Run(step, func(t *testing.T) {
			w := newSSOWorld(t)
			a := w.start(w.user)
			x := w.shared(a.SSOToken)
			w.st.at(step, func() { w.endByID(x) })
			b, err := w.sso(w.req(), again(w.user, a.SSOToken))
			if getsCode {
				must(t, err)
			} else {
				wantSSOCode(t, err, "login_required")
			}
			if !w.ended(x) {
				t.Fatal("the shared sign-in was made to work again")
			}
			w.noneSurvive(x, b)
		})
	}
}

// Of two renewals with the same old token, only one succeeds; the other
// signs in again and opens nothing.
func TestSSOTwoRenewalsAtOnce(t *testing.T) {
	w := newSSOWorld(t)
	a := w.start(w.user)
	x := w.shared(a.SSOToken)
	var second *service.SSOAuthorization
	var secondErr error
	w.st.at(beforeRenew, func() { second, secondErr = w.sso(w.req(), again(w.user, a.SSOToken)) })
	before := w.sessionsOf(w.user.ID)
	first, err := w.sso(w.req(), again(w.user, a.SSOToken))
	must(t, secondErr)
	wantSSOCode(t, err, "login_required")
	if first != nil || w.shared(second.SSOToken).ID != x.ID {
		t.Fatal("the loser got an answer, or the winner did not renew")
	}
	if w.sessionsOf(w.user.ID) != before+1 {
		t.Fatal("the losing renewal opened a session")
	}
	if _, renewed := w.st.counts(); renewed != 1 {
		t.Fatalf("renewed %d times, want 1", renewed)
	}
}

// The same with goroutines that all read the old token before any renews.
func TestSSOManyRenewalsAtOnce(t *testing.T) {
	const n = 6
	w := newSSOWorld(t)
	a := w.start(w.user)
	var read sync.WaitGroup
	read.Add(n)
	w.st.lookupGate = func() { read.Done(); read.Wait() }
	errs := make(chan error, n)
	for range n {
		go func() {
			_, err := w.sso(w.req(), again(w.user, a.SSOToken))
			errs <- err
		}()
	}
	won := 0
	for range n {
		err := <-errs
		switch {
		case err == nil:
			won++
		case !errors.Is(err, domain.ErrLoginRequired):
			t.Fatalf("a losing renewal answered %v", err)
		}
	}
	if _, renewed := w.st.counts(); won != 1 || renewed != 1 {
		t.Fatalf("%d renewals succeeded and %d were stored, want 1", won, renewed)
	}
}

// A change that ends shared sign-ins, made after a sign-in checked it but
// before the new shared sign-in is stored, has finished its end step too
// early to end it. The checks after saving the session catch it: the new
// shared sign-in is ended, its session revoked, and there is no code.
func TestSSOChangeDuringSignIn(t *testing.T) {
	cases := map[string]struct {
		change func(w *ssoWorld)
		want   string
	}{
		"sign-in app changed": {func(w *ssoWorld) {
			must(w.t, w.Svc.SetTenantSSOApplication(ctx, w.tenant.ID, w.app.ID, meta))
		}, "sso_not_allowed"},
		// Setting the same app again ends every shared sign-in too, but
		// leaves the tenant's sign-in app as the sign-in read: only the
		// tenant's change time shows it.
		"sign-in app set again": {func(w *ssoWorld) {
			w.Clock.Advance(time.Second)
			must(w.t, w.Svc.SetTenantSSOApplication(ctx, w.tenant.ID, w.signIn.ID, meta))
		}, "login_required"},
		"sign-in app cleared and set again": {func(w *ssoWorld) {
			w.Clock.Advance(time.Second)
			must(w.t, w.Svc.SetTenantSSOApplication(ctx, w.tenant.ID, "", meta))
			must(w.t, w.Svc.SetTenantSSOApplication(ctx, w.tenant.ID, w.signIn.ID, meta))
		}, "login_required"},
		"sign-in app cleared": {func(w *ssoWorld) {
			must(w.t, w.Svc.SetTenantSSOApplication(ctx, w.tenant.ID, "", meta))
		}, "sso_not_allowed"},
		"sign-in app disabled": {func(w *ssoWorld) {
			_, err := w.Svc.UpdateApplication(ctx, w.tenant.ID, w.signIn.ID, service.ApplicationInput{Status: ptr(domain.StatusDisabled)}, meta)
			must(w.t, err)
		}, "sso_not_allowed"},
		"tenant suspended": {func(w *ssoWorld) {
			_, err := w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{Status: ptr(domain.StatusSuspended)}, meta)
			must(w.t, err)
		}, "sso_not_allowed"},
		"password changed": {func(w *ssoWorld) {
			p := w.principal(w.login(w.user.Email))
			must(w.t, w.Svc.ChangePassword(ctx, p, password, "a new password 123", meta))
		}, "login_required"},
		"user disabled": {func(w *ssoWorld) {
			w.storeUser(func(u *domain.User) { u.Status = domain.StatusDisabled })
		}, "login_required"},
	}
	for name, c := range cases {
		for _, renew := range []bool{false, true} {
			step := beforeCreateSSO
			if renew {
				step = beforeRenew
			}
			t.Run(name+"/"+step, func(t *testing.T) {
				w := newSSOWorld(t)
				in := creds(w.user)
				if renew {
					in.SSOToken = w.start(w.user).SSOToken
				}
				w.st.at(step, func() { c.change(w) })
				a, err := w.sso(w.req(), in)
				want := c.want
				if renew {
					// A change that ends every shared sign-in ended the old
					// one, so the renewal itself fails.
					want = "login_required"
				}
				wantSSOCode(t, err, want)
				if a != nil {
					t.Fatal("a code was returned")
				}
				w.wantNoLiveSSO()
			})
		}
	}
}

// wantNoLiveSSO checks that every session the user has from a shared sign-in
// is revoked and that the shared sign-in has ended.
func (w *ssoWorld) wantNoLiveSSO() {
	w.t.Helper()
	list, _, err := w.Store.ListSessions(ctx, w.tenant.ID, store.SessionFilter{UserID: w.user.ID}, store.Page{})
	must(w.t, err)
	seen := 0
	for _, s := range list {
		if s.SSOSessionID == "" {
			continue
		}
		seen++
		x, err := w.Store.GetSSOSession(ctx, w.tenant.ID, s.SSOSessionID)
		must(w.t, err)
		if s.RevokedAt == nil || x.EndedAt == nil {
			w.t.Fatalf("session %s (revoked %v) or its shared sign-in (ended %v) survived", s.ID, s.RevokedAt, x.EndedAt)
		}
	}
	if seen == 0 {
		w.t.Fatal("no session was opened, so nothing was checked")
	}
}
