package mongostore

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service/ssotest"
	"github.com/rabbicse/chabi/src/internal/store"
)

// The single sign-on suite of the service (internal/service/ssotest) on
// MongoDB: the same rules and timing cases that the memory store passes, and
// one case that only a replica set has, a shared logout with a step-down in
// the middle of it.
//
// Single sign-on is not ready to use and has not been independently reviewed.
// Passing these tests does not change that.

// TestMongoSSORules runs the suite against MongoDB when CHABI_TEST_MONGODB_DSN
// is set; each world gets its own database.
func TestMongoSSORules(t *testing.T) {
	testDSN(t)
	ssotest.Run(t, func(t *testing.T) store.Store { return newStore(t) })
}

// TestMongoSSOLogoutHoldsAcrossAStepDown makes the primary step down in the
// middle of a shared logout: after the shared sign-in was stored as ended and
// before its sessions are revoked. The end was acknowledged, so the election
// must not lose it: once the logout has returned, the shared sign-in opens
// nothing, and the session that was opened from it can neither refresh nor
// use its access token.
//
// A check that fails with an error that is not one of Chabi's error codes (a
// store without a primary) is tried again, for at most the time that
// TestMongoSurvivesFailover allows an election. A check that answers that the
// session works fails the test at once.
func TestMongoSSOLogoutHoldsAcrossAStepDown(t *testing.T) {
	st := newStore(t)
	ctx := context.Background()
	w := ssotest.NewWorld(t, st, nil)
	a := w.Start(w.User)
	x := w.Shared(a.SSOToken)
	first := w.Redeem(a.Code)
	if _, err := w.Svc.Authenticate(ctx, first.AccessToken); err != nil {
		t.Fatalf("the access token before the logout: got %s, want no error", ssotest.Code(err))
	}

	// live counts the sessions opened from the shared sign-in that are not
	// revoked.
	live := func() int {
		t.Helper()
		list, _, err := st.ListSessions(ctx, w.Tenant.ID, store.SessionFilter{UserID: x.UserID}, store.Page{})
		must(t, err)
		n := 0
		for _, s := range list {
			if s.SSOSessionID == x.ID && s.RevokedAt == nil {
				n++
			}
		}
		return n
	}

	// The hook runs in this goroutine, inside the logout, after
	// EndSSOSessions has returned and before RevokeSSOSessions is called.
	ran, inTheMiddle := false, -1
	var before primaryTerm
	w.Steps.At(ssotest.AfterEnd, func() {
		ran = true
		inTheMiddle = live()
		before = stepDown(t, st)
	})
	err := w.Logout(a.SSOToken)
	if !ran {
		t.Fatal("the logout never reached after-end, so the primary did not step down in the middle of it")
	}
	if inTheMiddle != 1 {
		t.Fatalf("%d sessions from the shared sign-in were not revoked when the primary stepped down, want 1: the step is not the one between ending and revoking", inTheMiddle)
	}
	if err != nil {
		t.Fatalf("the shared logout across the step-down answered %s, want no error", ssotest.Code(err))
	}
	after := awaitNewPrimary(t, st, before)
	t.Logf("primary: %s, then %s", before.Primary, after.Primary)

	// settled calls check until it answers the wanted code. No error, or
	// any other code of Chabi's, fails at once.
	settled := func(step, want string, check func() error) {
		t.Helper()
		for deadline := time.Now().Add(failoverWait); ; time.Sleep(50 * time.Millisecond) {
			err := check()
			var de *domain.Error
			switch {
			case ssotest.Code(err) == want:
				return
			case err == nil || errors.As(err, &de):
				t.Fatalf("%s after the logout and the step-down: got %s, want %s", step, ssotest.Code(err), want)
			case time.Now().After(deadline):
				t.Fatalf("%s: the store still answered an error that is not a domain error %s after the step-down", step, failoverWait)
			}
		}
	}
	settled("use of the shared sign-in", "login_required", func() error {
		_, err := w.Use(a.SSOToken)
		return err
	})
	settled("the access token of the first session", "invalid_token", func() error {
		_, err := w.Svc.Authenticate(ctx, first.AccessToken)
		return err
	})
	// A refresh spends its token before it reads the session, so it is not
	// tried again: a second try would be refused as a reuse whatever had
	// happened to the session. It runs last, once the reads above have been
	// answered by the new primary.
	if _, err := w.Svc.Refresh(ctx, w.Target, first.RefreshToken, ssotest.Meta); !errors.Is(err, domain.ErrInvalidRefreshToken) {
		t.Fatalf("refresh of the first session after the logout and the step-down: got %s, want invalid_refresh_token", ssotest.Code(err))
	}
	if !w.Ended(x) {
		t.Fatal("the shared sign-in is not stored as ended after the step-down")
	}
	w.NoneSurvive(x, nil)
}
