package service_test

import (
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// newRepeatWorld has one user with MFA on, whose secret is
// testutil.TOTPCollisionSecret: steps n and n+1 have the same six digits, and
// step n+2 has others. The clock is ten minutes before step n.
func newRepeatWorld(t *testing.T) (w *mfaWorld, n int64) {
	t.Helper()
	at, secret := testutil.TOTPCollision(t), testutil.TOTPCollisionSecret
	n = security.TOTPStep(at)
	if security.TOTPCode(secret, n) != security.TOTPCode(secret, n+1) || security.TOTPCode(secret, n+1) == security.TOTPCode(secret, n+2) {
		t.Fatalf("step %d is not a single repeat", n)
	}
	env := testutil.NewEnv(t, memory.New(), withMFA)
	env.Clock.Set(at.Add(-10 * time.Minute))
	w = &mfaWorld{world: &world{Env: env, t: t}}
	w.tenant, w.app, w.world.secret = w.newTenant("acme")
	w.user = w.register("ada@example.com")
	w.p = w.principal(w.login("ada@example.com"))

	// Start setup, then swap the random secret for the chosen one.
	_, err := w.Svc.BeginTOTP(ctx, w.p, password, meta)
	must(t, err)
	rec := w.record()
	must(t, w.Store.DeleteMFA(ctx, rec))
	rec.TOTPSecret = service.SealTOTPSecret(w.Svc, rec, secret)
	must(t, w.Store.CreateMFA(ctx, rec))
	w.secret = secret
	_, err = w.Svc.ConfirmTOTP(ctx, w.p, security.TOTPCode(secret, security.TOTPStep(w.Clock.Now())), meta)
	must(t, err)

	w.Clock.Set(at.Add(5 * time.Second))
	if got := security.TOTPStep(w.Clock.Now()); got != n {
		t.Fatalf("the clock is at step %d, want %d", got, n)
	}
	return w, n
}

// About once in a million times, two TOTP steps in a row have the same six
// digits. A code is checked against the steps either side of the current one
// and the latest match is recorded, so using those digits in step n spends
// step n+1 as well: the same digits are refused in step n+1, even though the
// authenticator app shows them as a new code. That is the replay rule working
// (recording step n instead would let one code work twice). The user waits one
// more step. This is why testutil.TOTP never returns such a code.
func TestSameDigitsInNextStepAreRefusedOnce(t *testing.T) {
	w, n := newRepeatWorld(t)
	same, after := security.TOTPCode(w.secret, n), security.TOTPCode(w.secret, n+2)

	_, _, err := w.Svc.LoginMFA(ctx, w.app, w.challenge(), same, meta)
	must(t, err)
	if got := w.record().LastStep; got != n+1 {
		t.Fatalf("the code of steps %d and %d recorded step %d, want the later one", n, n+1, got)
	}

	w.Clock.Advance(30 * time.Second) // step n+1: the app shows the same digits
	_, _, err = w.Svc.LoginMFA(ctx, w.app, w.challenge(), security.TOTPCode(w.secret, n+1), meta)
	wantErr(t, err, domain.ErrInvalidMFACode)

	w.Clock.Advance(30 * time.Second) // step n+2: new digits
	_, _, err = w.Svc.LoginMFA(ctx, w.app, w.challenge(), after, meta)
	must(t, err)
	if got := w.record().LastStep; got != n+2 {
		t.Fatalf("recorded step %d, want %d", got, n+2)
	}
}

// The tests' own "current code" must step past such a pair, so that a code, a
// move to the next step and another code always works. Without the guard in
// testutil.TOTP the second sign-in here is refused, which is how
// TestSecurityChangeDuringSSO failed about once in a million runs.
func TestCurrentCodeHelpersStepPastRepeatedDigits(t *testing.T) {
	w, n := newRepeatWorld(t)

	_, _, err := w.Svc.LoginMFA(ctx, w.app, w.challenge(), w.code(), meta)
	must(t, err)
	w.Clock.Advance(31 * time.Second) // a code not used yet
	_, _, err = w.Svc.LoginMFA(ctx, w.app, w.challenge(), w.code(), meta)
	must(t, err)
	if got := security.TOTPStep(w.Clock.Now()); got != n+2 {
		t.Fatalf("the clock is at step %d, want %d: the helper did not leave the step whose digits repeat", got, n+2)
	}

	// The same through the other helper of this package.
	w, n = newRepeatWorld(t)
	sso := &ssoWorld{world: w.world}
	_, _, err = w.Svc.LoginMFA(ctx, w.app, w.challenge(), totp(w.secret, sso), meta)
	must(t, err)
	w.Clock.Advance(31 * time.Second)
	_, _, err = w.Svc.LoginMFA(ctx, w.app, w.challenge(), totp(w.secret, sso), meta)
	must(t, err)
	if got := security.TOTPStep(w.Clock.Now()); got != n+2 {
		t.Fatalf("the clock is at step %d, want %d", got, n+2)
	}
}
