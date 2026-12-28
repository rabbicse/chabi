package testutil

import (
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/security"
)

// totpPeriod is the length of one TOTP step.
const totpPeriod = 30 * time.Second

// TOTP returns the code an authenticator app shows at the clock's time.
//
// About once in a million times, two steps in a row have the same six digits.
// Chabi then records the later step when the code is used (see
// security.MatchTOTP), so the same digits are refused one step later: that is
// the replay rule, and TestSameDigitsInNextStepAreRefusedOnce pins it. A test
// that uses a code, moves the clock on one step and uses "the next code" would
// fail there. A test may also offer the previous step's code and expect it to
// be refused as older, which fails if the next step has those digits. So while
// the next step repeats the digits of the current or the previous step, TOTP
// first moves the clock on one step.
func TOTP(clock *Clock, secret []byte) string {
	for {
		step := security.TOTPStep(clock.Now())
		code, next := security.TOTPCode(secret, step), security.TOTPCode(secret, step+1)
		if code != next && security.TOTPCode(secret, step-1) != next {
			return code
		}
		clock.Advance(totpPeriod)
	}
}

// TOTPStepNow is for tests of a real server process, whose clock a test cannot
// move. It returns the current step of the real clock, for a test that then
// uses the codes of the steps around it in order (step-1, step, step+1, or a
// later one last). If two of the steps from step-1 to step+3 have the same
// digits, using the earlier code could spend the later one too (see TOTP), so
// it first waits for the next step and looks again, until no step it may use
// repeats another's digits. For one repeated pair that is up to four steps
// (about two minutes), about once in a hundred thousand runs.
func TOTPStepNow(t testing.TB, secret []byte) int64 {
	t.Helper()
	step, ok := settledTOTPStep(secret, time.Now, time.Sleep)
	if !ok {
		t.Fatal("no TOTP step without repeated digits near it: check the secret")
	}
	return step
}

// settledTOTPStep is TOTPStepNow with the clock passed in.
func settledTOTPStep(secret []byte, now func() time.Time, sleep func(time.Duration)) (int64, bool) {
	for range 20 {
		step := security.TOTPStep(now())
		if totpDistinct(secret, step-1, step+3) {
			return step, true
		}
		sleep(time.Unix((step+1)*int64(totpPeriod/time.Second), 0).Sub(now()))
	}
	return 0, false
}

// totpDistinct reports whether no two steps from first to last have the same code.
func totpDistinct(secret []byte, first, last int64) bool {
	seen := map[string]bool{}
	for s := first; s <= last; s++ {
		code := security.TOTPCode(secret, s)
		if seen[code] {
			return false
		}
		seen[code] = true
	}
	return true
}

// TOTPCollisionSecret is a secret for tests of repeated digits. See
// TOTPCollision.
var TOTPCollisionSecret = []byte("totp-collision-key08")

// TOTPCollision searches forward from the start of 2026 for the first step
// whose code, for TOTPCollisionSecret, is also the code of the step after it,
// and returns the time that step begins. The secret is fixed, so the answer is
// always the same step (58952688); the search is there so that nobody has to
// trust the number.
func TOTPCollision(t testing.TB) time.Time {
	t.Helper()
	const span = 100_000 // steps: about 35 days
	first := security.TOTPStep(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	for s := first; s < first+span; s++ {
		if security.TOTPCode(TOTPCollisionSecret, s) == security.TOTPCode(TOTPCollisionSecret, s+1) {
			return time.Unix(s*int64(totpPeriod/time.Second), 0).UTC()
		}
	}
	t.Fatalf("no two steps in a row with the same code in %d steps from %d", span, first)
	return time.Time{}
}

// Set moves the clock to t, which may be earlier.
func (c *Clock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}
