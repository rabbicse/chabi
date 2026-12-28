package testutil

import (
	"slices"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/security"
)

// TOTP must not hand out a code whose digits the next step repeats: it moves
// the clock on first. Without that, the tests that use "the next code" one
// step later fail about once in a million runs.
func TestTOTPSkipsRepeatedDigits(t *testing.T) {
	at := TOTPCollision(t)
	n := security.TOTPStep(at)
	secret := TOTPCollisionSecret
	if security.TOTPCode(secret, n) != security.TOTPCode(secret, n+1) || security.TOTPCode(secret, n+1) == security.TOTPCode(secret, n+2) {
		t.Fatalf("step %d is not a single repeat", n)
	}

	clock := NewClock()
	clock.Set(at.Add(7 * time.Second))
	code := TOTP(clock, secret)
	if got := security.TOTPStep(clock.Now()); got != n+1 {
		t.Fatalf("the clock is at step %d, want %d: TOTP did not leave the step whose digits repeat", got, n+1)
	}
	if code != security.TOTPCode(secret, n+1) {
		t.Fatalf("the code is not the one for the step the clock is at")
	}
	// The step after TOTP's has other digits, so a test's next code is new.
	clock.Advance(totpPeriod)
	if next := TOTP(clock, secret); next == code || security.TOTPStep(clock.Now()) != n+2 {
		t.Fatalf("the next step gave %s after %s, at step %d", next, code, security.TOTPStep(clock.Now()))
	}

	// Anywhere else the clock stays where it is.
	clock.Set(at.Add(-time.Hour))
	before := clock.Now()
	if code := TOTP(clock, secret); !clock.Now().Equal(before) || code != security.TOTPCode(secret, security.TOTPStep(before)) {
		t.Fatal("TOTP moved the clock, or gave another step's code, with no repeat ahead")
	}
}

// TOTP must also move on when the steps either side of the current one have the
// same digits: the previous step's code, offered after the current one, would
// match the later step and be accepted.
func TestTOTPSkipsDigitsRepeatedAroundTheStep(t *testing.T) {
	const s = 60820354 // found by search
	secret := TOTPCollisionSecret
	if security.TOTPCode(secret, s-1) != security.TOTPCode(secret, s+1) || security.TOTPCode(secret, s) == security.TOTPCode(secret, s+1) {
		t.Fatalf("steps %d and %d are not the only repeat around %d", s-1, s+1, s)
	}
	clock := NewClock()
	clock.Set(time.Unix(s*int64(totpPeriod/time.Second), 0))
	code := TOTP(clock, secret)
	if got := security.TOTPStep(clock.Now()); got != s+1 || code != security.TOTPCode(secret, s+1) {
		t.Fatalf("TOTP stayed at step %d, want %d", got, s+1)
	}
}

// The real-clock form waits until no step it may use repeats another's digits.
func TestTOTPStepNowWaitsOutRepeatedDigits(t *testing.T) {
	at := TOTPCollision(t)
	n := security.TOTPStep(at)
	run := func(start time.Time) (step int64, slept []time.Duration) {
		now := start
		step, ok := settledTOTPStep(TOTPCollisionSecret, func() time.Time { return now },
			func(d time.Duration) { slept = append(slept, d); now = now.Add(d) })
		if !ok {
			t.Fatal("no step found")
		}
		return step, slept
	}

	// Steps n-3 and earlier use codes up to n at most: no wait.
	if step, slept := run(at.Add(-3 * totpPeriod)); step != n-3 || len(slept) != 0 {
		t.Fatalf("from step n-3: step n%+d after %v, want n-3 and no wait", step-n, slept)
	}
	// From n-2 a test could use the codes of n and n+1: wait until n+2.
	step, slept := run(at.Add(-2*totpPeriod + 7*time.Second))
	want := []time.Duration{23 * time.Second, totpPeriod, totpPeriod, totpPeriod}
	if step != n+2 || !slices.Equal(slept, want) {
		t.Fatalf("from step n-2: step n%+d after %v, want n+2 after %v", step-n, slept, want)
	}
}
