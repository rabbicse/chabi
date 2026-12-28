package ssotest

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
)

// Tests of the suite itself. Single sign-on is not ready to use and has not
// been independently reviewed.

// The suite never skips: a skipped group on a database would look like a
// pass. No file of the package may call a skip of the testing package. The
// names are put together here so that this file does not contain them.
func TestSuiteNeverSkips(t *testing.T) {
	files, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	read := 0
	for _, f := range files {
		if f.IsDir() || !strings.HasSuffix(f.Name(), ".go") {
			continue
		}
		src, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		read++
		for _, call := range []string{"Skip", "Skipf", "SkipNow"} {
			if strings.Contains(string(src), "."+call+"(") {
				t.Errorf("%s calls %s: the suite must never skip", f.Name(), call)
			}
		}
	}
	// ssotest.go, steps.go, flow.go and this file at least.
	if read < 4 {
		t.Fatalf("read %d Go files, want the whole package", read)
	}
}

// A hook runs once, and is removed before it runs, so a hook that makes the
// same store call does not run itself again.
func TestStepsRunOnce(t *testing.T) {
	w := NewWorld(t, memory.New(), nil)
	a := w.Start(w.User)
	x := w.Shared(a.SSOToken)
	touch := func() {
		t.Helper()
		w.Clock.Advance(time.Second)
		if err := w.Steps.TouchSSOSession(ctx, x.TenantID, x.ID, x.TokenHash, w.Clock.Now()); err != nil {
			t.Fatalf("touch: %v", err)
		}
	}
	runs := 0
	w.Steps.At(AfterTouch, func() { runs++ })
	touch()
	touch()
	if runs != 1 {
		t.Fatalf("the hook ran %d times across two calls, want 1", runs)
	}
	runs = 0
	w.Steps.At(AfterTouch, func() { runs++; touch() })
	touch()
	if runs != 1 {
		t.Fatalf("a hook that makes the same call ran %d times, want 1", runs)
	}
	if got := w.Shared(a.SSOToken).LastUsedAt; !got.Equal(w.Clock.Now()) {
		t.Fatal("the calls did not reach the store")
	}
}

// FailOnce fails the named call once, and Started lists the shared sign-ins
// that were stored.
func TestStepsFailOnceAndStarted(t *testing.T) {
	w := NewWorld(t, memory.New(), nil)
	a := w.Start(w.User)
	x := w.Shared(a.SSOToken)
	if got := w.Steps.Started(); len(got) != 1 || got[0] != x.ID {
		t.Fatalf("Started lists %d shared sign-ins, want the one that was started", len(got))
	}
	// A renewal whose answer is lost is stored; the next one is answered.
	y := *x
	y.TokenHash = "renewed-1"
	w.Steps.LoseAnswerOnce()
	if err := w.Steps.RenewSSOSession(ctx, &y, x.TokenHash); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a renewal whose answer is lost answered %s", Code(err))
	}
	z := y
	z.TokenHash = "renewed-2"
	if err := w.Steps.RenewSSOSession(ctx, &z, y.TokenHash); err != nil {
		t.Fatalf("the first renewal was not stored, or the second lost its answer too: %v", err)
	}
	w.Steps.FailOnce("GetTenant")
	if _, err := w.Steps.GetTenant(ctx, w.Tenant.ID); err == nil {
		t.Fatal("the first GetTenant did not fail")
	}
	if _, err := w.Steps.GetTenant(ctx, w.Tenant.ID); err != nil {
		t.Fatalf("the second GetTenant failed: %v", err)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("FailOnce accepted a call it cannot fail")
		}
	}()
	w.Steps.FailOnce("NoSuchCall")
}

// The search of the audit events finds a planted value and a planted hash,
// in any field, so that finding nothing means something.
func TestEventsMention(t *testing.T) {
	const planted = "chso_planted-for-this-test-only"
	plain := []*domain.AuditEvent{{Type: "sso.started"}, {Type: "sso.used", Metadata: map[string]string{"k": "x " + planted}}}
	hashed := []*domain.AuditEvent{{Type: "sso.ended", TargetID: security.HashToken(planted)}}
	clean := []*domain.AuditEvent{{Type: "sso.started", Metadata: map[string]string{"k": "v"}}}
	if !eventsMention(plain, planted) {
		t.Fatal("a planted value was not found")
	}
	if !eventsMention(hashed, planted) {
		t.Fatal("a planted hash was not found")
	}
	if eventsMention(clean, planted) {
		t.Fatal("a value was found where it is not")
	}
}

// The lookup gate runs after every lookup, until it is taken away.
func TestStepsLookupGate(t *testing.T) {
	w := NewWorld(t, memory.New(), nil)
	a := w.Start(w.User)
	x := w.Shared(a.SSOToken)
	runs := 0
	w.Steps.gateLookups(func() { runs++ })
	for range 2 {
		if _, err := w.Steps.GetSSOSessionByHash(ctx, x.TenantID, x.TokenHash); err != nil {
			t.Fatalf("lookup: %v", err)
		}
	}
	w.Steps.gateLookups(nil)
	if _, err := w.Steps.GetSSOSessionByHash(ctx, x.TenantID, x.TokenHash); err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if runs != 2 {
		t.Fatalf("the gate ran %d times across two gated lookups and one free one, want 2", runs)
	}
}

// A step's gate runs every time the step is reached, beside a hook, until it
// is taken away.
func TestStepsGateStep(t *testing.T) {
	w := NewWorld(t, memory.New(), nil)
	x := w.Shared(w.Start(w.User).SSOToken)
	type caller struct{}
	gated, hooked := 0, 0
	check := func() {
		t.Helper()
		if err := w.Steps.CheckSSOSession(context.WithValue(ctx, caller{}, "check"), x.TenantID, x.UserID, x.ID); err != nil {
			t.Fatalf("check: %v", err)
		}
	}
	w.Steps.gateStep(BeforeCheck, func(c context.Context) {
		if c.Value(caller{}) != "check" {
			t.Fatal("the gate was not given the context of the call")
		}
		gated++
	})
	w.Steps.At(BeforeCheck, func() { hooked++ })
	check()
	check()
	w.Steps.gateStep(BeforeCheck, nil)
	check()
	if gated != 2 || hooked != 1 {
		t.Fatalf("the gate ran %d times across two gated checks and one free one, want 2; the hook ran %d times, want 1", gated, hooked)
	}
}

// The suite passes on the memory store, from inside its own package too.
func TestRunOnMemory(t *testing.T) {
	Run(t, func(*testing.T) store.Store { return memory.New() })
}
