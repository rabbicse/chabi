package storetest

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// MFASpentTokens runs the check that the MFA record keeps the mark that
// makes an mfa_token single use. It needs an empty store.
func MFASpentTokens(t *testing.T, st store.Store) { testMFASpentTokens(t, fixture{t: t, st: st}) }

// testMFASpentTokens checks TokensSpentThrough, the mark below which an
// mfa_token is spent: a new record starts at 0, an update saves it (the full
// int64 range, since it holds nanoseconds), other updates keep it, and a new
// record after a delete starts at 0 again.
func testMFASpentTokens(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u := f.user(tn.ID, "a@x.test")
	m := f.mfa(u)
	if m.TokensSpentThrough != 0 {
		t.Fatalf("a new record has mark %d, want 0", m.TokensSpentThrough)
	}
	const mark = int64(1)<<62 + 12345
	m.TokensSpentThrough = mark
	must(t, f.st.UpdateMFA(ctx, m))
	got, err := f.st.GetMFA(ctx, tn.ID, u.ID)
	must(t, err)
	if got.TokensSpentThrough != mark {
		t.Fatalf("saved mark %d, want %d", got.TokensSpentThrough, mark)
	}

	// An update that only counts a guess keeps the mark as read.
	got.Failures = 3
	must(t, f.st.UpdateMFA(ctx, got))
	again, err := f.st.GetMFA(ctx, tn.ID, u.ID)
	must(t, err)
	if again.TokensSpentThrough != mark || again.Failures != 3 {
		t.Fatalf("unexpected record after an update: %+v", again)
	}

	// A change to the user leaves it alone.
	u.Name, u.UpdatedAt = "New name", ts(time.Hour)
	must(t, f.st.UpdateUser(ctx, u, time.Time{}))
	again, err = f.st.GetMFA(ctx, tn.ID, u.ID)
	must(t, err)
	if again.TokensSpentThrough != mark {
		t.Fatalf("a change to the user changed the mark: %d", again.TokensSpentThrough)
	}

	// Setting MFA up again starts a new record, with nothing spent, whatever
	// mark the record passed to CreateMFA carries.
	must(t, f.st.DeleteMFA(ctx, again))
	must(t, f.st.CreateMFA(ctx, &domain.MFA{ID: security.NewID(), UserID: u.ID, TenantID: tn.ID, TOTPSecret: "sealed",
		TokensSpentThrough: mark, CreatedAt: ts(0)}))
	fresh, err := f.st.GetMFA(ctx, tn.ID, u.ID)
	must(t, err)
	if fresh.TokensSpentThrough != 0 {
		t.Fatalf("a record set up again has mark %d, want 0", fresh.TokensSpentThrough)
	}
}

// MFASpendRace runs the check that only one of several writers can move the
// mark from the same version. It needs an empty store.
func MFASpendRace(t *testing.T, st store.Store) { testMFASpendRace(t, fixture{t: t, st: st}) }

// testMFASpendRace: an mfa_token is spent by the write that uses up its
// code, so of several writers that read the same version, only one may save
// its mark.
func testMFASpendRace(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	u := f.user(tn.ID, "a@x.test")
	m := f.mfa(u)
	const writers = 20
	errs := make([]error, writers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := *m
			c.TokensSpentThrough = int64(i+1) << 40
			<-start
			errs[i] = f.st.UpdateMFA(ctx, &c)
		}()
	}
	close(start)
	wg.Wait()
	winner := int64(0)
	for i, err := range errs {
		switch {
		case err == nil && winner == 0:
			winner = int64(i+1) << 40
		case err == nil:
			t.Fatal("two writers with the same version both saved a mark")
		case !errors.Is(err, domain.ErrConflict):
			t.Fatalf("writer %d: got %v, want ErrConflict", i, err)
		}
	}
	got, err := f.st.GetMFA(ctx, tn.ID, u.ID)
	must(t, err)
	if winner == 0 || got.TokensSpentThrough != winner {
		t.Fatalf("saved mark %d, but the winner wrote %d", got.TokensSpentThrough, winner)
	}
}
