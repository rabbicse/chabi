package storetest

import (
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// idem is a pending record created at, with a one-minute lease and a 24-hour
// life.
func idem(id, fingerprint, token string, at time.Time) *domain.IdempotencyRecord {
	return &domain.IdempotencyRecord{ID: id, Fingerprint: fingerprint, State: domain.IdempotencyPending, Token: token,
		LeaseUntil: at.Add(time.Minute), CreatedAt: at, ExpiresAt: at.Add(24 * time.Hour)}
}

func sameIdem(t *testing.T, got, want *domain.IdempotencyRecord) {
	t.Helper()
	if got == nil {
		t.Fatalf("got no record, want %+v", want)
	}
	if got.ID != want.ID || got.Fingerprint != want.Fingerprint || got.State != want.State || got.Token != want.Token ||
		got.ResourceID != want.ResourceID || !got.LeaseUntil.Equal(want.LeaseUntil) ||
		!got.CreatedAt.Equal(want.CreatedAt) || !got.ExpiresAt.Equal(want.ExpiresAt) {
		t.Fatalf("got record %+v, want %+v", got, want)
	}
}

// reserve reserves r and fails unless the caller got it.
func (f fixture) reserve(r *domain.IdempotencyRecord, now time.Time) {
	f.t.Helper()
	existing, err := f.st.ReserveIdempotencyKey(ctx, r, now)
	must(f.t, err)
	if existing != nil {
		f.t.Fatalf("reserving %s: the key is held by %+v", r.ID, existing)
	}
}

// stored returns the record that is kept for id, by trying to reserve it at
// now with a token no record has.
func (f fixture) stored(id string, now time.Time) *domain.IdempotencyRecord {
	f.t.Helper()
	existing, err := f.st.ReserveIdempotencyKey(ctx, idem(id, "probe", "probe-"+security.NewID(), now), now)
	must(f.t, err)
	if existing == nil {
		f.t.Fatalf("no record was kept for %s", id)
	}
	return existing
}

func testIdempotencyRecords(t *testing.T, f fixture) {
	id := security.NewID()
	r := idem(id, "fp1", "t1", ts(0))
	f.reserve(r, ts(0))

	// A second request with the same key gets the pending record, unchanged.
	other := idem(id, "fp2", "t2", ts(10*time.Second))
	existing, err := f.st.ReserveIdempotencyKey(ctx, other, ts(10*time.Second))
	must(t, err)
	sameIdem(t, existing, r)

	// Only the holder's token completes it.
	wantErr(t, f.st.CompleteIdempotencyKey(ctx, id, "t2", "res-x"), store.ErrStale)
	must(t, f.st.CompleteIdempotencyKey(ctx, id, "t1", "res-1"))
	wantErr(t, f.st.CompleteIdempotencyKey(ctx, id, "t1", "res-2"), store.ErrStale) // already done
	done := *r
	done.State, done.ResourceID = domain.IdempotencyDone, "res-1"

	// A replay sees the done record and its resource, even after the lease:
	// only a pending record is taken over.
	sameIdem(t, f.stored(id, ts(10*time.Minute)), &done)

	// Releasing a done record does nothing.
	must(t, f.st.ReleaseIdempotencyKey(ctx, id, "t1"))
	sameIdem(t, f.stored(id, ts(10*time.Minute)), &done)

	// A pending record is released only by its own token.
	id2 := security.NewID()
	p := idem(id2, "fp", "a", ts(0))
	f.reserve(p, ts(0))
	must(t, f.st.ReleaseIdempotencyKey(ctx, id2, "b"))
	sameIdem(t, f.stored(id2, ts(0)), p)
	must(t, f.st.ReleaseIdempotencyKey(ctx, id2, "a"))
	// Gone, so the key can be reserved again at once.
	again := idem(id2, "fp", "c", ts(time.Second))
	f.reserve(again, ts(time.Second))
	sameIdem(t, f.stored(id2, ts(time.Second)), again)

	// Missing records: completing is stale, releasing does nothing.
	wantErr(t, f.st.CompleteIdempotencyKey(ctx, "missing", "a", "res"), store.ErrStale)
	must(t, f.st.ReleaseIdempotencyKey(ctx, "missing", "a"))

	// Keys are independent.
	sameIdem(t, f.stored(id, ts(10*time.Minute)), &done)
}

// testIdempotencyReserveIsAtomic: of many requests with one key, exactly one
// runs the create, both for a new key and for taking over an abandoned one.
func testIdempotencyReserveIsAtomic(t *testing.T, f fixture) {
	const n = 16
	race := func(id string, now time.Time) (winner string) {
		t.Helper()
		var wg sync.WaitGroup
		var mu sync.Mutex
		var won []string
		var errs []error
		held := map[string]bool{}
		for range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				token := security.NewID()
				existing, err := f.st.ReserveIdempotencyKey(ctx, idem(id, "fp", token, now), now)
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err != nil:
					errs = append(errs, err)
				case existing == nil:
					won = append(won, token)
				default:
					held[existing.Token] = true
				}
			}()
		}
		wg.Wait()
		if len(errs) > 0 {
			t.Fatalf("reserve failed: %v", errs)
		}
		if len(won) != 1 {
			t.Fatalf("%d of %d requests reserved the key, want exactly 1", len(won), n)
		}
		for tok := range held {
			if tok != won[0] {
				t.Fatalf("a loser saw token %s, not the winner's", tok)
			}
		}
		return won[0]
	}
	for range 5 {
		id := security.NewID()
		first := race(id, ts(0))
		// The winner dies: after its lease, exactly one request takes over.
		second := race(id, ts(2*time.Minute))
		if second == first {
			t.Fatal("the abandoned record was not taken over")
		}
		wantErr(t, f.st.CompleteIdempotencyKey(ctx, id, first, "res"), store.ErrStale)
		must(t, f.st.CompleteIdempotencyKey(ctx, id, second, "res"))
	}
}

// testIdempotencyTakeoverFencesOldToken: once a record is taken over, the
// request that lost it can neither complete nor release it.
func testIdempotencyTakeoverFencesOldToken(t *testing.T, f fixture) {
	id := security.NewID()
	old := idem(id, "fp1", "t1", ts(0))
	f.reserve(old, ts(0))

	// While the lease lasts, the record is not taken over.
	existing, err := f.st.ReserveIdempotencyKey(ctx, idem(id, "fp2", "t2", ts(30*time.Second)), ts(30*time.Second))
	must(t, err)
	sameIdem(t, existing, old)
	// Nor at the very end of it.
	existing, err = f.st.ReserveIdempotencyKey(ctx, idem(id, "fp2", "t2", ts(time.Minute)), ts(time.Minute))
	must(t, err)
	sameIdem(t, existing, old)

	// After it, the new request takes over everything.
	taker := idem(id, "fp2", "t2", ts(2*time.Minute))
	f.reserve(taker, ts(2*time.Minute))
	sameIdem(t, f.stored(id, ts(2*time.Minute)), taker)

	wantErr(t, f.st.CompleteIdempotencyKey(ctx, id, "t1", "res-old"), store.ErrStale)
	must(t, f.st.ReleaseIdempotencyKey(ctx, id, "t1"))
	sameIdem(t, f.stored(id, ts(2*time.Minute)), taker)

	must(t, f.st.CompleteIdempotencyKey(ctx, id, "t2", "res-new"))
	done := *taker
	done.State, done.ResourceID = domain.IdempotencyDone, "res-new"
	sameIdem(t, f.stored(id, ts(3*time.Minute)), &done)
}

func testIdempotencyExpiry(t *testing.T, f fixture) {
	// a expires at 1h, b at 3h; both are done.
	a := idem(security.NewID(), "fp", "a", ts(-23*time.Hour))
	b := idem(security.NewID(), "fp", "b", ts(-21*time.Hour))
	f.reserve(a, ts(-23*time.Hour))
	f.reserve(b, ts(-21*time.Hour))
	must(t, f.st.CompleteIdempotencyKey(ctx, a.ID, "a", "res-a"))
	must(t, f.st.CompleteIdempotencyKey(ctx, b.ID, "b", "res-b"))

	n, err := f.st.DeleteExpired(ctx, ts(2*time.Hour))
	must(t, err)
	if n != 1 {
		t.Fatalf("DeleteExpired removed %d, want 1", n)
	}
	// a is gone, so it can be reserved even before it would have expired.
	f.reserve(idem(a.ID, "fp", "a2", ts(0)), ts(0))
	doneB := *b
	doneB.State, doneB.ResourceID = domain.IdempotencyDone, "res-b"
	sameIdem(t, f.stored(b.ID, ts(0)), &doneB)

	// A done record past its expiry, not yet deleted, is replaced.
	c := idem(security.NewID(), "fp", "c", ts(-23*time.Hour))
	f.reserve(c, ts(-23*time.Hour))
	must(t, f.st.CompleteIdempotencyKey(ctx, c.ID, "c", "res-c"))
	sameIdem(t, f.stored(c.ID, ts(time.Hour)), &domain.IdempotencyRecord{ID: c.ID, Fingerprint: "fp", State: domain.IdempotencyDone,
		Token: "c", ResourceID: "res-c", LeaseUntil: c.LeaseUntil, CreatedAt: c.CreatedAt, ExpiresAt: c.ExpiresAt})
	fresh := idem(c.ID, "fp-new", "c2", ts(time.Hour+time.Second))
	f.reserve(fresh, ts(time.Hour+time.Second))
	sameIdem(t, f.stored(c.ID, ts(time.Hour+time.Second)), fresh)
}
