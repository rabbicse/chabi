package chabi

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestTheMemoryStoreKeepsOneToken(t *testing.T) {
	store, other := NewMemoryStore(), NewMemoryStore()
	holds := func(what string, s TokenStore, want string) {
		t.Helper()
		if got, err := s.Load(t.Context()); err != nil || got.Reveal() != want {
			t.Errorf("%s: the store holds %q (%v), want %q", what, got.Reveal(), err, want)
		}
	}
	do := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Errorf("%s: %v", what, err)
		}
	}
	holds("a new store", store, "")
	do("clearing an empty store", store.Clear(t.Context()))
	do("save", store.Save(t.Context(), NewSecret("first")))
	holds("after a save", store, "first")
	holds("read again", store, "first")
	do("save", store.Save(t.Context(), NewSecret("second")))
	holds("after a second save", store, "second")
	holds("another store", other, "")
	do("clear", store.Clear(t.Context()))
	holds("after it was cleared", store, "")

	// A rotated token must be kept, and a session cleared, also when the caller has gone.
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	do("save with a context that ended", store.Save(ended, NewSecret("third")))
	holds("after that save", store, "third")
	do("clear with a context that ended", store.Clear(ended))
	holds("after that clear", store, "")
}

// The race detector is what this test is for.
func TestTheMemoryStoreCanBeSharedByGoroutines(t *testing.T) {
	store := NewMemoryStore()
	var all sync.WaitGroup
	for i := range 8 {
		all.Go(func() {
			for range 100 {
				store.Save(t.Context(), NewSecret(fmt.Sprint("token-", i)))
				if got, _ := store.Load(t.Context()); got.Reveal() != "" && !strings.HasPrefix(got.Reveal(), "token-") {
					t.Errorf("read %q", got.Reveal())
				}
				_ = fmt.Sprintf("%+v", store) // an application may log it
				if i == 0 {
					store.Clear(t.Context())
				}
			}
		})
	}
	all.Wait()
}
