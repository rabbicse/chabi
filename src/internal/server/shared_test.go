package server

import (
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/config"
	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// CHABI_MEMORY_CACHE_TTL puts the memory cache in front of the sign-in
// lookups, and nothing else does.
func TestMemoryCacheIsWiredOnlyWhenSet(t *testing.T) {
	for _, c := range []struct {
		ttl  time.Duration
		want string
	}{{0, domain.StatusSuspended}, {time.Minute, domain.StatusActive}} {
		db := memory.New()
		ten := &domain.Tenant{ID: "ten_1", Slug: "acme", Name: "Acme", Status: domain.StatusActive}
		if err := db.CreateTenant(t.Context(), ten); err != nil {
			t.Fatal(err)
		}
		s, err := openShared(t.Context(), &config.Config{MemoryCacheTTL: c.ttl}, db, ratelimit.New(0, 0), testutil.Logger(), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer s.close()
		if _, err := s.lookup.GetTenant(t.Context(), "ten_1"); err != nil {
			t.Fatal(err)
		}
		// Changed by another instance, so nothing here hears of it.
		changed := *ten
		changed.Status = domain.StatusSuspended
		if err := db.UpdateTenant(t.Context(), &changed, time.Time{}); err != nil {
			t.Fatal(err)
		}
		if got, err := s.lookup.GetTenant(t.Context(), "ten_1"); err != nil || got.Status != c.want {
			t.Errorf("TTL %s: the lookup gave %+v, %v; want %s", c.ttl, got, err, c.want)
		}
		if got, err := s.store.GetTenant(t.Context(), "ten_1"); err != nil || got.Status != domain.StatusSuspended {
			t.Errorf("TTL %s: the store gave %+v, %v", c.ttl, got, err)
		}
	}
}
