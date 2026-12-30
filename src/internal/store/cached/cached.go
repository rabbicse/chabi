// Package cached adds an optional cache to any store: a shared one (Store), or
// one in the memory of a single instance (Memory).
//
// Only two records are cached: an application found by its client ID, and a
// tenant. They are read on almost every sign-in and rarely change. Users,
// sessions, roles, groups, tokens, codes and failed sign-in counts never are,
// so they always come from the main database.
//
// The Store's own methods also always read the main database. Only Lookup
// uses the cache, and only for checks that never write the record back.
package cached

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/rabbicse/chabi/src/internal/cache"
	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// Mode says what a write does to the cached copy. Both modes write to the
// main database first, and both delete the old copy before doing so.
type Mode string

const (
	// Aside leaves the record out of the cache until the next lookup.
	Aside Mode = "cache-aside"
	// WriteThrough stores the new record before the write returns.
	WriteThrough Mode = "write-through"
)

const (
	loadTimeout  = 5 * time.Second
	writeTimeout = 10 * time.Second
	// hold is how long fences last. It must be longer than any load or write,
	// so a fence cannot expire while something still depends on it.
	hold = 30 * time.Second
)

// The kinds name records in cache keys. The number is the record's version:
// increase it whenever the record's fields change.
const (
	ApplicationKind = "application:6"
	TenantKind      = "tenant:5"
)

// Cache is the shared server, as cache.Guard presents it.
type Cache interface {
	cache.Backend
	// TrustedSince returns the time before which copies must not be used.
	TrustedSince() time.Time
}

type Options struct {
	Mode Mode
	// TTL limits how long a copy is used if a write could not clear it.
	TTL time.Duration
}

// Store is a store whose writes keep the cache correct.
type Store struct {
	store.Store
	cache        Cache
	sealer       *cache.Sealer
	opt          Options
	log          *slog.Logger
	now          func() time.Time
	loads        group
	hits, misses atomic.Int64
	uncleared    uncleared
}

func New(st store.Store, b Cache, sealer *cache.Sealer, opt Options, log *slog.Logger) *Store {
	return &Store{Store: st, cache: b, sealer: sealer, opt: opt, log: log, now: time.Now,
		uncleared: uncleared{keys: map[string]time.Time{}, stop: make(chan struct{})}}
}

// SetClock replaces the time source; for tests.
func (s *Store) SetClock(now func() time.Time) { s.now = now }

// Stats returns how many lookups used a cached copy and how many did not.
func (s *Store) Stats() (hits, misses int64) { return s.hits.Load(), s.misses.Load() }

// Lookup returns the cached lookups.
func (s *Store) Lookup() store.Lookup { return lookup{s} }

func (s *Store) loadApp(ctx context.Context, clientID string) ([]byte, error) {
	return encodeApp(ctx, s.Store, clientID)
}

func (s *Store) loadTenant(ctx context.Context, id string) ([]byte, error) {
	return encodeTenant(ctx, s.Store, id)
}

func (s *Store) tenantKey(id string) string    { return s.sealer.Key(TenantKind, id) }
func (s *Store) appKey(clientID string) string { return s.sealer.Key(ApplicationKind, clientID) }

// appRecord has every field of an application. The domain type leaves two out
// of its JSON, the secret's hash and the token fields, so it cannot be used here.
type appRecord struct {
	domain.Application
	ClientSecretHash string
	TokenFields      []string
}

func (r *appRecord) application() *domain.Application {
	r.Application.ClientSecretHash, r.Application.TokenFields = r.ClientSecretHash, r.TokenFields
	return &r.Application
}

// encodeApp and encodeTenant read a record from the main database, as the
// bytes a cache holds.
func encodeApp(ctx context.Context, st store.Store, clientID string) ([]byte, error) {
	a, err := st.GetApplicationByClientID(ctx, clientID)
	if err != nil {
		return nil, err
	}
	return json.Marshal(appRecord{*a, a.ClientSecretHash, a.TokenFields})
}

func encodeTenant(ctx context.Context, st store.Store, id string) ([]byte, error) {
	t, err := st.GetTenant(ctx, id)
	if err != nil {
		return nil, err
	}
	return json.Marshal(t)
}

type lookup struct{ s *Store }

func (l lookup) GetApplicationByClientID(ctx context.Context, clientID string) (*domain.Application, error) {
	rec, err := find[appRecord](ctx, l.s, l.s.appKey(clientID), func(ctx context.Context) ([]byte, error) {
		return l.s.loadApp(ctx, clientID)
	})
	if err != nil {
		return nil, err
	}
	return rec.application(), nil
}

func (l lookup) GetTenant(ctx context.Context, id string) (*domain.Tenant, error) {
	return find[domain.Tenant](ctx, l.s, l.s.tenantKey(id), func(ctx context.Context) ([]byte, error) {
		return l.s.loadTenant(ctx, id)
	})
}

// find returns a record from the cache, or loads and caches it. Every caller
// decodes its own copy.
func find[T any](ctx context.Context, s *Store, key string, load func(context.Context) ([]byte, error)) (*T, error) {
	raw, _, err := read[T](ctx, s, key)
	if raw != nil {
		s.hits.Add(1)
		return decode[T](raw)
	}
	cacheUp := err == nil
	s.misses.Add(1)
	raw, err = s.loads.do(ctx, key, func(ctx context.Context) ([]byte, error) {
		if !cacheUp {
			return load(ctx)
		}
		// This load may have waited for another, so look again. The fence must
		// also be read before the record is.
		raw, fence, err := read[T](ctx, s, key)
		if raw != nil {
			return raw, nil
		}
		if err != nil {
			return load(ctx)
		}
		loaded := s.now()
		raw, err = load(ctx)
		if err == nil {
			_ = s.cache.Fill(ctx, key, fence, s.sealer.Seal(key, raw, loaded, loaded.Add(s.opt.TTL)), s.opt.TTL)
		}
		return raw, err
	})
	if err != nil {
		return nil, err
	}
	return decode[T](raw)
}

// read returns the cached copy, or nil if there is none that can be used, and
// the fence.
func read[T any](ctx context.Context, s *Store, key string) (raw []byte, fence string, err error) {
	sealed, fence, err := s.cache.Read(ctx, key)
	if err != nil {
		return nil, "", err
	}
	if raw, loaded, ok := s.sealer.Open(key, sealed, s.now()); ok && loaded.After(s.cache.TrustedSince()) {
		if _, err := decode[T](raw); err == nil {
			return raw, fence, nil
		}
	}
	return nil, fence, nil
}

func decode[T any](raw []byte) (*T, error) {
	rec := new(T)
	if err := json.Unmarshal(raw, rec); err != nil {
		return nil, err
	}
	return rec, nil
}

// write changes the main database and keeps the cache correct. A cache
// failure never fails the write.
func (s *Store) write(ctx context.Context, key string, apply func(context.Context) error, load func(context.Context) ([]byte, error)) error {
	ctx, cancel := context.WithTimeout(ctx, writeTimeout)
	defer cancel()
	token := security.NewToken("")
	beginErr := s.cache.BeginWrite(ctx, key, token, hold)
	if err := apply(ctx); err != nil {
		// These mean nothing was written. After any other error, such as a
		// timeout, the write may still be applied, so leave caching blocked
		// until the fence expires.
		if errors.Is(err, domain.ErrNotFound) || errors.Is(err, domain.ErrConflict) || errors.Is(err, store.ErrStale) {
			_ = s.cache.EndWrite(ctx, key, token, nil, s.opt.TTL, hold)
		} else if beginErr != nil {
			s.clearLater(key, beginErr)
		}
		return err
	}
	var sealed []byte
	if s.opt.Mode == WriteThrough && load != nil && beginErr == nil {
		// Read the record back, so the copy is exactly what was stored.
		loaded := s.now()
		if raw, err := load(ctx); err == nil {
			sealed = s.sealer.Seal(key, raw, loaded, loaded.Add(s.opt.TTL))
		}
	}
	if endErr := s.cache.EndWrite(ctx, key, token, sealed, s.opt.TTL, hold); beginErr != nil && endErr != nil {
		s.clearLater(key, endErr)
	}
	return nil
}

func (s *Store) CreateTenant(ctx context.Context, t *domain.Tenant) error {
	return s.write(ctx, s.tenantKey(t.ID),
		func(ctx context.Context) error { return s.Store.CreateTenant(ctx, t) },
		func(ctx context.Context) ([]byte, error) { return s.loadTenant(ctx, t.ID) })
}

func (s *Store) UpdateTenant(ctx context.Context, t *domain.Tenant, expect time.Time) error {
	return s.write(ctx, s.tenantKey(t.ID),
		func(ctx context.Context) error { return s.Store.UpdateTenant(ctx, t, expect) },
		func(ctx context.Context) ([]byte, error) { return s.loadTenant(ctx, t.ID) })
}

func (s *Store) SetTenantSSOApplication(ctx context.Context, tenantID, applicationID string, at time.Time) error {
	return s.write(ctx, s.tenantKey(tenantID),
		func(ctx context.Context) error {
			return s.Store.SetTenantSSOApplication(ctx, tenantID, applicationID, at)
		},
		func(ctx context.Context) ([]byte, error) { return s.loadTenant(ctx, tenantID) })
}

func (s *Store) CreateApplication(ctx context.Context, a *domain.Application) error {
	return s.write(ctx, s.appKey(a.ClientID),
		func(ctx context.Context) error { return s.Store.CreateApplication(ctx, a) },
		func(ctx context.Context) ([]byte, error) { return s.loadApp(ctx, a.ClientID) })
}

// UpdateApplication relies on a client ID never changing.
func (s *Store) UpdateApplication(ctx context.Context, a *domain.Application, expect time.Time) error {
	return s.write(ctx, s.appKey(a.ClientID),
		func(ctx context.Context) error { return s.Store.UpdateApplication(ctx, a, expect) },
		func(ctx context.Context) ([]byte, error) { return s.loadApp(ctx, a.ClientID) })
}

func (s *Store) SetApplicationSSO(ctx context.Context, tenantID, id string, enabled bool, at time.Time) error {
	a, err := s.Store.GetApplication(ctx, tenantID, id)
	if err != nil {
		return err
	}
	return s.write(ctx, s.appKey(a.ClientID),
		func(ctx context.Context) error { return s.Store.SetApplicationSSO(ctx, tenantID, id, enabled, at) },
		func(ctx context.Context) ([]byte, error) { return s.loadApp(ctx, a.ClientID) })
}

func (s *Store) DeleteApplication(ctx context.Context, tenantID, id string) error {
	a, err := s.Store.GetApplication(ctx, tenantID, id)
	if err != nil {
		return err
	}
	return s.write(ctx, s.appKey(a.ClientID),
		func(ctx context.Context) error { return s.Store.DeleteApplication(ctx, tenantID, id) }, nil)
}
