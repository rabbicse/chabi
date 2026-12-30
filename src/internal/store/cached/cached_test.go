package cached_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/cache"
	"github.com/rabbicse/chabi/src/internal/cache/cachetest"
	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service/ssotest"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/cached"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/store/storetest"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

const secret = "a-test-secret-of-at-least-32-chars"

// countingStore counts main database lookups, and can block or fail them.
type countingStore struct {
	store.Store
	lookups atomic.Int64
	// onLookup runs after the record has been read, before it is returned.
	onLookup atomic.Pointer[func()]
	failNext atomic.Pointer[error] // returned by the next update after it is applied
}

func (c *countingStore) GetApplicationByClientID(ctx context.Context, id string) (*domain.Application, error) {
	c.lookups.Add(1)
	a, err := c.Store.GetApplicationByClientID(ctx, id)
	if f := c.onLookup.Load(); f != nil {
		(*f)()
	}
	if ctx.Err() != nil { // as a real database does
		return nil, ctx.Err()
	}
	return a, err
}

func (c *countingStore) GetTenant(ctx context.Context, id string) (*domain.Tenant, error) {
	c.lookups.Add(1)
	return c.Store.GetTenant(ctx, id)
}

func (c *countingStore) UpdateApplication(ctx context.Context, a *domain.Application, expect time.Time) error {
	err := c.Store.UpdateApplication(ctx, a, expect)
	if e := c.failNext.Swap(nil); e != nil {
		return *e
	}
	return err
}

// flaky is a Backend that can be switched off.
type flaky struct {
	*cachetest.Memory
	down atomic.Bool
}

var errDown = errors.New("connection refused")

func (f *flaky) Read(ctx context.Context, key string) ([]byte, string, error) {
	if f.down.Load() {
		return nil, "", errDown
	}
	return f.Memory.Read(ctx, key)
}

func (f *flaky) Fill(ctx context.Context, key, fence string, v []byte, ttl time.Duration) error {
	if f.down.Load() {
		return errDown
	}
	return f.Memory.Fill(ctx, key, fence, v, ttl)
}

func (f *flaky) BeginWrite(ctx context.Context, key, token string, hold time.Duration) error {
	if f.down.Load() {
		return errDown
	}
	return f.Memory.BeginWrite(ctx, key, token, hold)
}

func (f *flaky) EndWrite(ctx context.Context, key, token string, v []byte, ttl, hold time.Duration) error {
	if f.down.Load() {
		return errDown
	}
	return f.Memory.EndWrite(ctx, key, token, v, ttl, hold)
}

type env struct {
	t      *testing.T
	db     *countingStore
	redis  *flaky
	sealer *cache.Sealer
	clock  *testutil.Clock
	tenant *domain.Tenant
	app    *domain.Application
}

var modes = []cached.Mode{cached.Aside, cached.WriteThrough}

func newEnv(t *testing.T) *env {
	t.Helper()
	sealer, err := cache.NewSealer(secret)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	e := &env{t: t, db: &countingStore{Store: memory.New()}, redis: &flaky{Memory: cachetest.NewMemory()}, sealer: sealer, clock: testutil.NewClock(),
		// Every field that was added later is set, so that the lookups that
		// compare a cached copy with these show the field survives the cache.
		tenant: &domain.Tenant{ID: "ten_1", Slug: "acme", Name: "Acme", Status: domain.StatusActive, CreatedAt: now, UpdatedAt: now,
			MFARememberDays: 30, MFARequired: domain.MFARequiredAdmins, PasswordMinLength: 12, MaxFailedLogins: 3, LockoutSeconds: 1800, SignUp: domain.SignUpInvited},
		app: &domain.Application{ID: "app_1", TenantID: "ten_1", Name: "Web", Type: domain.AppConfidential, ClientID: "client-1",
			ClientSecretHash: "hash-1", RedirectURIs: []string{"https://app.example/cb"}, AllowedOrigins: []string{},
			WebAuthnRPID: "app.example", WebAuthnOrigins: []string{"https://app.example"}, TrackDevices: true, TokenFields: []string{"field-2", "field-1"},
			AccessTokenTTL: 900, RefreshTokenTTL: 3600, Status: domain.StatusActive, CreatedAt: now, UpdatedAt: now}}
	if err := e.db.CreateTenant(t.Context(), e.tenant); err != nil {
		t.Fatal(err)
	}
	if err := e.db.CreateApplication(t.Context(), e.app); err != nil {
		t.Fatal(err)
	}
	return e
}

// instance is one Chabi server sharing the database and the cache.
func (e *env) instance(mode cached.Mode) *cached.Store {
	g := cache.NewGuard(e.redis, testutil.Logger())
	g.SetClock(e.clock.Now)
	s := cached.New(e.db, g, e.sealer, cached.Options{Mode: mode, TTL: 30 * time.Second}, testutil.Logger())
	s.SetClock(e.clock.Now)
	e.t.Cleanup(s.Stop)
	return s
}

func (e *env) lookup(t *testing.T, s *cached.Store) *domain.Application {
	t.Helper()
	a, err := s.Lookup().GetApplicationByClientID(t.Context(), "client-1")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (e *env) disabled() *domain.Application {
	a := *e.app
	a.Status = domain.StatusDisabled
	a.ClientSecretHash = "hash-2"
	return &a
}

func eachMode(t *testing.T, fn func(t *testing.T, mode cached.Mode)) {
	for _, m := range modes {
		t.Run(string(m), func(t *testing.T) { fn(t, m) })
	}
}

func TestStoreConformance(t *testing.T) {
	eachMode(t, func(t *testing.T, mode cached.Mode) {
		storetest.Run(t, func(t *testing.T) store.Store {
			e := newEnv(t)
			return cached.New(memory.New(), cache.NewGuard(e.redis, testutil.Logger()), e.sealer, cached.Options{Mode: mode, TTL: 30 * time.Second}, testutil.Logger())
		})
	})
}

// TestSSORulesThroughTheCache runs the single sign-on suite of the service
// (internal/service/ssotest) on the cache wrapper, in both modes. Single
// sign-on is not ready to use and has not been independently reviewed.
func TestSSORulesThroughTheCache(t *testing.T) {
	eachMode(t, func(t *testing.T, mode cached.Mode) {
		ssotest.Run(t, func(t *testing.T) store.Store {
			e := newEnv(t)
			return cached.New(memory.New(), cache.NewGuard(e.redis, testutil.Logger()), e.sealer, cached.Options{Mode: mode, TTL: 30 * time.Second}, testutil.Logger())
		})
	})
}

func TestLookupsAreSharedBetweenInstances(t *testing.T) {
	e := newEnv(t)
	a, b := e.instance(cached.Aside), e.instance(cached.Aside)
	for _, s := range []*cached.Store{a, b, a, b} {
		if got := e.lookup(t, s); !reflect.DeepEqual(got, e.app) {
			t.Fatalf("got %+v\nwant %+v", got, e.app)
		}
		ten, err := s.Lookup().GetTenant(t.Context(), "ten_1")
		if err != nil || !reflect.DeepEqual(ten, e.tenant) {
			t.Fatalf("got %+v, %v\nwant %+v", ten, err, e.tenant)
		}
	}
	if n := e.db.lookups.Load(); n != 2 {
		t.Errorf("the main database was read %d times, want once per record", n)
	}
}

// Management code changes the record it reads and writes it back, so it must
// never be given a cached copy.
func TestStoreReadsAlwaysUseTheMainDatabase(t *testing.T) {
	e := newEnv(t)
	s := e.instance(cached.Aside)
	e.lookup(t, s)
	if _, err := s.Lookup().GetTenant(t.Context(), "ten_1"); err != nil {
		t.Fatal(err)
	}
	// Change the database without clearing the cache.
	ten := *e.tenant
	ten.Status = domain.StatusSuspended
	if err := e.db.Store.UpdateTenant(t.Context(), &ten, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := e.db.Store.UpdateApplication(t.Context(), e.disabled(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetTenant(t.Context(), "ten_1"); err != nil || got.Status != domain.StatusSuspended {
		t.Errorf("GetTenant returned a cached copy: %+v, %v", got, err)
	}
	if got, err := s.GetApplicationByClientID(t.Context(), "client-1"); err != nil || got.Status != domain.StatusDisabled {
		t.Errorf("GetApplicationByClientID returned a cached copy: %+v, %v", got, err)
	}
}

// An application's roles are its authority, so they are always read from the
// main database and are no part of the cached record.
func TestApplicationRolesAreNeverCached(t *testing.T) {
	eachMode(t, func(t *testing.T, mode cached.Mode) {
		e := newEnv(t)
		a, b := e.instance(mode), e.instance(mode)
		now := e.app.CreatedAt
		role := &domain.Role{ID: "rol_1", TenantID: "ten_1", Name: "ledger-writer", CreatedAt: now, UpdatedAt: now}
		if err := e.db.CreatePermission(t.Context(), &domain.Permission{ID: "perm_1", TenantID: "ten_1", Name: "ledger:write", CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
		if err := e.db.CreateRole(t.Context(), role); err != nil {
			t.Fatal(err)
		}
		if err := e.db.SetRolePermissions(t.Context(), "ten_1", "rol_1", []string{"ledger:write"}, now, time.Time{}); err != nil {
			t.Fatal(err)
		}
		// held is what b, which makes none of the changes, sees.
		held := func() []string {
			t.Helper()
			roles, err := b.ListApplicationRoles(t.Context(), "ten_1", "app_1")
			if err != nil {
				t.Fatal(err)
			}
			names := []string{}
			for _, r := range roles {
				names = append(names, r.Name)
			}
			return names
		}
		want := func(when string, names ...string) {
			t.Helper()
			if got := held(); !slices.Equal(got, names) {
				t.Fatalf("%s the other instance sees the roles %q, want %q", when, got, names)
			}
		}
		assign := func() {
			t.Helper()
			if err := a.AssignApplicationRole(t.Context(), "ten_1", "app_1", "rol_1", now); err != nil {
				t.Fatal(err)
			}
		}
		e.lookup(t, a)
		e.lookup(t, b)
		want("before any change")

		assign()
		want("after an assignment", "ledger-writer")
		if err := a.UnassignApplicationRole(t.Context(), "ten_1", "app_1", "rol_1"); err != nil {
			t.Fatal(err)
		}
		want("after a removal")

		e.redis.down.Store(true)
		want("with the cache down")
		assign()
		want("after an assignment with the cache down", "ledger-writer")
		e.redis.down.Store(false)

		record, err := json.Marshal(e.lookup(t, b))
		if err != nil {
			t.Fatal(err)
		}
		var members map[string]any
		if err := json.Unmarshal(record, &members); err != nil {
			t.Fatal(err)
		}
		for name := range members {
			for _, authority := range []string{"roles", "permissions", "scope"} {
				if strings.EqualFold(name, authority) {
					t.Errorf("the cached application has a member %q", name)
				}
			}
		}
	})
}

func TestWritesAreSeenByEveryInstanceAtOnce(t *testing.T) {
	eachMode(t, func(t *testing.T, mode cached.Mode) {
		e := newEnv(t)
		a, b := e.instance(mode), e.instance(mode)
		e.lookup(t, a)
		if _, err := a.Lookup().GetTenant(t.Context(), "ten_1"); err != nil {
			t.Fatal(err)
		}
		if err := b.UpdateApplication(t.Context(), e.disabled(), time.Time{}); err != nil {
			t.Fatal(err)
		}
		before := e.db.lookups.Load()
		if got := e.lookup(t, a); got.Status != domain.StatusDisabled || got.ClientSecretHash != "hash-2" {
			t.Fatalf("a disabled application with a new secret still looks like %+v", got)
		}
		if reads, want := e.db.lookups.Load()-before, map[cached.Mode]int64{cached.Aside: 1, cached.WriteThrough: 0}[mode]; reads != want {
			t.Errorf("the next lookup read the main database %d times, want %d", reads, want)
		}

		ten := *e.tenant
		ten.Status = domain.StatusSuspended
		if err := b.UpdateTenant(t.Context(), &ten, time.Time{}); err != nil {
			t.Fatal(err)
		}
		if got, err := a.Lookup().GetTenant(t.Context(), "ten_1"); err != nil || got.Status != domain.StatusSuspended {
			t.Fatalf("a suspended tenant still looks like %+v, %v", got, err)
		}
		if err := b.DeleteApplication(t.Context(), "ten_1", "app_1"); err != nil {
			t.Fatal(err)
		}
		if _, err := a.Lookup().GetApplicationByClientID(t.Context(), "client-1"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("a deleted application can still be used: %v", err)
		}
	})
}

func TestWriteThroughCachesNewRecords(t *testing.T) {
	e := newEnv(t)
	s := e.instance(cached.WriteThrough)
	app := *e.app
	app.ID, app.ClientID, app.Name = "app_2", "client-2", "Second"
	if err := s.CreateApplication(t.Context(), &app); err != nil {
		t.Fatal(err)
	}
	before := e.db.lookups.Load()
	if got, err := s.Lookup().GetApplicationByClientID(t.Context(), "client-2"); err != nil || got.ID != "app_2" {
		t.Fatalf("%+v, %v", got, err)
	}
	if n := e.db.lookups.Load() - before; n != 0 {
		t.Errorf("a new application was read from the main database %d times", n)
	}
}

// A lookup that read the old record before a write must not cache it after.
func TestSlowLookupCannotBringBackAnOldRecord(t *testing.T) {
	eachMode(t, func(t *testing.T, mode cached.Mode) {
		e := newEnv(t)
		a, b := e.instance(mode), e.instance(mode)
		var changed atomic.Bool
		hook := func() {
			if changed.CompareAndSwap(false, true) { // write-through also reads the record back
				if err := b.UpdateApplication(context.Background(), e.disabled(), time.Time{}); err != nil {
					t.Error(err)
				}
			}
		}
		e.db.onLookup.Store(&hook)
		e.lookup(t, a) // reads the old record, then b changes it
		e.db.onLookup.Store(nil)
		if got := e.lookup(t, a); got.Status != domain.StatusDisabled {
			t.Fatal("the old record was cached after the write had finished")
		}
	})
}

// A request that arrives after a write has finished must not share a load
// that started before it.
func TestSharedLoadsNeverPredateTheRequest(t *testing.T) {
	e := newEnv(t)
	s := e.instance(cached.Aside)
	e.redis.down.Store(true)
	loaded, release := make(chan struct{}), make(chan struct{})
	var first atomic.Bool
	hook := func() {
		if first.CompareAndSwap(false, true) {
			close(loaded)
			<-release
		}
	}
	e.db.onLookup.Store(&hook)
	firstDone := make(chan struct{})
	go func() {
		defer close(firstDone)
		_, _ = s.Lookup().GetApplicationByClientID(context.Background(), "client-1")
	}()
	<-loaded // it holds the old record
	if err := s.UpdateApplication(t.Context(), e.disabled(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	second := make(chan *domain.Application, 1)
	go func() {
		a, _ := s.Lookup().GetApplicationByClientID(context.Background(), "client-1")
		second <- a
	}()
	time.Sleep(50 * time.Millisecond) // let it arrive while the first load is running
	close(release)
	<-firstDone
	if a := <-second; a == nil || a.Status != domain.StatusDisabled {
		t.Fatalf("a lookup made after the write returned %+v", a)
	}
}

func TestOutageLimitsLoadAndEachCallerGetsACopy(t *testing.T) {
	e := newEnv(t)
	s := e.instance(cached.Aside)
	e.redis.down.Store(true)
	var running, most atomic.Int64
	hook := func() {
		n := running.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		time.Sleep(20 * time.Millisecond)
		running.Add(-1)
	}
	e.db.onLookup.Store(&hook)
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, err := s.Lookup().GetApplicationByClientID(context.Background(), "client-1")
			if err != nil {
				t.Error(err)
				return
			}
			a.RedirectURIs[0] = "changed" // would be a data race if it were shared
		}()
	}
	wg.Wait()
	if most.Load() != 1 {
		t.Errorf("%d loads of one record ran at the same time, want 1", most.Load())
	}
	if n := e.db.lookups.Load(); n > 10 {
		t.Errorf("50 simultaneous lookups caused %d loads", n)
	}
}

func TestCancelledCallerDoesNotFailOthers(t *testing.T) {
	e := newEnv(t)
	s := e.instance(cached.Aside)
	started, release := make(chan struct{}, 10), make(chan struct{})
	hook := func() { started <- struct{}{}; <-release }
	e.db.onLookup.Store(&hook)
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { _, err := s.Lookup().GetApplicationByClientID(ctx, "client-1"); first <- err }()
	<-started
	second := make(chan error, 1)
	go func() {
		_, err := s.Lookup().GetApplicationByClientID(context.Background(), "client-1")
		second <- err
	}()
	time.Sleep(50 * time.Millisecond) // let it start waiting
	cancel()
	select {
	case err := <-first:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("cancelled caller got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled caller kept waiting")
	}
	close(release)
	if err := <-second; err != nil {
		t.Errorf("another caller failed: %v", err)
	}
}

func TestOutageUsesTheMainDatabase(t *testing.T) {
	eachMode(t, func(t *testing.T, mode cached.Mode) {
		e := newEnv(t)
		s := e.instance(mode)
		e.redis.down.Store(true)
		e.lookup(t, s)
		if err := s.UpdateApplication(t.Context(), e.disabled(), time.Time{}); err != nil {
			t.Fatalf("a write failed because the cache was down: %v", err)
		}
		if got := e.lookup(t, s); got.Status != domain.StatusDisabled {
			t.Fatal("the outage hid a write")
		}
	})
}

// If the write could not clear the cached copy, its own expiry still limits
// how long it is used, even if the server never removes it.
func TestUnclearedCopyStopsBeingUsedAfterTheTTL(t *testing.T) {
	e := newEnv(t)
	s := e.instance(cached.Aside)
	e.lookup(t, s)
	e.redis.down.Store(true)
	if err := s.UpdateApplication(t.Context(), e.disabled(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	e.redis.down.Store(false)
	e.clock.Advance(30 * time.Second) // the in-memory server keeps its own time
	if got := e.lookup(t, s); got.Status != domain.StatusDisabled {
		t.Fatal("an expired copy was used")
	}
}

// The same must happen if the write itself timed out but was applied.
func TestUncertainWriteDuringAnOutageIsCleared(t *testing.T) {
	e := newEnv(t)
	a, idle := e.instance(cached.Aside), e.instance(cached.Aside)
	e.lookup(t, idle)
	e.redis.down.Store(true)
	err := error(context.DeadlineExceeded)
	e.db.failNext.Store(&err)
	if got := a.UpdateApplication(t.Context(), e.disabled(), time.Time{}); !errors.Is(got, context.DeadlineExceeded) {
		t.Fatalf("got %v", got)
	}
	e.redis.down.Store(false)
	for end := time.Now().Add(5 * time.Second); e.lookup(t, idle).Status != domain.StatusDisabled; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the old copy was never cleared")
		}
	}
}

// After a timeout the write may still be applied later, so nothing may be
// cached until it can no longer happen.
func TestUncertainWriteStopsCaching(t *testing.T) {
	eachMode(t, func(t *testing.T, mode cached.Mode) {
		e := newEnv(t)
		s := e.instance(mode)
		e.lookup(t, s)
		err := error(context.DeadlineExceeded)
		e.db.failNext.Store(&err)
		if got := s.UpdateApplication(t.Context(), e.disabled(), time.Time{}); !errors.Is(got, context.DeadlineExceeded) {
			t.Fatalf("got %v", got)
		}
		before := e.db.lookups.Load()
		for range 3 {
			if got := e.lookup(t, s); got.Status != domain.StatusDisabled {
				t.Fatal("the write was applied but the old record is still used")
			}
		}
		if n := e.db.lookups.Load() - before; n != 3 {
			t.Errorf("%d of 3 lookups used the main database", n)
		}
	})
}

// A conditional write refused as stale wrote nothing, so it must not keep the
// record out of the cache until the fence expires.
func TestStaleWriteKeepsCaching(t *testing.T) {
	eachMode(t, func(t *testing.T, mode cached.Mode) {
		e := newEnv(t)
		s := e.instance(mode)
		e.lookup(t, s)
		stale := e.app.UpdatedAt.Add(-time.Second)
		if got := s.UpdateApplication(t.Context(), e.disabled(), stale); !errors.Is(got, store.ErrStale) {
			t.Fatalf("got %v, want ErrStale", got)
		}
		before := e.db.lookups.Load()
		for range 3 {
			if got := e.lookup(t, s); got.Status != domain.StatusActive {
				t.Fatal("a refused write changed the record")
			}
		}
		if n := e.db.lookups.Load() - before; n != 1 {
			t.Errorf("%d of 3 lookups used the main database, want 1 (then the cache)", n)
		}
	})
}

func TestForgedAndMovedEntriesAreIgnored(t *testing.T) {
	e := newEnv(t)
	s := e.instance(cached.Aside)
	key := e.sealer.Key(cached.ApplicationKind, "client-1")
	other := cache.Backend(e.redis)
	forger, err := cache.NewSealer("another-secret-of-at-least-32-chars")
	if err != nil {
		t.Fatal(err)
	}
	forged := []byte(`{"ClientID":"client-1","Status":"active"}`)
	for name, v := range map[string][]byte{
		"plain":          forged,
		"another secret": forger.Seal(key, forged, e.clock.Now(), e.clock.Now().Add(time.Hour)),
		"another key":    e.sealer.Seal(e.sealer.Key(cached.ApplicationKind, "client-2"), forged, e.clock.Now(), e.clock.Now().Add(time.Hour)),
		"not a record":   e.sealer.Seal(key, []byte("not json"), e.clock.Now(), e.clock.Now().Add(time.Hour)),
		"wrong type":     e.sealer.Seal(key, []byte(`{"status":5}`), e.clock.Now(), e.clock.Now().Add(time.Hour)),
	} {
		_, fence, _ := other.Read(t.Context(), key)
		if err := other.Fill(t.Context(), key, fence, v, time.Hour); err != nil {
			t.Fatal(err)
		}
		if got := e.lookup(t, s); !reflect.DeepEqual(got, e.app) {
			t.Errorf("%s: used %+v", name, got)
		}
	}
}

func TestUnknownRecordsAreNotCached(t *testing.T) {
	e := newEnv(t)
	a, b := e.instance(cached.Aside), e.instance(cached.Aside)
	if _, err := a.Lookup().GetApplicationByClientID(t.Context(), "client-2"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatal(err)
	}
	app := *e.app
	app.ID, app.ClientID, app.Name = "app_2", "client-2", "Second"
	if err := e.db.CreateApplication(t.Context(), &app); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Lookup().GetApplicationByClientID(t.Context(), "client-2"); err != nil {
		t.Fatalf("a new application was hidden by an earlier failed lookup: %v", err)
	}
}

// Loads run outside the HTTP server's panic recovery.
func TestPanicInALoadIsAnError(t *testing.T) {
	e := newEnv(t)
	s := e.instance(cached.Aside)
	hook := func() { panic("driver bug") }
	e.db.onLookup.Store(&hook)
	if _, err := s.Lookup().GetApplicationByClientID(t.Context(), "client-1"); err == nil {
		t.Fatal("a panic returned no error")
	}
	e.db.onLookup.Store(nil)
	e.lookup(t, s) // the key must not stay blocked
}

// During a rolling upgrade both versions share the cache. If a record's
// fields change, change its kind too, so that neither version reads the
// other's copies: a missing field would look empty.
func TestRecordKindsChangeWithTheirFields(t *testing.T) {
	for _, c := range []struct {
		kind, wantKind string
		record         any
		fields         string
	}{
		{cached.ApplicationKind, "application:6", domain.Application{}, "ID string, TenantID string, Name string, Type string, ClientID string, " +
			"ClientSecretHash string, RedirectURIs []string, AllowedOrigins []string, AccessTokenTTL int64, RefreshTokenTTL int64, " +
			"Status string, CreatedAt time.Time, UpdatedAt time.Time, SSOEnabled bool, WebAuthnRPID string, WebAuthnOrigins []string, " +
			"TrackDevices bool, RequireDPoP bool, TokenFields []string"},
		{cached.TenantKind, "tenant:5", domain.Tenant{}, "ID string, Slug string, Name string, Status string, CreatedAt time.Time, UpdatedAt time.Time, " +
			"SSOApplicationID string, MFARememberDays int, MFARequired string, PasswordMinLength int, MaxFailedLogins int, LockoutSeconds int, SignUp string"},
	} {
		var fields []string
		for _, f := range reflect.VisibleFields(reflect.TypeOf(c.record)) {
			fields = append(fields, f.Name+" "+f.Type.String())
		}
		if got := strings.Join(fields, ", "); got != c.fields || c.kind != c.wantKind {
			t.Errorf("%s has the fields %q; if they changed, change its kind, then update this test", c.kind, got)
		}
	}
}

// The domain type leaves the token fields out of its JSON, so a cached copy
// could lose them, and with them what the application's tokens carry.
func TestCachedApplicationKeepsTokenFields(t *testing.T) {
	check := func(t *testing.T, e *env, l store.Lookup) {
		t.Helper()
		for round, reads := range []int64{1, 0} { // from the main database, then from the cache
			before := e.db.lookups.Load()
			got, err := l.GetApplicationByClientID(t.Context(), "client-1")
			if err != nil {
				t.Fatal(err)
			}
			if n := e.db.lookups.Load() - before; n != reads {
				t.Errorf("read %d used the main database %d times, want %d", round+1, n, reads)
			}
			if !slices.Equal(got.TokenFields, []string{"field-2", "field-1"}) {
				t.Errorf("read %d: TokenFields = %q, want [field-2 field-1]", round+1, got.TokenFields)
			}
		}
	}
	eachMode(t, func(t *testing.T, mode cached.Mode) {
		e := newEnv(t)
		check(t, e, e.instance(mode).Lookup())
	})
	t.Run("memory", func(t *testing.T) {
		e := newEnv(t)
		check(t, e, e.local(e.db, 0).Lookup())
	})
}

// A copy that the previous version cached has no sign_up, so this version must
// not use it: the setting would look empty, which reads as open.
func TestTenantCopiesOfTheOldKindAreNotUsed(t *testing.T) {
	e := newEnv(t)
	s := e.instance(cached.Aside)
	tn, err := e.db.GetTenant(t.Context(), "ten_1")
	if err != nil {
		t.Fatal(err)
	}
	next := *tn
	next.SignUp = domain.SignUpInvited
	if err := e.db.UpdateTenant(t.Context(), &next, time.Time{}); err != nil {
		t.Fatal(err)
	}
	key := e.sealer.Key("tenant:4", "ten_1")
	other := cache.Backend(e.redis)
	_, fence, err := other.Read(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	old := []byte(`{"id":"ten_1","slug":"acme","name":"Old copy","status":"active","mfa_required":"off"}`)
	if err := other.Fill(t.Context(), key, fence, e.sealer.Seal(key, old, e.clock.Now(), e.clock.Now().Add(time.Hour)), time.Hour); err != nil {
		t.Fatal(err)
	}
	for range 2 { // from the main database, then from the cache
		got, err := s.Lookup().GetTenant(t.Context(), "ten_1")
		if err != nil {
			t.Fatal(err)
		}
		if got.SignUp != domain.SignUpInvited || got.Name == "Old copy" {
			t.Fatalf("got %+v, want the stored tenant with sign_up invited", got)
		}
	}
}

// Cached copies must include the settings, and changing one must clear or
// replace the copy that every instance uses.
func TestSSOSettingsAreCachedCorrectly(t *testing.T) {
	eachMode(t, func(t *testing.T, mode cached.Mode) {
		e := newEnv(t)
		a, b := e.instance(mode), e.instance(mode)
		check := func(appID string, enabled bool) {
			t.Helper()
			// The first round can fill the cache. The second must read from it.
			for round := range 2 {
				before := e.db.lookups.Load()
				for _, s := range []*cached.Store{b, a} {
					ten, err := s.Lookup().GetTenant(t.Context(), "ten_1")
					if err != nil {
						t.Fatal(err)
					}
					if got := e.lookup(t, s); got.SSOEnabled != enabled || ten.SSOApplicationID != appID {
						t.Fatalf("round %d: got %v and %q, want %v and %q", round, got.SSOEnabled, ten.SSOApplicationID, enabled, appID)
					}
				}
				if n := e.db.lookups.Load() - before; round == 1 && n != 0 {
					t.Fatalf("the main database was read %d times, want only the cache", n)
				}
			}
		}
		check("", false)
		for _, on := range []bool{true, false} {
			appID := ""
			if on {
				appID = "app_1"
			}
			if err := a.SetTenantSSOApplication(t.Context(), "ten_1", appID, e.clock.Now()); err != nil {
				t.Fatal(err)
			}
			if err := a.SetApplicationSSO(t.Context(), "ten_1", "app_1", on, e.clock.Now()); err != nil {
				t.Fatal(err)
			}
			check(appID, on)
		}
	})
}

// An application disabled during an outage must not start working again when
// the cache comes back with a copy from before it.
func TestOutageDoesNotUndoAChange(t *testing.T) {
	eachMode(t, func(t *testing.T, mode cached.Mode) {
		e := newEnv(t)
		a, b := e.instance(mode), e.instance(mode)
		e.lookup(t, a)
		e.redis.down.Store(true)
		for range 2 * cache.FailureLimit {
			e.lookup(t, b)
		}
		// Write around the cache, so nothing will ever clear the old copy.
		if err := e.db.UpdateApplication(t.Context(), e.disabled(), time.Time{}); err != nil {
			t.Fatal(err)
		}
		e.clock.Advance(cache.Pause)
		e.redis.down.Store(false)
		for range 3 {
			if got := e.lookup(t, b); got.Status != domain.StatusDisabled {
				t.Fatal("a copy from before the outage was used after it")
			}
		}
		// Copies made after the outage are used as usual.
		e.clock.Advance(time.Second)
		e.redis.down.Store(false)
		_ = e.redis.Memory.BeginWrite(t.Context(), e.sealer.Key(cached.ApplicationKind, "client-1"), "t", time.Millisecond)
		time.Sleep(5 * time.Millisecond)
		e.lookup(t, b)
		before := e.db.lookups.Load()
		e.lookup(t, b)
		if n := e.db.lookups.Load() - before; n != 0 {
			t.Error("the cache was not used again after the outage")
		}
	})
}

// A server that made no calls during the outage does not know about it, so the
// one that could not clear the old copy must keep trying.
func TestFailedClearIsRetried(t *testing.T) {
	eachMode(t, func(t *testing.T, mode cached.Mode) {
		e := newEnv(t)
		a, idle := e.instance(mode), e.instance(mode)
		e.lookup(t, idle)
		e.redis.down.Store(true)
		if err := a.UpdateApplication(t.Context(), e.disabled(), time.Time{}); err != nil {
			t.Fatal(err)
		}
		e.redis.down.Store(false)
		// The clock does not move, so this cannot be because the copy expired.
		for end := time.Now().Add(5 * time.Second); e.lookup(t, idle).Status != domain.StatusDisabled; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("the old copy was never cleared")
			}
		}
	})
}
