package cached_test

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service/ssotest"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/cached"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/store/storetest"
)

const memoryTTL = 10 * time.Second

// local is one Chabi server with its own memory cache, sharing the database.
func (e *env) local(db store.Store, max int) *cached.Memory {
	m := cached.NewMemory(db, cached.MemoryOptions{TTL: memoryTTL, MaxEntries: max})
	m.SetClock(e.clock.Now)
	return m
}

func appBy(t *testing.T, s *cached.Memory, clientID string) *domain.Application {
	t.Helper()
	a, err := s.Lookup().GetApplicationByClientID(t.Context(), clientID)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func tenantBy(t *testing.T, s *cached.Memory, id string) *domain.Tenant {
	t.Helper()
	ten, err := s.Lookup().GetTenant(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return ten
}

func openMemory(*testing.T) store.Store {
	return cached.NewMemory(memory.New(), cached.MemoryOptions{TTL: memoryTTL})
}

func TestMemoryStoreConformance(t *testing.T) { storetest.Run(t, openMemory) }

// Single sign-on is not ready to use and has not been independently reviewed.
func TestSSORulesThroughTheMemoryCache(t *testing.T) { ssotest.Run(t, openMemory) }

func TestMemoryLookupsReadTheDatabaseOnce(t *testing.T) {
	e := newEnv(t)
	s := e.local(e.db, 0)
	for range 3 {
		// The secret's hash is not in the domain type's JSON, so this also
		// shows that it survives.
		if got := appBy(t, s, "client-1"); !reflect.DeepEqual(got, e.app) {
			t.Fatalf("got %+v\nwant %+v", got, e.app)
		}
		if got := tenantBy(t, s, "ten_1"); !reflect.DeepEqual(got, e.tenant) {
			t.Fatalf("got %+v\nwant %+v", got, e.tenant)
		}
	}
	if n := e.db.lookups.Load(); n != 2 {
		t.Errorf("the database was read %d times, want once per record", n)
	}
}

func TestMemoryStoreReadsAlwaysUseTheDatabase(t *testing.T) {
	e := newEnv(t)
	s := e.local(e.db, 0)
	appBy(t, s, "client-1")
	before := e.db.lookups.Load()
	for range 2 {
		if _, err := s.GetApplicationByClientID(t.Context(), "client-1"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetTenant(t.Context(), "ten_1"); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.db.lookups.Load() - before; n != 4 {
		t.Errorf("the database was read %d times, want 4", n)
	}
}

// Another instance's change is seen when the copy expires, not before.
func TestMemoryCopiesExpire(t *testing.T) {
	e := newEnv(t)
	a, b := e.local(e.db, 0), e.local(e.db, 0)
	appBy(t, a, "client-1")
	tenantBy(t, a, "ten_1")
	ten := *e.tenant
	ten.Status = domain.StatusSuspended
	if err := b.UpdateTenant(t.Context(), &ten, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := b.UpdateApplication(t.Context(), e.disabled(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(memoryTTL - time.Millisecond)
	if app, ten := appBy(t, a, "client-1"), tenantBy(t, a, "ten_1"); app.Status != domain.StatusActive || ten.Status != domain.StatusActive {
		t.Fatalf("before the expiry: %s and %s, want the old copies", app.Status, ten.Status)
	}
	e.clock.Advance(time.Millisecond)
	if app, ten := appBy(t, a, "client-1"), tenantBy(t, a, "ten_1"); app.Status != domain.StatusDisabled || app.ClientSecretHash != "hash-2" || ten.Status != domain.StatusSuspended {
		t.Fatalf("after the expiry: %+v and %+v", app, ten)
	}
}

func TestMemoryWritesRemoveTheCopy(t *testing.T) {
	e := newEnv(t)
	s := e.local(e.db, 0)
	// check looks up twice around each change, so that there is a copy to
	// remove before the next one.
	check := func(when, status, ssoApp string, sso bool) {
		t.Helper()
		for range 2 {
			app, ten := appBy(t, s, "client-1"), tenantBy(t, s, "ten_1")
			if app.Status != status || app.SSOEnabled != sso || ten.SSOApplicationID != ssoApp {
				t.Fatalf("%s: got %s, %v and %q", when, app.Status, app.SSOEnabled, ten.SSOApplicationID)
			}
		}
	}
	check("at the start", domain.StatusActive, "", false)

	if err := s.SetTenantSSOApplication(t.Context(), "ten_1", "app_1", e.clock.Now()); err != nil {
		t.Fatal(err)
	}
	check("after SetTenantSSOApplication", domain.StatusActive, "app_1", false)
	if err := s.SetApplicationSSO(t.Context(), "ten_1", "app_1", true, e.clock.Now()); err != nil {
		t.Fatal(err)
	}
	check("after SetApplicationSSO", domain.StatusActive, "app_1", true)
	if err := s.UpdateApplication(t.Context(), e.disabled(), time.Time{}); err != nil {
		t.Fatal(err)
	}
	check("after UpdateApplication", domain.StatusDisabled, "app_1", true)

	ten := *e.tenant
	ten.Status = domain.StatusSuspended
	if err := s.UpdateTenant(t.Context(), &ten, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if got := tenantBy(t, s, "ten_1"); got.Status != domain.StatusSuspended {
		t.Fatalf("after UpdateTenant: %+v", got)
	}

	if err := s.DeleteApplication(t.Context(), "ten_1", "app_1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Lookup().GetApplicationByClientID(t.Context(), "client-1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("after DeleteApplication: %v", err)
	}
}

// A write that reports an error may still have been applied.
func TestMemoryFailedWriteRemovesTheCopy(t *testing.T) {
	e := newEnv(t)
	s := e.local(e.db, 0)
	appBy(t, s, "client-1")
	lost := errors.New("connection lost")
	e.db.failNext.Store(&lost)
	if err := s.UpdateApplication(t.Context(), e.disabled(), time.Time{}); !errors.Is(err, lost) {
		t.Fatalf("got %v", err)
	}
	if got := appBy(t, s, "client-1"); got.Status != domain.StatusDisabled {
		t.Fatal("the old copy was kept after a write whose outcome is unknown")
	}
}

func TestMemoryErrorsAreNotCached(t *testing.T) {
	e := newEnv(t)
	a, b := e.local(e.db, 0), e.local(e.db, 0)
	if _, err := a.Lookup().GetApplicationByClientID(t.Context(), "client-2"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	if _, err := a.Lookup().GetTenant(t.Context(), "ten_2"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	app := *e.app
	app.ID, app.ClientID, app.Name = "app_2", "client-2", "Second"
	if err := b.CreateApplication(t.Context(), &app); err != nil {
		t.Fatal(err)
	}
	ten := *e.tenant
	ten.ID, ten.Slug = "ten_2", "second"
	if err := b.CreateTenant(t.Context(), &ten); err != nil {
		t.Fatal(err)
	}
	// No time has passed: a cached "not found" would still be in use.
	appBy(t, a, "client-2")
	tenantBy(t, a, "ten_2")

	down := &failingReads{Store: e.db}
	c := e.local(down, 0)
	down.err = errors.New("database down")
	if _, err := c.Lookup().GetApplicationByClientID(t.Context(), "client-1"); !errors.Is(err, down.err) {
		t.Fatalf("got %v", err)
	}
	down.err = nil
	appBy(t, c, "client-1")
}

// failingReads answers application lookups with err while it is set.
type failingReads struct {
	store.Store
	err error
}

func (f *failingReads) GetApplicationByClientID(ctx context.Context, id string) (*domain.Application, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.Store.GetApplicationByClientID(ctx, id)
}

// blockedWrites holds an update back until release is closed.
type blockedWrites struct {
	store.Store
	started, release chan struct{}
}

func (b blockedWrites) UpdateApplication(ctx context.Context, a *domain.Application, expect time.Time) error {
	close(b.started)
	<-b.release
	return b.Store.UpdateApplication(ctx, a, expect)
}

// A load that read the old record before a write must not cache it after.
func TestMemorySlowLookupCannotBringBackAnOldRecord(t *testing.T) {
	t.Run("the write finishes during the load", func(t *testing.T) {
		e := newEnv(t)
		s := e.local(e.db, 0)
		var changed atomic.Bool
		hook := func() {
			if changed.CompareAndSwap(false, true) {
				if err := s.UpdateApplication(context.Background(), e.disabled(), time.Time{}); err != nil {
					t.Error(err)
				}
			}
		}
		e.db.onLookup.Store(&hook)
		appBy(t, s, "client-1") // reads the old record, then it changes
		e.db.onLookup.Store(nil)
		if got := appBy(t, s, "client-1"); got.Status != domain.StatusDisabled {
			t.Fatal("the old record was cached after the write had finished")
		}
	})
	t.Run("the load finishes during the write", func(t *testing.T) {
		e := newEnv(t)
		db := blockedWrites{Store: e.db, started: make(chan struct{}), release: make(chan struct{})}
		s := e.local(db, 0)
		done := make(chan error, 1)
		go func() { done <- s.UpdateApplication(context.Background(), e.disabled(), time.Time{}) }()
		<-db.started
		appBy(t, s, "client-1") // the database still has the old record
		close(db.release)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if got := appBy(t, s, "client-1"); got.Status != domain.StatusDisabled {
			t.Fatal("a copy made while the write was running outlived it")
		}
	})
}

func TestMemoryCacheIsBounded(t *testing.T) {
	e := newEnv(t)
	for _, id := range []string{"2", "3", "4", "5"} {
		app := *e.app
		app.ID, app.ClientID, app.Name = "app_"+id, "client-"+id, "App "+id
		if err := e.db.CreateApplication(t.Context(), &app); err != nil {
			t.Fatal(err)
		}
	}
	s := e.local(e.db, 3)
	for _, id := range []string{"1", "2", "3", "4", "5"} {
		appBy(t, s, "client-"+id)
		tenantBy(t, s, "ten_1")
		if n := s.Len(); n > 3 {
			t.Fatalf("%d entries, want at most 3", n)
		}
	}
	// A full cache still takes a new record.
	appBy(t, s, "client-4")
	before := e.db.lookups.Load()
	appBy(t, s, "client-4")
	if n := e.db.lookups.Load() - before; n != 0 {
		t.Errorf("a record just looked up was read again")
	}
}

// addApp stores a copy of the test application whose redirect URI has the
// given length.
func (e *env) addApp(t *testing.T, id string, uriBytes int) {
	t.Helper()
	app := *e.app
	app.ID, app.ClientID, app.Name = "app_"+id, "client-"+id, "App "+id
	app.RedirectURIs = []string{"https://app.example/" + strings.Repeat("a", uriBytes)}
	if err := e.db.CreateApplication(t.Context(), &app); err != nil {
		t.Fatal(err)
	}
}

// reads counts the database reads that fn makes.
func (e *env) reads(fn func()) int64 {
	before := e.db.lookups.Load()
	fn()
	return e.db.lookups.Load() - before
}

func TestMemoryLargeRecordsAreNotKept(t *testing.T) {
	e := newEnv(t)
	e.addApp(t, "large", 64<<10)
	e.addApp(t, "fits", 60<<10)
	s := e.local(e.db, 0)
	n := e.reads(func() {
		for range 2 {
			if got := appBy(t, s, "client-large"); len(got.RedirectURIs[0]) < 64<<10 {
				t.Fatal("the large record was not returned whole")
			}
		}
	})
	if n != 2 || s.Len() != 0 {
		t.Errorf("a record over 64 KiB: %d reads and %d entries, want 2 and 0", n, s.Len())
	}
	if n := e.reads(func() { appBy(t, s, "client-fits"); appBy(t, s, "client-fits") }); n != 1 {
		t.Errorf("a record under 64 KiB was read %d times, want once", n)
	}
}

func TestMemoryCacheHasAByteBudget(t *testing.T) {
	e := newEnv(t)
	s := e.local(e.db, 0)
	if s.MaxBytes() != 64<<20 {
		t.Fatalf("the budget is %d bytes, want 64 MiB", s.MaxBytes())
	}
	const budget = 100 << 10
	s.SetMaxBytes(budget)
	for _, id := range []string{"2", "3", "4", "5"} {
		e.addApp(t, id, 40<<10)
	}
	for _, id := range []string{"2", "3", "4", "5"} {
		appBy(t, s, "client-"+id)
		if n := s.Bytes(); n > budget || n < 40<<10 {
			t.Fatalf("%d bytes held, want one record at least and at most %d", n, budget)
		}
	}
	if n := s.Len(); n != 2 {
		t.Errorf("%d records held, want the 2 that fit", n)
	}
	if n := e.reads(func() { appBy(t, s, "client-5") }); n != 0 {
		t.Error("a full cache did not take the newest record")
	}
}

func TestMemoryExpiredCopiesAreFreed(t *testing.T) {
	e := newEnv(t)
	e.addApp(t, "2", 10)
	e.addApp(t, "3", 10)
	s := e.local(e.db, 0)
	appBy(t, s, "client-1")
	appBy(t, s, "client-2")
	e.clock.Advance(memoryTTL)
	appBy(t, s, "client-3") // another key
	if n := s.Len(); n != 1 {
		t.Errorf("%d entries, want only the one that has not expired", n)
	}
	// A hit on another key frees them too.
	e.clock.Advance(memoryTTL / 2)
	appBy(t, s, "client-1")
	e.clock.Advance(memoryTTL / 2)
	appBy(t, s, "client-1")
	if n := s.Len(); n != 1 {
		t.Errorf("%d entries after a hit, want 1", n)
	}
}

// When the cache is full, what has expired goes before anything still in use.
func TestMemoryExpiredCopiesGoBeforeLiveOnes(t *testing.T) {
	e := newEnv(t)
	for _, id := range []string{"2", "3", "4"} {
		e.addApp(t, id, 10)
	}
	s := e.local(e.db, 3)
	appBy(t, s, "client-1")
	e.clock.Advance(memoryTTL / 2)
	appBy(t, s, "client-2")
	appBy(t, s, "client-3")
	e.clock.Advance(memoryTTL / 2) // only client-1 has expired
	appBy(t, s, "client-4")
	if n := e.reads(func() { appBy(t, s, "client-2"); appBy(t, s, "client-3"); appBy(t, s, "client-4") }); n != 0 {
		t.Errorf("%d live records were evicted while an expired one could go", n)
	}
}

// On a form endpoint the ID can be a slice of the whole request body, which a
// stored key must not keep alive.
func TestMemoryKeysDoNotKeepTheCallersString(t *testing.T) {
	e := newEnv(t)
	s := e.local(e.db, 0)
	body := strings.Repeat("client-1&ten_1&", 1<<16)
	clientID, tenantID := body[:len("client-1")], body[len("client-1&"):len("client-1&ten_1")]
	appBy(t, s, clientID)
	tenantBy(t, s, tenantID)
	ids := s.StoredIDs()
	if len(ids) != 4 { // each of the two records, in the map and in the list
		t.Fatalf("stored IDs: %q", ids)
	}
	for _, id := range ids {
		from := clientID
		if id == tenantID {
			from = tenantID
		}
		if unsafe.StringData(id) == unsafe.StringData(from) {
			t.Errorf("the key %q still points into the caller's string", id)
		}
	}
}

func TestMemoryByteBudgetCountsKeys(t *testing.T) {
	e := newEnv(t)
	s := e.local(e.db, 0)
	appBy(t, s, "client-1")
	tenantBy(t, s, "ten_1")
	if got, want := s.Bytes(), s.RecordBytes()+len("client-1")+len("ten_1"); got != want {
		t.Errorf("%d bytes counted, want %d", got, want)
	}
	// Removing an entry gives back all of it.
	if err := s.DeleteApplication(t.Context(), "ten_1", "app_1"); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(memoryTTL)
	if _, err := s.Lookup().GetApplicationByClientID(t.Context(), "client-1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	if n := s.Bytes(); n != 0 {
		t.Errorf("%d bytes counted for an empty cache", n)
	}
}

// The application may have been deleted through another instance.
func TestMemoryDeletingAGoneApplicationRemovesTheCopy(t *testing.T) {
	e := newEnv(t)
	a, b := e.local(e.db, 0), e.local(e.db, 0)
	appBy(t, a, "client-1")
	if err := b.DeleteApplication(t.Context(), "ten_1", "app_1"); err != nil {
		t.Fatal(err)
	}
	// Another tenant's request must not touch this one's copy.
	if err := a.DeleteApplication(t.Context(), "ten_other", "app_1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	appBy(t, a, "client-1") // still the old copy
	if err := a.DeleteApplication(t.Context(), "ten_1", "app_1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	if _, err := a.Lookup().GetApplicationByClientID(t.Context(), "client-1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("the deleted application is still served: %v", err)
	}
}

func TestMemoryEachCallerGetsItsOwnCopy(t *testing.T) {
	e := newEnv(t)
	s := e.local(e.db, 0)
	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			// Would be data races if anything were shared.
			a, err := s.Lookup().GetApplicationByClientID(context.Background(), "client-1")
			if err != nil {
				t.Error(err)
				return
			}
			a.RedirectURIs[0], a.WebAuthnOrigins[0], a.Status = "changed", "changed", "changed"
			ten, err := s.Lookup().GetTenant(context.Background(), "ten_1")
			if err != nil {
				t.Error(err)
				return
			}
			ten.Status = "changed"
		})
	}
	wg.Wait()
	for range 2 {
		if got := appBy(t, s, "client-1"); !reflect.DeepEqual(got, e.app) {
			t.Fatalf("got %+v\nwant %+v", got, e.app)
		}
		if got := tenantBy(t, s, "ten_1"); !reflect.DeepEqual(got, e.tenant) {
			t.Fatalf("got %+v\nwant %+v", got, e.tenant)
		}
	}
}
