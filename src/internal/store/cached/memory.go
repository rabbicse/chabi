package cached

import (
	"context"
	"sync"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

// defaultMaxEntries bounds the memory cache: applications and tenants
// together.
const defaultMaxEntries = 10_000

// MemoryOptions configures a Memory.
type MemoryOptions struct {
	// TTL is how long a copy is used. It is also how long another instance's
	// change can go unnoticed.
	TTL time.Duration
	// MaxEntries is how many records are kept; 0 means 10,000.
	MaxEntries int
}

// Memory is a store that keeps applications and tenants in the memory of this
// instance. It caches the same two lookups as Store, and only Lookup uses the
// copies.
//
// A write through it removes the copy. Instances do not tell each other about
// writes, so another instance can use its copy until the TTL has passed.
type Memory struct {
	store.Store
	opt   MemoryOptions
	now   func() time.Time
	loads group

	mu      sync.Mutex
	entries map[memoryKey]memoryEntry
	// writes counts the writes that have ended. A load during which it changed
	// may have read an old record, so its result is not kept.
	writes uint64
}

type memoryKey struct{ kind, id string }

// memoryEntry holds a record encoded, so that every caller decodes its own
// copy.
type memoryEntry struct {
	raw     []byte
	expires time.Time
}

// NewMemory returns st with a memory cache for Lookup.
func NewMemory(st store.Store, opt MemoryOptions) *Memory {
	if opt.MaxEntries <= 0 {
		opt.MaxEntries = defaultMaxEntries
	}
	return &Memory{Store: st, opt: opt, now: time.Now, entries: map[memoryKey]memoryEntry{}}
}

// SetClock replaces the time source; for tests.
func (m *Memory) SetClock(now func() time.Time) { m.now = now }

// Lookup returns the cached lookups.
func (m *Memory) Lookup() store.Lookup { return memoryLookup{m} }

func appEntry(clientID string) memoryKey { return memoryKey{ApplicationKind, clientID} }
func tenantEntry(id string) memoryKey    { return memoryKey{TenantKind, id} }

type memoryLookup struct{ m *Memory }

func (l memoryLookup) GetApplicationByClientID(ctx context.Context, clientID string) (*domain.Application, error) {
	raw, err := l.m.find(ctx, appEntry(clientID), func(ctx context.Context) ([]byte, error) {
		return encodeApp(ctx, l.m.Store, clientID)
	})
	if err != nil {
		return nil, err
	}
	rec, err := decode[appRecord](raw)
	if err != nil {
		return nil, err
	}
	return rec.application(), nil
}

func (l memoryLookup) GetTenant(ctx context.Context, id string) (*domain.Tenant, error) {
	raw, err := l.m.find(ctx, tenantEntry(id), func(ctx context.Context) ([]byte, error) {
		return encodeTenant(ctx, l.m.Store, id)
	})
	if err != nil {
		return nil, err
	}
	return decode[domain.Tenant](raw)
}

// find returns the copy of a record, or loads and keeps it. Errors, "not
// found" among them, are not kept.
func (m *Memory) find(ctx context.Context, key memoryKey, load func(context.Context) ([]byte, error)) ([]byte, error) {
	if raw := m.get(key); raw != nil {
		return raw, nil
	}
	return m.loads.do(ctx, key.kind+"\x00"+key.id, func(ctx context.Context) ([]byte, error) {
		// This load may have waited for another, so look again.
		if raw := m.get(key); raw != nil {
			return raw, nil
		}
		m.mu.Lock()
		writes := m.writes
		m.mu.Unlock()
		loaded := m.now()
		raw, err := load(ctx)
		if err == nil {
			m.put(key, memoryEntry{raw, loaded.Add(m.opt.TTL)}, writes)
		}
		return raw, err
	})
}

func (m *Memory) get(key memoryKey) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[key]
	if !ok {
		return nil
	}
	if !m.now().Before(e.expires) {
		delete(m.entries, key)
		return nil
	}
	return e.raw
}

// put keeps a copy that was loaded after the given number of writes, unless a
// write has ended since.
func (m *Memory) put(key memoryKey, e memoryEntry, writes uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if writes != m.writes {
		return
	}
	if _, ok := m.entries[key]; !ok && len(m.entries) >= m.opt.MaxEntries {
		for other := range m.entries { // any one: map order is random
			delete(m.entries, other)
			break
		}
	}
	m.entries[key] = e
}

// write applies a change and then removes the copy, also after an error, which
// does not always mean that nothing was written. A copy made while the change
// was being applied is removed too, and a load still running is not kept.
func (m *Memory) write(key memoryKey, apply func() error) error {
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.writes++
		delete(m.entries, key)
	}()
	return apply()
}

func (m *Memory) CreateTenant(ctx context.Context, t *domain.Tenant) error {
	return m.write(tenantEntry(t.ID), func() error { return m.Store.CreateTenant(ctx, t) })
}

func (m *Memory) UpdateTenant(ctx context.Context, t *domain.Tenant, expect time.Time) error {
	return m.write(tenantEntry(t.ID), func() error { return m.Store.UpdateTenant(ctx, t, expect) })
}

func (m *Memory) SetTenantSSOApplication(ctx context.Context, tenantID, applicationID string, at time.Time) error {
	return m.write(tenantEntry(tenantID), func() error {
		return m.Store.SetTenantSSOApplication(ctx, tenantID, applicationID, at)
	})
}

func (m *Memory) CreateApplication(ctx context.Context, a *domain.Application) error {
	return m.write(appEntry(a.ClientID), func() error { return m.Store.CreateApplication(ctx, a) })
}

// UpdateApplication relies on a client ID never changing.
func (m *Memory) UpdateApplication(ctx context.Context, a *domain.Application, expect time.Time) error {
	return m.write(appEntry(a.ClientID), func() error { return m.Store.UpdateApplication(ctx, a, expect) })
}

func (m *Memory) SetApplicationSSO(ctx context.Context, tenantID, id string, enabled bool, at time.Time) error {
	a, err := m.Store.GetApplication(ctx, tenantID, id)
	if err != nil {
		return err
	}
	return m.write(appEntry(a.ClientID), func() error { return m.Store.SetApplicationSSO(ctx, tenantID, id, enabled, at) })
}

func (m *Memory) DeleteApplication(ctx context.Context, tenantID, id string) error {
	a, err := m.Store.GetApplication(ctx, tenantID, id)
	if err != nil {
		return err
	}
	return m.write(appEntry(a.ClientID), func() error { return m.Store.DeleteApplication(ctx, tenantID, id) })
}
