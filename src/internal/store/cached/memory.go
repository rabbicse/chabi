package cached

import (
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

// The limits of the memory cache, for applications and tenants together. A
// tenant's administrator decides how large an application is, so the number of
// records alone would not bound the memory.
const (
	defaultMaxEntries = 10_000
	// A larger record is returned to the caller but not kept.
	maxRecordBytes = 64 << 10
	maxTotalBytes  = 64 << 20
)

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
	opt      MemoryOptions
	now      func() time.Time
	loads    group
	maxBytes int

	mu      sync.Mutex
	entries map[memoryKey]*list.Element
	// byExpiry holds the same entries, the one that expires first in front.
	byExpiry *list.List
	bytes    int // the size of the records and keys held
	// writes counts the writes that have ended. A load during which it changed
	// may have read an old record, so its result is not kept.
	writes uint64
}

type memoryKey struct{ kind, id string }

// memoryEntry holds a record encoded, so that every caller decodes its own
// copy.
type memoryEntry struct {
	key     memoryKey
	raw     []byte
	expires time.Time
	// The tenant and ID of an application, to find the copy by.
	tenantID, appID string
}

// size is what an entry counts towards the limits.
func (e *memoryEntry) size() int { return len(e.raw) + len(e.key.id) }

// NewMemory returns st with a memory cache for Lookup.
func NewMemory(st store.Store, opt MemoryOptions) *Memory {
	if opt.MaxEntries <= 0 {
		opt.MaxEntries = defaultMaxEntries
	}
	return &Memory{Store: st, opt: opt, now: time.Now, maxBytes: maxTotalBytes,
		entries: map[memoryKey]*list.Element{}, byExpiry: list.New()}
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
			m.put(&memoryEntry{key: key, raw: raw, expires: loaded.Add(m.opt.TTL)}, writes)
		}
		return raw, err
	})
}

func (m *Memory) get(key memoryKey) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.removeExpired()
	if el, ok := m.entries[key]; ok {
		return el.Value.(*memoryEntry).raw
	}
	return nil
}

// put keeps a copy that was loaded after the given number of writes, unless a
// write has ended since or the record is too large.
func (m *Memory) put(e *memoryEntry, writes uint64) {
	if e.size() > maxRecordBytes || e.size() > m.maxBytes {
		return
	}
	// The caller's ID can be a slice of a whole request body, which keeping it
	// would keep alive.
	e.key.id = strings.Clone(e.key.id)
	if e.key.kind == ApplicationKind {
		var rec struct {
			ID       string `json:"id"`
			TenantID string `json:"tenant_id"`
		}
		if err := json.Unmarshal(e.raw, &rec); err != nil {
			return
		}
		e.tenantID, e.appID = rec.TenantID, rec.ID
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if writes != m.writes {
		return
	}
	m.removeExpired()
	m.remove(m.entries[e.key])
	for len(m.entries) >= m.opt.MaxEntries || m.bytes+e.size() > m.maxBytes {
		m.remove(m.byExpiry.Front())
	}
	// Loads can end out of order, but rarely by much, so look from the back.
	after := m.byExpiry.Back()
	for after != nil && after.Value.(*memoryEntry).expires.After(e.expires) {
		after = after.Prev()
	}
	if after == nil {
		m.entries[e.key] = m.byExpiry.PushFront(e)
	} else {
		m.entries[e.key] = m.byExpiry.InsertAfter(e, after)
	}
	m.bytes += e.size()
}

// removeExpired frees every copy that has expired, whatever its key. The
// caller holds m.mu.
func (m *Memory) removeExpired() {
	now := m.now()
	for el := m.byExpiry.Front(); el != nil && !now.Before(el.Value.(*memoryEntry).expires); el = m.byExpiry.Front() {
		m.remove(el)
	}
}

// remove drops an entry; nil is no entry. The caller holds m.mu.
func (m *Memory) remove(el *list.Element) {
	if el == nil {
		return
	}
	e := m.byExpiry.Remove(el).(*memoryEntry)
	delete(m.entries, e.key)
	m.bytes -= e.size()
}

// forgetApp removes the copy of an application known only by its ID, and keeps
// loads that are still running from bringing it back.
func (m *Memory) forgetApp(tenantID, id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.writes++
	for _, el := range m.entries {
		if e := el.Value.(*memoryEntry); e.appID == id && e.tenantID == tenantID {
			m.remove(el)
		}
	}
}

// write applies a change and then removes the copy, also after an error, which
// does not always mean that nothing was written. A copy made while the change
// was being applied is removed too, and a load still running is not kept.
func (m *Memory) write(key memoryKey, apply func() error) error {
	defer func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		m.writes++
		m.remove(m.entries[key])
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

// DeleteApplication removes the copy also of an application that is already
// gone: another instance may have deleted it.
func (m *Memory) DeleteApplication(ctx context.Context, tenantID, id string) error {
	a, err := m.Store.GetApplication(ctx, tenantID, id)
	if errors.Is(err, domain.ErrNotFound) {
		m.forgetApp(tenantID, id)
	}
	if err != nil {
		return err
	}
	return m.write(appEntry(a.ClientID), func() error { return m.Store.DeleteApplication(ctx, tenantID, id) })
}
