package service_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// keyed is meta with an idempotency key, from an administrator.
func keyed(key string) service.Meta {
	m := meta
	m.ActorType, m.ActorID = "user", "admin-1"
	m.IdempotencyKey = key
	return m
}

// replayed is keyed(key) that records whether the service replayed.
func replayed(key string) (service.Meta, *bool) {
	m := keyed(key)
	b := new(bool)
	m.Replayed = b
	return m, b
}

func wantCode(t *testing.T, err error, kind domain.Kind, code string) {
	t.Helper()
	var de *domain.Error
	if !errors.As(err, &de) || de.Kind != kind || de.Code != code {
		t.Fatalf("got %v, want %s", err, code)
	}
}

func eventsIn(w *world, tenantID, typ string) int {
	_, n, _ := w.Store.ListAuditEvents(ctx, tenantID, store.AuditFilter{Type: typ}, store.Page{Limit: 1})
	return n
}

// idemCreate is one of the six creates that take an idempotency key, on a
// fixed input; it returns the created resource's ID.
type idemCreate struct {
	name, event string
	tenant      func(w *world) string // where the audit event goes, given the created id
	create      func(w *world, m service.Meta) (string, error)
}

func idemCreates() []idemCreate {
	own := func(w *world) string { return w.tenant.ID }
	return []idemCreate{
		{"CreateTenant", "tenant.created", nil, func(w *world, m service.Meta) (string, error) {
			t, err := w.Svc.CreateTenant(ctx, service.TenantInput{Slug: ptr("globex"), Name: ptr("Globex")}, m)
			if err != nil {
				return "", err
			}
			return t.ID, nil
		}},
		{"CreateApplication", "application.created", own, func(w *world, m service.Meta) (string, error) {
			a, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("mobile")}, m)
			if err != nil {
				return "", err
			}
			return a.ID, nil
		}},
		{"CreateUser", "user.created", own, func(w *world, m service.Meta) (string, error) {
			u, err := w.Svc.AdminCreateUser(ctx, w.tenant.ID, service.UserInput{Email: ptr("eve@example.com"), Password: ptr(password), Name: ptr("Eve")}, m)
			if err != nil {
				return "", err
			}
			return u.ID, nil
		}},
		{"CreatePermission", "permission.created", own, func(w *world, m service.Meta) (string, error) {
			p, err := w.Svc.CreatePermission(ctx, w.tenant.ID, "docs:read", "Read docs", m)
			if err != nil {
				return "", err
			}
			return p.ID, nil
		}},
		{"CreateRole", "role.created", own, func(w *world, m service.Meta) (string, error) {
			r, err := w.Svc.CreateRole(ctx, w.tenant.ID, "editor", "Edits", []string{"chabi:admin"}, m)
			if err != nil {
				return "", err
			}
			return r.ID, nil
		}},
		{"CreateUserField", "user_field.created", own, func(w *world, m service.Meta) (string, error) {
			f, err := w.Svc.CreateUserField(ctx, w.tenant.ID, fieldInput("team", domain.UserFieldString, nil), m)
			if err != nil {
				return "", err
			}
			return f.ID, nil
		}},
	}
}

func TestIdempotentCreateReplays(t *testing.T) {
	for _, c := range idemCreates() {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, nil)
			before := eventsIn(w, w.tenant.ID, c.event)
			m1, r1 := replayed("key-1")
			id1, err := c.create(w, m1)
			must(t, err)
			if *r1 {
				t.Fatal("the first create says it was replayed")
			}
			w.Clock.Advance(time.Hour)
			m2, r2 := replayed("key-1")
			id2, err := c.create(w, m2)
			must(t, err)
			if id2 != id1 || !*r2 {
				t.Fatalf("replay: id %s (want %s), replayed %v", id2, id1, *r2)
			}
			tenantID := id1
			if c.tenant != nil {
				tenantID = c.tenant(w)
			} else {
				before = 0
			}
			if n := eventsIn(w, tenantID, c.event) - before; n != 1 {
				t.Fatalf("%d %s events, want 1", n, c.event)
			}
			// Without a key, the same create runs again (and conflicts).
			if _, err := c.create(w, meta); err == nil {
				t.Fatal("a create without a key was replayed")
			}
		})
	}
}

func TestIdempotencyKeyReusedWithOtherInput(t *testing.T) {
	w := newWorld(t, nil)
	_, err := w.Svc.CreatePermission(ctx, w.tenant.ID, "docs:read", "", keyed("k"))
	must(t, err)
	_, err = w.Svc.CreatePermission(ctx, w.tenant.ID, "docs:write", "", keyed("k"))
	wantCode(t, err, domain.KindUnprocessable, "idempotency_key_reused")
	_, err = w.Svc.CreatePermission(ctx, w.tenant.ID, "docs:read", "other description", keyed("k"))
	wantCode(t, err, domain.KindUnprocessable, "idempotency_key_reused")
	all, _, err := w.Svc.ListPermissions(ctx, w.tenant.ID, service.PageRequest{})
	must(t, err)
	for _, p := range all {
		if p.Name == "docs:write" {
			t.Fatal("a reused key created a second resource")
		}
	}
}

// blockStore blocks CreatePermission until release is closed, after telling
// entered.
type blockStore struct {
	store.Store
	entered chan struct{}
	release chan struct{}
	blocked atomic.Bool
}

func (b *blockStore) CreatePermission(c context.Context, p *domain.Permission) error {
	if p.Name == "docs:read" && b.blocked.CompareAndSwap(false, true) {
		close(b.entered)
		<-b.release
	}
	return b.Store.CreatePermission(c, p)
}

func TestIdempotencyKeyInUse(t *testing.T) {
	bs := &blockStore{Store: memory.New(), entered: make(chan struct{}), release: make(chan struct{})}
	env := testutil.NewEnv(t, bs, nil)
	tn, err := env.Svc.CreateTenant(ctx, service.TenantInput{Slug: ptr("acme"), Name: ptr("acme")}, meta)
	must(t, err) // the tenant's own admin permission passes the block
	done := make(chan error, 1)
	var first *domain.Permission
	go func() {
		var err error
		first, err = env.Svc.CreatePermission(ctx, tn.ID, "docs:read", "", keyed("k"))
		done <- err
	}()
	select {
	case <-bs.entered:
	case err := <-done:
		t.Fatalf("the first create did not reach the store: %v", err)
	}
	m, r := replayed("k")
	_, err = env.Svc.CreatePermission(ctx, tn.ID, "docs:read", "", m)
	wantCode(t, err, domain.KindConflict, "idempotency_key_in_use")
	if *r {
		t.Fatal("an in-use key says it was replayed")
	}
	close(bs.release)
	must(t, <-done)
	got, err := env.Svc.CreatePermission(ctx, tn.ID, "docs:read", "", m)
	must(t, err)
	if got.ID != first.ID || !*r {
		t.Fatalf("after the first finished: id %s (want %s), replayed %v", got.ID, first.ID, *r)
	}
}

func TestIdempotencyKeysAreScopedPerCaller(t *testing.T) {
	w := newWorld(t, nil)
	other, _, _ := w.newTenant("globex")
	a := keyed("k")
	b := keyed("k")
	b.ActorID = "admin-2"
	c := keyed("k")
	c.ActorType = "application"
	ids := map[string]bool{}
	for _, m := range []service.Meta{a, b, c} {
		r, err := w.Svc.CreateRole(ctx, w.tenant.ID, "editor-"+m.ActorType+"-"+m.ActorID, "", nil, m)
		must(t, err)
		ids[r.ID] = true
	}
	// The same caller and key in another tenant, with the same input.
	p1, err := w.Svc.CreatePermission(ctx, w.tenant.ID, "docs:read", "", a)
	must(t, err)
	p2, err := w.Svc.CreatePermission(ctx, other.ID, "docs:read", "", a)
	must(t, err)
	ids[p1.ID], ids[p2.ID] = true, true
	// The same caller, key and input on two operations.
	t1, err := w.Svc.CreateTenant(ctx, service.TenantInput{Slug: ptr("initech"), Name: ptr("x")}, a)
	must(t, err)
	ids[t1.ID] = true
	if len(ids) != 6 {
		t.Fatalf("%d distinct resources, want 6: one caller's key replayed another's create", len(ids))
	}
	// Two callers with the same input: the second must create, not replay.
	_, err = w.Svc.CreatePermission(ctx, w.tenant.ID, "docs:write", "", keyed("k2"))
	must(t, err)
	m, r := replayed("k2")
	m.ActorID = "admin-2"
	_, err = w.Svc.CreatePermission(ctx, w.tenant.ID, "docs:write", "", m)
	if *r {
		t.Fatal("another caller's key was replayed")
	}
	wantCode(t, err, domain.KindConflict, "name_taken")
}

func TestFailedCreateReleasesKey(t *testing.T) {
	w := newWorld(t, nil)
	_, err := w.Svc.CreatePermission(ctx, w.tenant.ID, "chabi:mine", "", keyed("k"))
	wantField(t, err, "name")
	m, r := replayed("k")
	p, err := w.Svc.CreatePermission(ctx, w.tenant.ID, "docs:read", "", m)
	must(t, err)
	if *r {
		t.Fatal("the corrected create was replayed")
	}
	// A conflict releases the key too.
	_, err = w.Svc.CreateRole(ctx, w.tenant.ID, domain.RoleAdmin, "", nil, keyed("r"))
	wantCode(t, err, domain.KindConflict, "name_taken")
	_, err = w.Svc.CreateRole(ctx, w.tenant.ID, "editor", "", nil, keyed("r"))
	must(t, err)
	// And the success is now recorded.
	got, err := w.Svc.CreatePermission(ctx, w.tenant.ID, "docs:read", "", m)
	must(t, err)
	if got.ID != p.ID || !*r {
		t.Fatal("the completed key did not replay")
	}
}

func TestReplayedApplicationHasNoSecret(t *testing.T) {
	w := newWorld(t, nil)
	in := service.ApplicationInput{Name: ptr("backend"), Type: ptr(domain.AppConfidential)}
	a1, s1, err := w.Svc.CreateApplication(ctx, w.tenant.ID, in, keyed("k"))
	must(t, err)
	if s1 == "" {
		t.Fatal("no secret on the first create")
	}
	m, r := replayed("k")
	a2, s2, err := w.Svc.CreateApplication(ctx, w.tenant.ID, in, m)
	must(t, err)
	if a2.ID != a1.ID || !*r || s2 != "" {
		t.Fatalf("replay: id %s (want %s), replayed %v, secret %q", a2.ID, a1.ID, *r, s2)
	}
}

// reserveSpy records the idempotency records the service reserves.
type reserveSpy struct {
	store.Store
	mu   sync.Mutex
	recs []domain.IdempotencyRecord
}

func (s *reserveSpy) ReserveIdempotencyKey(c context.Context, r *domain.IdempotencyRecord, now time.Time) (*domain.IdempotencyRecord, error) {
	s.mu.Lock()
	s.recs = append(s.recs, *r)
	s.mu.Unlock()
	return s.Store.ReserveIdempotencyKey(c, r, now)
}

func TestIdempotencyRecordHoldsNoPassword(t *testing.T) {
	spy := &reserveSpy{Store: memory.New()}
	env := testutil.NewEnv(t, spy, nil)
	tn, err := env.Svc.CreateTenant(ctx, service.TenantInput{Slug: ptr("acme"), Name: ptr("acme")}, meta)
	must(t, err)
	in := service.UserInput{Email: ptr("eve@example.com"), Password: ptr(password), Name: ptr("Eve")}
	u1, err := env.Svc.AdminCreateUser(ctx, tn.ID, in, keyed("k"))
	must(t, err)
	if len(spy.recs) != 1 {
		t.Fatalf("%d records reserved, want 1", len(spy.recs))
	}
	rec := spy.recs[0]
	cleared := in
	cleared.Password = nil
	b, _ := json.Marshal(cleared)
	sum := sha256.Sum256(b)
	if rec.Fingerprint != hex.EncodeToString(sum[:]) {
		t.Fatalf("fingerprint %s is not the hash of the input without its password", rec.Fingerprint)
	}
	if strings.Contains(fmt.Sprintf("%+v", rec), password) || rec.ID == "k" {
		t.Fatal("the record holds the password or the raw key")
	}
	// Only the password differs: the create replays.
	in.Password = ptr("another long passphrase")
	m, r := replayed("k")
	u2, err := env.Svc.AdminCreateUser(ctx, tn.ID, in, m)
	must(t, err)
	if u2.ID != u1.ID || !*r {
		t.Fatalf("a create differing only in password: id %s (want %s), replayed %v", u2.ID, u1.ID, *r)
	}
	if spy.recs[1].Fingerprint != rec.Fingerprint {
		t.Fatal("the password changed the fingerprint")
	}
}

func TestConcurrentIdempotentCreates(t *testing.T) {
	w := newWorld(t, nil)
	const n = 8
	ids := make([]string, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			r, err := w.Svc.CreateRole(ctx, w.tenant.ID, "editor", "", []string{"chabi:admin"}, keyed("k"))
			if err == nil {
				ids[i] = r.ID
			}
			errs[i] = err
		}()
	}
	close(start)
	wg.Wait()
	var winner string
	created := 0
	for i := range n {
		if errs[i] != nil {
			wantCode(t, errs[i], domain.KindConflict, "idempotency_key_in_use")
			continue
		}
		if winner == "" {
			winner = ids[i]
		}
		if ids[i] != winner {
			t.Fatalf("two resources: %s and %s", winner, ids[i])
		}
		created++
	}
	if created == 0 {
		t.Fatal("nothing was created")
	}
	if got := eventsIn(w, w.tenant.ID, "role.created"); got != 1 {
		t.Fatalf("%d role.created events, want 1", got)
	}
}

func TestBadIdempotencyKey(t *testing.T) {
	w := newWorld(t, nil)
	for _, key := range []string{
		strings.Repeat("a", 256), "has space", "kľúč", "tab\tkey", "nul\x00", "del\x7f",
	} {
		_, err := w.Svc.CreatePermission(ctx, w.tenant.ID, "docs:read", "", keyed(key))
		wantField(t, err, "idempotency_key")
	}
	for i, key := range []string{strings.Repeat("a", 255), "!", "~", "550e8400-e29b-41d4-a716-446655440000"} {
		_, err := w.Svc.CreateRole(ctx, w.tenant.ID, fmt.Sprintf("r-%d", i), "", nil, keyed(key))
		must(t, err)
	}
}

func TestReplayOfDeletedResource(t *testing.T) {
	w := newWorld(t, nil)
	p, err := w.Svc.CreatePermission(ctx, w.tenant.ID, "docs:read", "", keyed("p"))
	must(t, err)
	must(t, w.Svc.DeletePermission(ctx, w.tenant.ID, p.ID, meta))
	_, err = w.Svc.CreatePermission(ctx, w.tenant.ID, "docs:read", "", keyed("p"))
	wantErr(t, err, domain.ErrNotFound)

	a, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("x")}, keyed("a"))
	must(t, err)
	must(t, w.Svc.DeleteApplication(ctx, w.tenant.ID, a.ID, meta))
	_, _, err = w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("x")}, keyed("a"))
	wantErr(t, err, domain.ErrNotFound)
}

// flakyComplete fails the first CompleteIdempotencyKey with an error that is
// not ErrStale, then passes through; it counts the calls.
type flakyComplete struct {
	store.Store
	calls atomic.Int32
}

func (f *flakyComplete) CompleteIdempotencyKey(c context.Context, id, token, resourceID string) error {
	if f.calls.Add(1) == 1 {
		return errors.New("connection reset")
	}
	return f.Store.CompleteIdempotencyKey(c, id, token, resourceID)
}

func TestIdempotencyCompleteIsRetried(t *testing.T) {
	fs := &flakyComplete{Store: memory.New()}
	env := testutil.NewEnv(t, fs, nil)
	tn, err := env.Svc.CreateTenant(ctx, service.TenantInput{Slug: ptr("acme"), Name: ptr("acme")}, meta)
	must(t, err)
	p1, err := env.Svc.CreatePermission(ctx, tn.ID, "docs:read", "", keyed("k"))
	must(t, err)
	if n := fs.calls.Load(); n != 2 {
		t.Fatalf("%d Complete calls, want 2", n)
	}
	m, r := replayed("k")
	p2, err := env.Svc.CreatePermission(ctx, tn.ID, "docs:read", "", m)
	must(t, err)
	if p2.ID != p1.ID || !*r {
		t.Fatalf("after a retried Complete: id %s (want %s), replayed %v", p2.ID, p1.ID, *r)
	}
}

// panicStore panics in the first CreatePermission named docs:read.
type panicStore struct {
	store.Store
	done atomic.Bool
}

func (p *panicStore) CreatePermission(c context.Context, perm *domain.Permission) error {
	if perm.Name == "docs:read" && p.done.CompareAndSwap(false, true) {
		panic("store exploded")
	}
	return p.Store.CreatePermission(c, perm)
}

func TestPanickingCreateReleasesKey(t *testing.T) {
	ps := &panicStore{Store: memory.New()}
	env := testutil.NewEnv(t, ps, nil)
	tn, err := env.Svc.CreateTenant(ctx, service.TenantInput{Slug: ptr("acme"), Name: ptr("acme")}, meta)
	must(t, err)
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("the create did not panic")
			}
		}()
		_, _ = env.Svc.CreatePermission(ctx, tn.ID, "docs:read", "", keyed("k"))
	}()
	m, r := replayed("k")
	_, err = env.Svc.CreatePermission(ctx, tn.ID, "docs:read", "", m)
	must(t, err) // in use if the panic had left the key reserved
	if *r {
		t.Fatal("the retry after a panic was replayed")
	}
}

func TestIdempotencyKeyNeedsACaller(t *testing.T) {
	w := newWorld(t, nil)
	noType, noID := keyed("k"), keyed("k")
	noType.ActorType = ""
	noID.ActorID = ""
	for _, m := range []service.Meta{noType, noID} {
		_, err := w.Svc.CreatePermission(ctx, w.tenant.ID, "docs:read", "", m)
		wantField(t, err, "idempotency_key")
	}
	// Without a key, an unidentified caller is not refused here.
	_, err := w.Svc.CreatePermission(ctx, w.tenant.ID, "docs:read", "", meta)
	must(t, err)
}
