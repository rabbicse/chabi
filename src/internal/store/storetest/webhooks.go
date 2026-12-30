package storetest

import (
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// webhooks is the backend's webhook storage. store.Store does not require it
// yet, so a backend without it is reported as skipped, never as passing.
func (f fixture) webhooks() store.Webhooks {
	f.t.Helper()
	w, ok := f.st.(store.Webhooks)
	if !ok {
		f.t.Skipf("%T does not implement store.Webhooks yet: SQL is webhooks plan Task 13; MongoDB is Task 14, "+
			"which embeds it in store.Store (Task 15 checks the cache wrapper)", f.st)
	}
	return w
}

// endpoint is an active endpoint of the tenant ("" is server-wide), not stored.
func endpoint(tenantID string, at time.Time) *domain.WebhookEndpoint {
	return &domain.WebhookEndpoint{ID: security.NewID(), TenantID: tenantID, URL: "https://hooks.example/x",
		Description: "d", EventTypes: []string{"*"}, Secret: "sealed", Status: domain.WebhookActive,
		CreatedAt: at, UpdatedAt: at}
}

func (f fixture) endpoint(w store.Webhooks, tenantID string, at time.Time) *domain.WebhookEndpoint {
	f.t.Helper()
	e := endpoint(tenantID, at)
	must(f.t, w.CreateWebhookEndpoint(ctx, e))
	return e
}

func getEndpoint(t *testing.T, w store.Webhooks, tenantID, id string) *domain.WebhookEndpoint {
	t.Helper()
	e, err := w.GetWebhookEndpoint(ctx, tenantID, id)
	must(t, err)
	return e
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}

func sameEndpoint(t *testing.T, got, want *domain.WebhookEndpoint) {
	t.Helper()
	if got.ID != want.ID || got.TenantID != want.TenantID || got.URL != want.URL || got.Description != want.Description ||
		!slices.Equal(got.EventTypes, want.EventTypes) || got.Secret != want.Secret || got.PreviousSecret != want.PreviousSecret ||
		!sameTime(got.PreviousSecretUntil, want.PreviousSecretUntil) || got.Status != want.Status ||
		got.DisabledReason != want.DisabledReason || got.ConsecutiveFailures != want.ConsecutiveFailures ||
		!sameTime(got.FailingSince, want.FailingSince) || !sameTime(got.LastSuccessAt, want.LastSuccessAt) ||
		!sameTime(got.LastFailureAt, want.LastFailureAt) || !got.CreatedAt.Equal(want.CreatedAt) ||
		!got.UpdatedAt.Equal(want.UpdatedAt) {
		t.Fatalf("got endpoint %+v, want %+v", got, want)
	}
}

func endpointIDs(list []*domain.WebhookEndpoint) []string {
	ids := []string{}
	for _, e := range list {
		ids = append(ids, e.ID)
	}
	return ids
}

func testWebhookEndpoints(t *testing.T, f fixture) {
	w := f.webhooks()
	tn := f.tenant("acme")
	first := f.endpoint(w, tn.ID, ts(0))
	second := endpoint(tn.ID, ts(time.Minute))
	second.EventTypes = []string{"user.*", "a.b", "session.revoked"}
	must(t, w.CreateWebhookEndpoint(ctx, second))
	sameEndpoint(t, getEndpoint(t, w, tn.ID, first.ID), first)
	sameEndpoint(t, getEndpoint(t, w, tn.ID, second.ID), second)
	server := f.endpoint(w, "", ts(0))
	sameEndpoint(t, getEndpoint(t, w, "", server.ID), server)

	list, total, err := w.ListWebhookEndpoints(ctx, tn.ID, store.Page{Limit: 10})
	must(t, err)
	if total != 2 || !slices.Equal(endpointIDs(list), []string{second.ID, first.ID}) {
		t.Fatalf("list = %v total %d, want newest first", endpointIDs(list), total)
	}
	list, total, err = w.ListWebhookEndpoints(ctx, tn.ID, store.Page{Limit: 10, After: &store.Cursor{CreatedAt: second.CreatedAt, ID: second.ID}})
	must(t, err)
	if total != 2 || !slices.Equal(endpointIDs(list), []string{first.ID}) {
		t.Fatalf("list after the newest = %v total %d", endpointIDs(list), total)
	}

	wantErr(t, w.CreateWebhookEndpoint(ctx, first), domain.ErrConflict)
	wantErr(t, w.CreateWebhookEndpoint(ctx, endpoint(security.NewID(), ts(0))), domain.ErrNotFound)

	// Every field an administrator changes comes back.
	until := ts(24 * time.Hour)
	changed := *first
	changed.URL, changed.Description, changed.EventTypes = "https://other.example/", "new", []string{"z.*", "a.b"}
	changed.Secret, changed.PreviousSecret, changed.PreviousSecretUntil = "sealed2", "sealed", &until
	changed.Status, changed.DisabledReason = domain.WebhookDisabled, domain.WebhookReasonAdmin
	changed.UpdatedAt = ts(time.Hour)
	must(t, w.UpdateWebhookEndpoint(ctx, &changed, first.UpdatedAt))
	sameEndpoint(t, getEndpoint(t, w, tn.ID, first.ID), &changed)

	stale := changed
	stale.Description, stale.UpdatedAt = "stale", ts(2*time.Hour)
	wantErr(t, w.UpdateWebhookEndpoint(ctx, &stale, first.UpdatedAt), store.ErrStale)
	sameEndpoint(t, getEndpoint(t, w, tn.ID, first.ID), &changed)

	cleared := changed
	cleared.PreviousSecret, cleared.PreviousSecretUntil, cleared.UpdatedAt = "", nil, ts(2*time.Hour)
	must(t, w.UpdateWebhookEndpoint(ctx, &cleared, time.Time{}))
	sameEndpoint(t, getEndpoint(t, w, tn.ID, first.ID), &cleared)

	// An update never writes the failure fields, whatever the caller holds.
	_, err = w.RecordWebhookResult(ctx, tn.ID, second.ID, store.WebhookResult{Success: true, At: ts(time.Minute)})
	must(t, err)
	_, err = w.RecordWebhookResult(ctx, tn.ID, second.ID, store.WebhookResult{At: ts(2 * time.Minute)})
	must(t, err)
	before := getEndpoint(t, w, tn.ID, second.ID)
	old := *second
	old.Description, old.UpdatedAt = "edited", ts(time.Hour)
	old.ConsecutiveFailures, old.FailingSince, old.LastSuccessAt, old.LastFailureAt = 99, &until, &until, &until
	must(t, w.UpdateWebhookEndpoint(ctx, &old, time.Time{}))
	before.Description, before.UpdatedAt = "edited", ts(time.Hour)
	sameEndpoint(t, getEndpoint(t, w, tn.ID, second.ID), before)

	wantErr(t, w.UpdateWebhookEndpoint(ctx, endpoint(tn.ID, ts(0)), time.Time{}), domain.ErrNotFound)
	must(t, w.DeleteWebhookEndpoint(ctx, tn.ID, first.ID))
	_, err = w.GetWebhookEndpoint(ctx, tn.ID, first.ID)
	wantErr(t, err, domain.ErrNotFound)
	wantErr(t, w.DeleteWebhookEndpoint(ctx, tn.ID, first.ID), domain.ErrNotFound)
}

// testWebhookEndpointIsolation: the tenant ID is matched exactly, and ""
// selects the server-wide endpoints only.
func testWebhookEndpointIsolation(t *testing.T, f fixture) {
	w := f.webhooks()
	a, b := f.tenant("a"), f.tenant("b")
	inA, inB, server := f.endpoint(w, a.ID, ts(0)), f.endpoint(w, b.ID, ts(0)), f.endpoint(w, "", ts(0))

	for _, c := range []struct{ tenantID, id string }{
		{a.ID, inB.ID}, {a.ID, server.ID}, {"", inA.ID},
	} {
		_, err := w.GetWebhookEndpoint(ctx, c.tenantID, c.id)
		wantErr(t, err, domain.ErrNotFound)
	}
	for tenantID, want := range map[string]string{a.ID: inA.ID, "": server.ID} {
		list, total, err := w.ListWebhookEndpoints(ctx, tenantID, store.Page{Limit: 10})
		must(t, err)
		if total != 1 || !slices.Equal(endpointIDs(list), []string{want}) {
			t.Fatalf("list of %q = %v total %d", tenantID, endpointIDs(list), total)
		}
	}

	for _, c := range []struct {
		tenantID string
		e        *domain.WebhookEndpoint
	}{{a.ID, inB}, {a.ID, server}, {"", inA}} {
		wrong := *c.e
		wrong.TenantID, wrong.URL = c.tenantID, "https://taken.example/"
		wantErr(t, w.UpdateWebhookEndpoint(ctx, &wrong, time.Time{}), domain.ErrNotFound)
		_, err := w.RecordWebhookResult(ctx, c.tenantID, c.e.ID, store.WebhookResult{At: ts(0)})
		wantErr(t, err, domain.ErrNotFound)
		wantErr(t, w.DeleteWebhookEndpoint(ctx, c.tenantID, c.e.ID), domain.ErrNotFound)
		sameEndpoint(t, getEndpoint(t, w, c.e.TenantID, c.e.ID), c.e)

		_, err = w.RecordWebhookResult(ctx, c.e.TenantID, c.e.ID, store.WebhookResult{At: ts(0)})
		must(t, err)
		wantErr(t, w.ClearWebhookFailures(ctx, c.tenantID, c.e.ID), domain.ErrNotFound)
		if got := getEndpoint(t, w, c.e.TenantID, c.e.ID); got.ConsecutiveFailures != 1 {
			t.Fatalf("another tenant cleared the failures: %+v", got)
		}
		must(t, w.ClearWebhookFailures(ctx, c.e.TenantID, c.e.ID))
	}

	active := func(tenantID string) []string {
		list, err := w.ListActiveWebhookEndpoints(ctx, tenantID)
		must(t, err)
		ids := endpointIDs(list)
		slices.Sort(ids)
		return ids
	}
	sorted := func(ids ...string) []string {
		slices.Sort(ids)
		return ids
	}
	if got := active(a.ID); !slices.Equal(got, sorted(inA.ID, server.ID)) {
		t.Fatalf("active for A = %v", got)
	}
	if got := active(""); !slices.Equal(got, []string{server.ID}) {
		t.Fatalf("active server-wide = %v", got)
	}
	for _, e := range []*domain.WebhookEndpoint{inA, server} {
		off := *e
		off.Status, off.DisabledReason = domain.WebhookDisabled, domain.WebhookReasonAdmin
		must(t, w.UpdateWebhookEndpoint(ctx, &off, time.Time{}))
	}
	if got := active(a.ID); len(got) != 0 {
		t.Fatalf("disabled endpoints are listed as active: %v", got)
	}
}

func testWebhookEndpointResults(t *testing.T, f fixture) {
	w := f.webhooks()
	tn := f.tenant("acme")
	record := func(id string, r store.WebhookResult) bool {
		t.Helper()
		disabled, err := w.RecordWebhookResult(ctx, tn.ID, id, r)
		must(t, err)
		return disabled
	}

	// A zero DisableIfFailingSince disables nothing.
	e := f.endpoint(w, tn.ID, ts(0))
	for i := 1; i <= 3; i++ {
		if record(e.ID, store.WebhookResult{At: ts(time.Duration(i) * time.Minute)}) {
			t.Fatal("disabled without a time to disable from")
		}
	}
	first, last := ts(time.Minute), ts(3*time.Minute)
	want := *e
	want.ConsecutiveFailures, want.FailingSince, want.LastFailureAt = 3, &first, &last
	sameEndpoint(t, getEndpoint(t, w, tn.ID, e.ID), &want)

	ok := ts(4 * time.Minute)
	record(e.ID, store.WebhookResult{Success: true, At: ok})
	want.ConsecutiveFailures, want.FailingSince, want.LastSuccessAt = 0, nil, &ok
	sameEndpoint(t, getEndpoint(t, w, tn.ID, e.ID), &want)

	// The second failure qualifies, and only that call says it disabled.
	d := f.endpoint(w, tn.ID, ts(0))
	rule := func(at time.Time) store.WebhookResult {
		return store.WebhookResult{At: at, DisableIfFailingSince: ts(time.Hour), MinFailures: 2}
	}
	if record(d.ID, rule(ts(time.Minute))) {
		t.Fatal("disabled below the minimum number of failures")
	}
	if !record(d.ID, rule(ts(2*time.Minute))) {
		t.Fatal("not disabled")
	}
	got := getEndpoint(t, w, tn.ID, d.ID)
	if got.Status != domain.WebhookDisabled || got.DisabledReason != domain.WebhookReasonFailures || !got.UpdatedAt.Equal(ts(2*time.Minute)) {
		t.Fatalf("disabled endpoint = %+v", got)
	}
	if record(d.ID, rule(ts(3*time.Minute))) {
		t.Fatal("disabled twice")
	}
	if got = getEndpoint(t, w, tn.ID, d.ID); !got.UpdatedAt.Equal(ts(2*time.Minute)) || got.ConsecutiveFailures != 3 {
		t.Fatalf("after a further failure = %+v", got)
	}

	// Failing since a later time than the rule's does not qualify; the very
	// time does.
	edge := f.endpoint(w, tn.ID, ts(0))
	if record(edge.ID, store.WebhookResult{At: ts(0), DisableIfFailingSince: ts(-time.Second), MinFailures: 1}) {
		t.Fatal("disabled before the endpoint had failed long enough")
	}
	if !record(edge.ID, store.WebhookResult{At: ts(time.Minute), DisableIfFailingSince: ts(0), MinFailures: 1}) {
		t.Fatal("not disabled at the boundary")
	}

	// An endpoint an administrator disabled keeps that reason.
	off := endpoint(tn.ID, ts(0))
	off.Status, off.DisabledReason = domain.WebhookDisabled, domain.WebhookReasonAdmin
	must(t, w.CreateWebhookEndpoint(ctx, off))
	if record(off.ID, store.WebhookResult{At: ts(0), DisableIfFailingSince: ts(time.Hour), MinFailures: 1}) {
		t.Fatal("a disabled endpoint was disabled again")
	}
	if got = getEndpoint(t, w, tn.ID, off.ID); got.DisabledReason != domain.WebhookReasonAdmin {
		t.Fatalf("reason = %q", got.DisabledReason)
	}

	c := f.endpoint(w, tn.ID, ts(0))
	record(c.ID, store.WebhookResult{At: ts(0)})
	must(t, w.ClearWebhookFailures(ctx, tn.ID, c.ID))
	if got = getEndpoint(t, w, tn.ID, c.ID); got.ConsecutiveFailures != 0 || got.FailingSince != nil {
		t.Fatalf("after clearing = %+v", got)
	}
	_, err := w.RecordWebhookResult(ctx, tn.ID, "missing", store.WebhookResult{At: ts(0)})
	wantErr(t, err, domain.ErrNotFound)
	wantErr(t, w.ClearWebhookFailures(ctx, tn.ID, "missing"), domain.ErrNotFound)
}

func testWebhookDisableRace(t *testing.T, f fixture) {
	w := f.webhooks()
	tn := f.tenant("acme")
	e := f.endpoint(w, tn.ID, ts(0))
	r := store.WebhookResult{At: ts(time.Minute), DisableIfFailingSince: ts(time.Hour), MinFailures: 2}
	_, err := w.RecordWebhookResult(ctx, tn.ID, e.ID, r)
	must(t, err)

	const n = 16
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		disabled int
		errs     []error
		start    = make(chan struct{})
	)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			did, err := w.RecordWebhookResult(ctx, tn.ID, e.ID, r)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, err)
			}
			if did {
				disabled++
			}
		}()
	}
	close(start)
	wg.Wait()
	if len(errs) != 0 {
		t.Fatal(errs[0])
	}
	if got := getEndpoint(t, w, tn.ID, e.ID); disabled != 1 || got.ConsecutiveFailures != n+1 {
		t.Fatalf("%d callers disabled it, %d failures; want 1 and %d", disabled, got.ConsecutiveFailures, n+1)
	}
}
