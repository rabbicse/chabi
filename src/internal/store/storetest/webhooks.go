package storetest

import (
	"cmp"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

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
	w := f.st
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
	w := f.st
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
	w := f.st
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

	// An automatic disable is a change like any other: updated_at moves
	// forward even when the attempt's time is not later than it.
	for _, at := range []time.Time{ts(time.Minute), ts(time.Hour)} {
		ahead := f.endpoint(w, tn.ID, ts(time.Hour))
		if !record(ahead.ID, store.WebhookResult{At: at, DisableIfFailingSince: ts(2 * time.Hour), MinFailures: 1}) {
			t.Fatal("not disabled")
		}
		if got = getEndpoint(t, w, tn.ID, ahead.ID); !got.UpdatedAt.Equal(ts(time.Hour + time.Millisecond)) {
			t.Fatalf("updated_at after disabling at %v = %v", at, got.UpdatedAt)
		}
		wantErr(t, w.UpdateWebhookEndpoint(ctx, ahead, ahead.UpdatedAt), store.ErrStale)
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
	w := f.st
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

// outboxEvent is an audit event of the tenant and its outbox row.
func outboxEvent(tenantID string, at time.Time) (*domain.AuditEvent, *domain.WebhookEvent) {
	e := &domain.AuditEvent{ID: security.NewID(), TenantID: tenantID, Type: "a.b", CreatedAt: at}
	return e, &domain.WebhookEvent{ID: e.ID, TenantID: tenantID, Type: e.Type, Payload: `{"id":"` + e.ID + `"}`,
		CreatedAt: at, ExpiresAt: at.Add(7 * 24 * time.Hour)}
}

// delivery is a pending delivery to e, due at at, not stored.
func delivery(e *domain.WebhookEndpoint, at time.Time) *domain.WebhookDelivery {
	return &domain.WebhookDelivery{ID: security.NewID(), EndpointID: e.ID, TenantID: e.TenantID, EventID: security.NewID(),
		EventType: "a.b", Payload: `{"a":"b"}`, State: domain.DeliveryPending, NextAttemptAt: at, CreatedAt: at,
		ExpiresAt: at.Add(7 * 24 * time.Hour)}
}

func (f fixture) delivery(w store.Webhooks, e *domain.WebhookEndpoint, at time.Time) *domain.WebhookDelivery {
	f.t.Helper()
	d := delivery(e, at)
	must(f.t, w.CreateWebhookDelivery(ctx, d))
	return d
}

func getDelivery(t *testing.T, w store.Webhooks, d *domain.WebhookDelivery) *domain.WebhookDelivery {
	t.Helper()
	got, err := w.GetWebhookDelivery(ctx, d.TenantID, d.EndpointID, d.ID)
	must(t, err)
	return got
}

// sameDelivery compares everything but the lease.
func sameDelivery(t *testing.T, got, want *domain.WebhookDelivery) {
	t.Helper()
	if got.ID != want.ID || got.EndpointID != want.EndpointID || got.TenantID != want.TenantID || got.EventID != want.EventID ||
		got.EventType != want.EventType || got.Payload != want.Payload || got.State != want.State ||
		got.Attempts != want.Attempts || !got.NextAttemptAt.Equal(want.NextAttemptAt) || got.LastStatus != want.LastStatus ||
		got.LastError != want.LastError || !got.CreatedAt.Equal(want.CreatedAt) || !sameTime(got.FinishedAt, want.FinishedAt) ||
		!got.ExpiresAt.Equal(want.ExpiresAt) {
		t.Fatalf("got delivery %+v, want %+v", got, want)
	}
}

func claimEvents(t *testing.T, w store.Webhooks, now time.Time, token string, limit int) []*domain.WebhookEvent {
	t.Helper()
	events, err := w.ClaimWebhookEvents(ctx, now, now.Add(time.Minute), token, limit)
	must(t, err)
	return events
}

func claimDeliveries(t *testing.T, w store.Webhooks, now time.Time, token string, limit int) []*domain.WebhookDelivery {
	t.Helper()
	deliveries, err := w.ClaimWebhookDeliveries(ctx, now, now.Add(time.Minute), token, limit, nil)
	must(t, err)
	return deliveries
}

func eventIDs(events []*domain.WebhookEvent) []string {
	ids := []string{}
	for _, e := range events {
		ids = append(ids, e.ID)
	}
	return ids
}

func deliveryIDs(deliveries []*domain.WebhookDelivery) []string {
	ids := []string{}
	for _, d := range deliveries {
		ids = append(ids, d.ID)
	}
	return ids
}

func testWebhookOutbox(t *testing.T, f fixture) {
	w := f.st
	tn := f.tenant("acme")
	a1, o1 := outboxEvent(tn.ID, ts(0))
	a2, o2 := outboxEvent(tn.ID, ts(time.Second))
	a3, o3 := outboxEvent(tn.ID, ts(2*time.Second))
	o1.Payload = bigText()
	must(t, w.AppendAuditEventWithOutbox(ctx, a2, o2))
	must(t, w.AppendAuditEventWithOutbox(ctx, a3, o3))
	must(t, w.AppendAuditEventWithOutbox(ctx, a1, o1))

	listed := func() []string {
		events, _, err := f.st.ListAuditEvents(ctx, tn.ID, store.AuditFilter{}, store.Page{Limit: 10})
		must(t, err)
		return auditIDs(events)
	}
	if got := listed(); !slices.Equal(got, []string{a3.ID, a2.ID, a1.ID}) {
		t.Fatalf("audit events = %v", got)
	}
	for _, limit := range []int{0, -1} {
		if got := claimEvents(t, w, ts(time.Hour), "none", limit); len(got) != 0 {
			t.Fatalf("a claim with limit %d took %v", limit, eventIDs(got))
		}
	}
	wantErr(t, w.AppendAuditEventWithOutbox(ctx, a1, o1), domain.ErrConflict)
	wantErr(t, f.st.AppendAuditEvent(ctx, a1), domain.ErrConflict)
	// An event that is already in the trail leaves no outbox row behind.
	plain, orphan := outboxEvent(tn.ID, ts(-time.Second))
	must(t, f.st.AppendAuditEvent(ctx, plain))
	wantErr(t, w.AppendAuditEventWithOutbox(ctx, plain, orphan), domain.ErrConflict)
	// An unclaimed row holds no token, and "" is not one.
	wantErr(t, w.FanOutWebhookEvent(ctx, o1.ID, "", nil), store.ErrStale)

	now := ts(time.Hour)
	lease := now.Add(time.Minute)
	got := claimEvents(t, w, now, "t1", 2)
	if !slices.Equal(eventIDs(got), []string{o1.ID, o2.ID}) {
		t.Fatalf("claimed %v, want the two oldest", eventIDs(got))
	}
	if g := got[0]; g.TenantID != o1.TenantID || g.Type != o1.Type || g.Payload != o1.Payload || !g.CreatedAt.Equal(o1.CreatedAt) ||
		!g.ExpiresAt.Equal(o1.ExpiresAt) || g.LeaseToken != "t1" || !g.LeaseUntil.Equal(lease) {
		t.Fatalf("claimed row = %+v", g)
	}
	// Three rows, not four or five: the refused appends added none.
	if rest := claimEvents(t, w, now, "t2", 10); !slices.Equal(eventIDs(rest), []string{o3.ID}) {
		t.Fatalf("second claim = %v", eventIDs(rest))
	}
	if again := claimEvents(t, w, lease, "t3", 10); len(again) != 0 {
		t.Fatalf("claimed under a live lease: %v", eventIDs(again))
	}
	later := lease.Add(time.Millisecond)
	if again := claimEvents(t, w, later, "t4", 10); !slices.Equal(eventIDs(again), []string{o1.ID, o2.ID, o3.ID}) {
		t.Fatalf("claim after the lease = %v", eventIDs(again))
	}

	first, second := f.endpoint(w, tn.ID, ts(0)), f.endpoint(w, "", ts(0))
	d1, d2 := delivery(first, later), delivery(second, later)
	wantErr(t, w.FanOutWebhookEvent(ctx, o1.ID, "t1", []*domain.WebhookDelivery{d1, d2}), store.ErrStale)
	if again := claimEvents(t, w, later.Add(2*time.Minute), "t5", 1); !slices.Equal(eventIDs(again), []string{o1.ID}) {
		t.Fatalf("the row did not stay after a stale fan-out: %v", eventIDs(again))
	}
	must(t, w.FanOutWebhookEvent(ctx, o1.ID, "t5", []*domain.WebhookDelivery{d1, d2}))
	sameDelivery(t, getDelivery(t, w, d1), d1)
	sameDelivery(t, getDelivery(t, w, d2), d2)
	wantErr(t, w.FanOutWebhookEvent(ctx, o1.ID, "t5", nil), store.ErrStale) // the row is gone

	// A delivery that is already there is not doubled or overwritten, and one
	// for a deleted endpoint is skipped.
	gone := f.endpoint(w, tn.ID, ts(0))
	must(t, w.DeleteWebhookEndpoint(ctx, tn.ID, gone.ID))
	have, lost := f.delivery(w, first, later), delivery(gone, later)
	repeat := *have
	repeat.Payload = "changed"
	fresh := delivery(second, later)
	must(t, w.FanOutWebhookEvent(ctx, o2.ID, "t4", []*domain.WebhookDelivery{&repeat, lost, fresh}))
	sameDelivery(t, getDelivery(t, w, have), have)
	sameDelivery(t, getDelivery(t, w, fresh), fresh)
	_, err := w.GetWebhookDelivery(ctx, tn.ID, gone.ID, lost.ID)
	wantErr(t, err, domain.ErrNotFound)
	_, total, err := w.ListWebhookDeliveries(ctx, tn.ID, first.ID, store.WebhookDeliveryFilter{}, store.Page{Limit: 10})
	must(t, err)
	if total != 2 {
		t.Fatalf("deliveries of the first endpoint = %d, want 2", total)
	}
	if left := claimEvents(t, w, later.Add(time.Hour), "t6", 10); !slices.Equal(eventIDs(left), []string{o3.ID}) {
		t.Fatalf("rows left = %v", eventIDs(left))
	}
}

// claimRace claims from 8 goroutines until nothing is left and checks that
// each of the ids was claimed exactly once.
func claimRace(t *testing.T, ids []string, claim func(token string) ([]string, error)) {
	t.Helper()
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		count = map[string]int{}
		errs  []error
		start = make(chan struct{})
	)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			token := security.NewID()
			for {
				got, err := claim(token)
				mu.Lock()
				for _, id := range got {
					count[id]++
				}
				if err != nil {
					errs = append(errs, err)
				}
				mu.Unlock()
				if err != nil || len(got) == 0 {
					return
				}
			}
		}()
	}
	close(start)
	wg.Wait()
	if len(errs) != 0 {
		t.Fatal(errs[0])
	}
	for _, id := range ids {
		if count[id] != 1 {
			t.Fatalf("%s was claimed %d times", id, count[id])
		}
	}
	if len(count) != len(ids) {
		t.Fatalf("claimed %d rows, want %d", len(count), len(ids))
	}
}

func testWebhookEventClaimRace(t *testing.T, f fixture) {
	w := f.st
	tn := f.tenant("acme")
	var ids []string
	for i := range 50 {
		a, o := outboxEvent(tn.ID, ts(time.Duration(i)*time.Millisecond))
		must(t, w.AppendAuditEventWithOutbox(ctx, a, o))
		ids = append(ids, o.ID)
	}
	claimRace(t, ids, func(token string) ([]string, error) {
		events, err := w.ClaimWebhookEvents(ctx, ts(time.Hour), ts(2*time.Hour), token, 5)
		return eventIDs(events), err
	})
}

func testWebhookDeliveryClaimRace(t *testing.T, f fixture) {
	w := f.st
	e := f.endpoint(w, f.tenant("acme").ID, ts(0))
	var ids []string
	for i := range 50 {
		ids = append(ids, f.delivery(w, e, ts(time.Duration(i)*time.Millisecond)).ID)
	}
	claimRace(t, ids, func(token string) ([]string, error) {
		deliveries, err := w.ClaimWebhookDeliveries(ctx, ts(time.Hour), ts(2*time.Hour), token, 5, nil)
		return deliveryIDs(deliveries), err
	})
}

func testWebhookDeliveries(t *testing.T, f fixture) {
	w := f.st
	tn, other := f.tenant("acme"), f.tenant("other")
	e, sibling := f.endpoint(w, tn.ID, ts(0)), f.endpoint(w, tn.ID, ts(0))
	foreign, server := f.endpoint(w, other.ID, ts(0)), f.endpoint(w, "", ts(0))

	d1 := f.delivery(w, e, ts(0))
	d2 := f.delivery(w, e, ts(time.Minute))
	d3 := delivery(e, ts(2*time.Minute))
	d3.Payload = bigText()
	must(t, w.CreateWebhookDelivery(ctx, d3))
	for _, d := range []*domain.WebhookDelivery{d1, d2, d3} {
		sameDelivery(t, getDelivery(t, w, d), d)
	}
	wantErr(t, w.CreateWebhookDelivery(ctx, d1), domain.ErrConflict)
	wantErr(t, w.CreateWebhookDelivery(ctx, delivery(endpoint(tn.ID, ts(0)), ts(0))), domain.ErrNotFound)

	list := func(tenantID, endpointID, state string, after *domain.WebhookDelivery) ([]string, int) {
		t.Helper()
		p := store.Page{Limit: 10}
		if after != nil {
			p.After = &store.Cursor{CreatedAt: after.CreatedAt, ID: after.ID}
		}
		got, total, err := w.ListWebhookDeliveries(ctx, tenantID, endpointID, store.WebhookDeliveryFilter{State: state}, p)
		must(t, err)
		return deliveryIDs(got), total
	}
	if got, total := list(tn.ID, e.ID, "", nil); total != 3 || !slices.Equal(got, []string{d3.ID, d2.ID, d1.ID}) {
		t.Fatalf("list = %v total %d, want newest first", got, total)
	}
	if got, total := list(tn.ID, e.ID, "", d3); total != 3 || !slices.Equal(got, []string{d2.ID, d1.ID}) {
		t.Fatalf("list after the newest = %v total %d", got, total)
	}

	for _, limit := range []int{0, -1} {
		if got := claimDeliveries(t, w, ts(time.Hour), "none", limit); len(got) != 0 {
			t.Fatalf("a claim with limit %d took %v", limit, deliveryIDs(got))
		}
	}
	unclaimed := *d1
	unclaimed.State = domain.DeliveryFailed
	wantErr(t, w.FinishWebhookAttempt(ctx, &unclaimed, ""), store.ErrStale)
	sameDelivery(t, getDelivery(t, w, d1), d1)

	// Only what is due, the earliest first.
	got := claimDeliveries(t, w, ts(0), "c1", 10)
	if !slices.Equal(deliveryIDs(got), []string{d1.ID}) {
		t.Fatalf("claimed %v, want what is due", deliveryIDs(got))
	}
	sameDelivery(t, got[0], d1)
	if got[0].LeaseToken != "c1" || !got[0].LeaseUntil.Equal(ts(time.Minute)) {
		t.Fatalf("lease = %q until %v", got[0].LeaseToken, got[0].LeaseUntil)
	}
	if got := claimDeliveries(t, w, ts(time.Minute), "c2", 10); !slices.Equal(deliveryIDs(got), []string{d2.ID}) {
		t.Fatalf("claimed %v: a lease that ends now is live", deliveryIDs(got))
	}
	// d1's lease has run out, d2's has not.
	if got := claimDeliveries(t, w, ts(2*time.Minute), "c3", 1); !slices.Equal(deliveryIDs(got), []string{d1.ID}) {
		t.Fatalf("claimed %v, want the earliest due", deliveryIDs(got))
	}
	if got := claimDeliveries(t, w, ts(2*time.Minute), "c4", 10); !slices.Equal(deliveryIDs(got), []string{d3.ID}) {
		t.Fatalf("claimed %v, want the rest", deliveryIDs(got))
	}

	// d1 is delivered, d2 waits for another attempt, d3 has failed.
	finish := func(d *domain.WebhookDelivery, token string, change func(*domain.WebhookDelivery)) {
		t.Helper()
		change(d)
		done := *d
		// Only the outcome is written.
		done.Payload, done.EventType, done.EventID = "x", "x", "x"
		must(t, w.FinishWebhookAttempt(ctx, &done, token))
		sameDelivery(t, getDelivery(t, w, d), d)
	}
	finished := ts(3 * time.Minute)
	finish(d1, "c3", func(d *domain.WebhookDelivery) {
		d.State, d.Attempts, d.LastStatus, d.FinishedAt, d.ExpiresAt = domain.DeliveryDelivered, 1, 200, &finished, ts(8*24*time.Hour)
	})
	finish(d2, "c2", func(d *domain.WebhookDelivery) {
		d.Attempts, d.LastStatus, d.LastError, d.NextAttemptAt = 1, 500, "status", ts(time.Hour)
	})
	finish(d3, "c4", func(d *domain.WebhookDelivery) {
		d.State, d.Attempts, d.LastError, d.FinishedAt = domain.DeliveryFailed, 10, "timeout", &finished
	})
	wantErr(t, w.FinishWebhookAttempt(ctx, d1, "c3"), store.ErrStale)
	// A row that is not pending takes no result, whatever token it holds.
	held := delivery(e, ts(0))
	held.State, held.LeaseToken, held.LeaseUntil = domain.DeliveryFailed, "held", ts(time.Hour)
	must(t, w.CreateWebhookDelivery(ctx, held))
	wantErr(t, w.FinishWebhookAttempt(ctx, held, "held"), store.ErrStale)
	wantErr(t, w.FinishWebhookAttempt(ctx, delivery(e, ts(0)), "c3"), store.ErrStale)
	if got, total := list(tn.ID, e.ID, domain.DeliveryFailed, nil); total != 2 || !slices.Contains(got, d3.ID) {
		t.Fatalf("failed = %v total %d", got, total)
	}
	if got := claimDeliveries(t, w, ts(30*time.Minute), "c5", 10); len(got) != 0 {
		t.Fatalf("claimed before the next attempt: %v", deliveryIDs(got))
	}
	if got := claimDeliveries(t, w, ts(time.Hour), "c6", 10); !slices.Equal(deliveryIDs(got), []string{d2.ID}) {
		t.Fatalf("claimed %v at the next attempt", deliveryIDs(got))
	}

	// Another tenant or endpoint sees and changes nothing.
	at, expires := ts(2*time.Hour), ts(31*24*time.Hour)
	for _, c := range []struct{ tenantID, endpointID string }{
		{other.ID, e.ID}, {"", e.ID}, {tn.ID, sibling.ID}, {tn.ID, foreign.ID},
	} {
		_, err := w.GetWebhookDelivery(ctx, c.tenantID, c.endpointID, d3.ID)
		wantErr(t, err, domain.ErrNotFound)
		if got, total := list(c.tenantID, c.endpointID, "", nil); total != 0 || len(got) != 0 {
			t.Fatalf("list of %+v = %v total %d", c, got, total)
		}
		wantErr(t, w.RequeueWebhookDelivery(ctx, c.tenantID, c.endpointID, d3.ID, at, expires), domain.ErrNotFound)
		sameDelivery(t, getDelivery(t, w, d3), d3)
	}

	for _, d := range []*domain.WebhookDelivery{d3, d1} {
		must(t, w.RequeueWebhookDelivery(ctx, tn.ID, e.ID, d.ID, at, expires))
		d.State, d.Attempts, d.NextAttemptAt, d.FinishedAt, d.ExpiresAt = domain.DeliveryPending, 0, at, nil, expires
		got := getDelivery(t, w, d)
		d.LastStatus, d.LastError = got.LastStatus, got.LastError
		sameDelivery(t, got, d)
		wantErr(t, w.RequeueWebhookDelivery(ctx, tn.ID, e.ID, d.ID, at, expires), domain.ErrConflict)
	}
	claimed := deliveryIDs(claimDeliveries(t, w, at, "c7", 10))
	if !slices.Contains(claimed, d1.ID) || !slices.Contains(claimed, d3.ID) {
		t.Fatalf("requeued deliveries are not claimable: %v", claimed)
	}

	// A server-wide endpoint's deliveries are reached with "" only.
	s := f.delivery(w, server, ts(0))
	sameDelivery(t, getDelivery(t, w, s), s)
	_, err := w.GetWebhookDelivery(ctx, tn.ID, server.ID, s.ID)
	wantErr(t, err, domain.ErrNotFound)
}

func testWebhookLeaseFencesOldToken(t *testing.T, f fixture) {
	w := f.st
	e := f.endpoint(w, f.tenant("acme").ID, ts(0))
	d := f.delivery(w, e, ts(0))
	if got := claimDeliveries(t, w, ts(0), "worker-1", 1); len(got) != 1 {
		t.Fatalf("first claim = %v", deliveryIDs(got))
	}
	if got := claimDeliveries(t, w, ts(2*time.Minute), "worker-2", 1); len(got) != 1 {
		t.Fatalf("claim after the lease = %v", deliveryIDs(got))
	}
	finished := ts(2 * time.Minute)
	late := *d
	late.State, late.Attempts, late.LastError, late.FinishedAt = domain.DeliveryFailed, 7, "timeout", &finished
	wantErr(t, w.FinishWebhookAttempt(ctx, &late, "worker-1"), store.ErrStale)
	got := getDelivery(t, w, d)
	sameDelivery(t, got, d)
	if got.LeaseToken != "worker-2" {
		t.Fatalf("lease = %q", got.LeaseToken)
	}
	done := *d
	done.State, done.Attempts, done.LastStatus, done.FinishedAt = domain.DeliveryDelivered, 1, 204, &finished
	must(t, w.FinishWebhookAttempt(ctx, &done, "worker-2"))
	sameDelivery(t, getDelivery(t, w, d), &done)
}

func testWebhookDeletes(t *testing.T, f fixture) {
	w := f.st
	tn := f.tenant("acme")
	gone, kept := f.endpoint(w, tn.ID, ts(0)), f.endpoint(w, tn.ID, ts(0))
	lost, stays := f.delivery(w, gone, ts(0)), f.delivery(w, kept, ts(0))
	must(t, w.DeleteWebhookEndpoint(ctx, tn.ID, gone.ID))
	_, err := w.GetWebhookDelivery(ctx, tn.ID, gone.ID, lost.ID)
	wantErr(t, err, domain.ErrNotFound)
	sameDelivery(t, getDelivery(t, w, stays), stays)
	if got := claimDeliveries(t, w, ts(0), "c", 10); !slices.Equal(deliveryIDs(got), []string{stays.ID}) {
		t.Fatalf("claimed %v", deliveryIDs(got))
	}
}

func testWebhookExpiry(t *testing.T, f fixture) {
	w := f.st
	tn := f.tenant("acme")
	e := f.endpoint(w, tn.ID, ts(0))
	cutoff := ts(time.Hour)
	add := func(expires time.Time, state string) *domain.WebhookDelivery {
		t.Helper()
		d := delivery(e, ts(0))
		d.ExpiresAt, d.State = expires, state
		must(t, w.CreateWebhookDelivery(ctx, d))
		return d
	}
	old := []*domain.WebhookDelivery{add(ts(time.Minute), domain.DeliveryPending), add(ts(time.Minute), domain.DeliveryFailed)}
	kept := []*domain.WebhookDelivery{add(cutoff, domain.DeliveryDelivered), add(ts(2*time.Hour), domain.DeliveryPending)}
	var rows []*domain.WebhookEvent
	for _, expires := range []time.Time{ts(time.Minute), ts(2 * time.Hour)} {
		a, o := outboxEvent(tn.ID, ts(0))
		o.ExpiresAt = expires
		must(t, w.AppendAuditEventWithOutbox(ctx, a, o))
		rows = append(rows, o)
	}
	// One pending delivery and one outbox row would go unsent. The failed
	// delivery was tried, and what expires at the cutoff or later stays.
	if n, err := w.CountUnsentWebhooks(ctx, cutoff); n != 2 || err != nil {
		t.Fatalf("CountUnsentWebhooks = %d, %v, want 2", n, err)
	}
	n, err := f.st.DeleteExpired(ctx, cutoff)
	must(t, err)
	if n != 3 {
		t.Fatalf("DeleteExpired removed %d, want 3", n)
	}
	for _, d := range old {
		_, err := w.GetWebhookDelivery(ctx, tn.ID, e.ID, d.ID)
		wantErr(t, err, domain.ErrNotFound)
	}
	for _, d := range kept {
		sameDelivery(t, getDelivery(t, w, d), d)
	}
	if got := claimEvents(t, w, ts(0), "c", 10); !slices.Equal(eventIDs(got), []string{rows[1].ID}) {
		t.Fatalf("outbox rows left = %v", eventIDs(got))
	}
	if n, err := w.CountUnsentWebhooks(ctx, cutoff); n != 0 || err != nil {
		t.Fatalf("CountUnsentWebhooks after the clean-up = %d, %v, want 0", n, err)
	}
	getEndpoint(t, w, tn.ID, e.ID)
}

// bigText is 100 KiB of text with quotes, backslashes and non-ASCII runes: more
// than a MySQL TEXT column holds.
func bigText() string {
	unit := "{\"q\":\"'\\\" é € 😀 \\\\ \\n\"}\n\t"
	return strings.Repeat(unit, 100<<10/len(unit))
}

// pageByTwo walks a list two at a time and returns the IDs in the order seen.
func pageByTwo[T any](t *testing.T, at time.Time, id func(T) string, list func(store.Page) ([]T, int, error)) []string {
	t.Helper()
	seen := []string{}
	p := store.Page{Limit: 2}
	for range 10 {
		items, total, err := list(p)
		must(t, err)
		if total != 5 {
			t.Fatalf("total = %d, want 5", total)
		}
		for _, x := range items {
			seen = append(seen, id(x))
		}
		if len(items) < 2 {
			break
		}
		p.After = &store.Cursor{CreatedAt: at, ID: id(items[1])}
	}
	return seen
}

// testWebhookTiedPages: rows with one created_at are paged in ID order, none
// repeated or skipped.
func testWebhookTiedPages(t *testing.T, f fixture) {
	w := f.st
	tn := f.tenant("acme")
	var endpoints, deliveries []string
	var first *domain.WebhookEndpoint
	for range 5 {
		e := f.endpoint(w, tn.ID, ts(0))
		if first == nil {
			first = e
		}
		endpoints = append(endpoints, e.ID)
	}
	for range 5 {
		deliveries = append(deliveries, f.delivery(w, first, ts(0)).ID)
	}
	slices.Sort(endpoints)
	slices.Sort(deliveries)
	got := pageByTwo(t, ts(0), func(e *domain.WebhookEndpoint) string { return e.ID },
		func(p store.Page) ([]*domain.WebhookEndpoint, int, error) {
			return w.ListWebhookEndpoints(ctx, tn.ID, p)
		})
	if !slices.Equal(got, endpoints) {
		t.Fatalf("endpoints = %v, want %v", got, endpoints)
	}
	got = pageByTwo(t, ts(0), func(d *domain.WebhookDelivery) string { return d.ID },
		func(p store.Page) ([]*domain.WebhookDelivery, int, error) {
			return w.ListWebhookDeliveries(ctx, tn.ID, first.ID, store.WebhookDeliveryFilter{}, p)
		})
	if !slices.Equal(got, deliveries) {
		t.Fatalf("deliveries = %v, want %v", got, deliveries)
	}
}

// testWebhookClaimOrder: claims go by the time a row is due, then by ID, not
// by the order rows were made in.
func testWebhookClaimOrder(t *testing.T, f fixture) {
	w := f.st
	tn := f.tenant("acme")
	e := f.endpoint(w, tn.ID, ts(0))
	claimsToTheMillisecond(t, w, f.endpoint(w, f.tenant("precise").ID, ts(0)))
	// Put what that left aside, out of reach of the claims below.
	_, err := f.st.DeleteExpired(ctx, ts(30*24*time.Hour))
	must(t, err)

	// Due in the opposite order to their creation, two of them at each time.
	var deliveries []*domain.WebhookDelivery
	for i := range 6 {
		d := delivery(e, ts(0))
		d.CreatedAt, d.NextAttemptAt = ts(time.Duration(i)*time.Second), ts(time.Duration(3-i/2)*time.Minute)
		must(t, w.CreateWebhookDelivery(ctx, d))
		deliveries = append(deliveries, d)
	}
	slices.SortFunc(deliveries, func(a, b *domain.WebhookDelivery) int {
		return cmp.Or(a.NextAttemptAt.Compare(b.NextAttemptAt), cmp.Compare(a.ID, b.ID))
	})
	for i, want := range deliveries {
		got := claimDeliveries(t, w, ts(time.Hour), "c", 1)
		if !slices.Equal(deliveryIDs(got), []string{want.ID}) {
			t.Fatalf("claim %d = %v, want %s", i, deliveryIDs(got), want.ID)
		}
	}

	var rows []*domain.WebhookEvent
	for i := range 6 {
		a, o := outboxEvent(tn.ID, ts(time.Duration(3-i/2)*time.Minute))
		must(t, w.AppendAuditEventWithOutbox(ctx, a, o))
		rows = append(rows, o)
	}
	slices.SortFunc(rows, func(a, b *domain.WebhookEvent) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
	for i, want := range rows {
		got := claimEvents(t, w, ts(time.Hour), "c", 1)
		if !slices.Equal(eventIDs(got), []string{want.ID}) {
			t.Fatalf("event claim %d = %v, want %s", i, eventIDs(got), want.ID)
		}
	}
}

// testWebhookClaimSkipsTenants: a claim leaves out the tenants it is given, so
// that a tenant with a long backlog cannot take every claim. "" is the
// server-wide deliveries, which are left out only if it is given.
func testWebhookClaimSkipsTenants(t *testing.T, f fixture) {
	w := f.st
	a, b := f.tenant("acme").ID, f.tenant("other").ID
	add := func(tenantID string, n int, from time.Duration) []string {
		t.Helper()
		e := f.endpoint(w, tenantID, ts(0))
		ids := []string{}
		for i := range n {
			ids = append(ids, f.delivery(w, e, ts(from+time.Duration(i)*time.Second)).ID)
		}
		return ids
	}
	const limit = 5
	ofA, ofB, server := add(a, limit+2, 0), add(b, 2, time.Minute), add("", 1, 2*time.Minute)

	at := time.Hour
	for _, c := range []struct {
		name string
		skip []string
		want []string
	}{
		{"nobody", nil, ofA[:limit]},
		{"nobody, not nil", []string{}, ofA[:limit]},
		{"A", []string{a}, slices.Concat(ofB, server)},
		{"A and B", []string{a, b}, server},
		{"server-wide", []string{""}, ofA[:limit]},
		{"A and server-wide", []string{a, ""}, ofB},
		{"B and server-wide", []string{"", b}, ofA[:limit]},
		{"everybody", []string{a, b, ""}, []string{}},
		{"a stranger and A", []string{"no-such-tenant", a}, slices.Concat(ofB, server)},
	} {
		at += 2 * time.Minute // the leases of the claim before are over
		got, err := w.ClaimWebhookDeliveries(ctx, ts(at), ts(at+time.Minute), "c", limit, c.skip)
		must(t, err)
		if !slices.Equal(deliveryIDs(got), c.want) {
			t.Errorf("skipping %s: claimed %v, want %v", c.name, deliveryIDs(got), c.want)
		}
	}
	// More than the limit is due without the skip, so nothing hides behind it.
	at += 2 * time.Minute
	got, err := w.ClaimWebhookDeliveries(ctx, ts(at), ts(at+time.Minute), "c", 100, []string{""})
	must(t, err)
	if !slices.Equal(deliveryIDs(got), slices.Concat(ofA, ofB)) {
		t.Errorf("skipping server-wide: claimed %v", deliveryIDs(got))
	}
}

// testWebhookClaimBehindBacklog: a tenant that is left out has more due than
// each of store.WebhookClaimWindows, all of it before the others' deliveries. A
// claim still returns exactly the oldest due ones of the others, in order,
// whichever endpoint they belong to.
func testWebhookClaimBehindBacklog(t *testing.T, f fixture) {
	w := f.st
	long := f.endpoint(w, f.tenant("long").ID, ts(0))
	backlog := 0
	growTo := func(n int) {
		t.Helper()
		var more []*domain.WebhookDelivery
		for ; backlog < n; backlog++ {
			more = append(more, delivery(long, ts(time.Duration(backlog)*time.Millisecond)))
		}
		a, o := outboxEvent(long.TenantID, ts(0))
		o.LeaseToken = "fan"
		must(t, w.AppendAuditEventWithOutbox(ctx, a, o))
		must(t, w.FanOutWebhookEvent(ctx, o.ID, "fan", more))
	}
	b, c := f.tenant("b").ID, f.tenant("c").ID
	b1, b2, c1, server := f.endpoint(w, b, ts(0)), f.endpoint(w, b, ts(0)), f.endpoint(w, c, ts(0)), f.endpoint(w, "", ts(0))
	off := endpoint(c, ts(0))
	off.Status = domain.WebhookDisabled // its deliveries are claimed, to be ended
	must(t, w.CreateWebhookEndpoint(ctx, off))

	var due []*domain.WebhookDelivery
	for i, e := range []*domain.WebhookEndpoint{b1, b1, b2, c1, server, off, b1, b2, c1, b2, b2, server} {
		// Three are due at each time.
		due = append(due, f.delivery(w, e, ts(time.Minute+time.Duration(i/3)*time.Second)))
	}
	slices.SortFunc(due, func(a, b *domain.WebhookDelivery) int {
		return cmp.Or(a.NextAttemptAt.Compare(b.NextAttemptAt), cmp.Compare(a.ID, b.ID))
	})
	// None of these is to be claimed. One endpoint has only deliveries for later.
	sent, leased, later, only := delivery(b1, ts(0)), delivery(b1, ts(0)), delivery(c1, ts(0)), delivery(f.endpoint(w, c, ts(0)), ts(0))
	sent.State = domain.DeliveryDelivered
	leased.LeaseToken, leased.LeaseUntil = "other", ts(100*time.Hour)
	later.NextAttemptAt, only.NextAttemptAt = ts(100*time.Hour), ts(99*time.Hour)
	for _, d := range []*domain.WebhookDelivery{sent, leased, later, only} {
		must(t, w.CreateWebhookDelivery(ctx, d))
	}

	of := func(limit int, tenants ...string) []string {
		ids := []string{}
		for _, d := range due {
			if len(ids) < limit && slices.Contains(tenants, d.TenantID) {
				ids = append(ids, d.ID)
			}
		}
		return ids
	}
	tests := []struct {
		name  string
		limit int
		skip  []string
		want  []string
	}{
		{"the oldest", 1, []string{long.TenantID}, of(1, b, c, "")},
		{"two", 2, []string{long.TenantID}, of(2, b, c, "")},
		{"three", 3, []string{long.TenantID}, of(3, b, c, "")},
		{"some", 5, []string{long.TenantID}, of(5, b, c, "")},
		{"all", 200, []string{long.TenantID}, of(200, b, c, "")},
		{"not b", 5, []string{long.TenantID, b}, of(5, c, "")},
		{"not server-wide", 200, []string{"", long.TenantID}, of(200, b, c)},
		{"server-wide only", 5, []string{long.TenantID, b, c}, of(5, "")},
		{"nobody", 5, []string{long.TenantID, b, c, ""}, []string{}},
		{"no limit", 0, []string{long.TenantID}, []string{}},
	}
	at := time.Hour
	for _, window := range store.WebhookClaimWindows(1) {
		growTo(window + 10)
		for _, tc := range tests {
			at += 2 * time.Minute // the leases of the claim before are over
			got, err := w.ClaimWebhookDeliveries(ctx, ts(at), ts(at+time.Minute), "c", tc.limit, tc.skip)
			must(t, err)
			if !slices.Equal(deliveryIDs(got), tc.want) {
				t.Errorf("%s, behind %d: claimed %v, want %v", tc.name, backlog, deliveryIDs(got), tc.want)
			}
		}
	}
}

// claimsToTheMillisecond: due times and leases that differ by less than a
// millisecond are the same time.
func claimsToTheMillisecond(t *testing.T, w store.Webhooks, e *domain.WebhookEndpoint) {
	t.Helper()
	const early, late = 100 * time.Microsecond, 900 * time.Microsecond
	d := delivery(e, ts(0))
	d.NextAttemptAt = ts(late)
	must(t, w.CreateWebhookDelivery(ctx, d))
	a, o := outboxEvent(e.TenantID, ts(0))
	must(t, w.AppendAuditEventWithOutbox(ctx, a, o))

	got, err := w.ClaimWebhookDeliveries(ctx, ts(early), ts(time.Minute+early), "one", 10, nil)
	must(t, err)
	if !slices.Equal(deliveryIDs(got), []string{d.ID}) {
		t.Fatalf("claimed %v: due within this millisecond", deliveryIDs(got))
	}
	events, err := w.ClaimWebhookEvents(ctx, ts(early), ts(time.Minute+early), "one", 10)
	must(t, err)
	if !slices.Equal(eventIDs(events), []string{o.ID}) {
		t.Fatalf("claimed events %v", eventIDs(events))
	}
	if got := claimDeliveries(t, w, ts(time.Minute+late), "two", 10); len(got) != 0 {
		t.Fatalf("claimed %v in the millisecond its lease ends", deliveryIDs(got))
	}
	if got := claimEvents(t, w, ts(time.Minute+late), "two", 10); len(got) != 0 {
		t.Fatalf("claimed %v in the millisecond its lease ends", eventIDs(got))
	}
}

// testWebhookFinishClearsLease: a result ends the lease, so the old token is
// spent and the row can be claimed again as soon as it is due.
func testWebhookFinishClearsLease(t *testing.T, f fixture) {
	w := f.st
	tn := f.tenant("acme")
	e := f.endpoint(w, tn.ID, ts(0))
	d := f.delivery(w, e, ts(0))
	claim := func(token string) {
		t.Helper()
		// Always inside the first lease's minute.
		if got := claimDeliveries(t, w, ts(time.Second), token, 1); len(got) != 1 {
			t.Fatalf("claim %s = %v", token, deliveryIDs(got))
		}
	}

	claim("one")
	retry := *d
	retry.Attempts, retry.LastError = 1, "status"
	must(t, w.FinishWebhookAttempt(ctx, &retry, "one"))
	wantErr(t, w.FinishWebhookAttempt(ctx, &retry, "one"), store.ErrStale)

	claim("two")
	done := retry
	finished := ts(time.Second)
	done.State, done.Attempts, done.FinishedAt = domain.DeliveryFailed, 2, &finished
	must(t, w.FinishWebhookAttempt(ctx, &done, "two"))
	must(t, w.RequeueWebhookDelivery(ctx, tn.ID, e.ID, d.ID, ts(0), ts(time.Hour)))
	wantErr(t, w.FinishWebhookAttempt(ctx, &done, "two"), store.ErrStale)
	claim("three")
}

// testWebhookFinishedClaimRace: a claimer that records success at once, while
// others are still claiming, leaves nothing for them to take again.
func testWebhookFinishedClaimRace(t *testing.T, f fixture) {
	w := f.st
	e := f.endpoint(w, f.tenant("acme").ID, ts(0))
	var ids []string
	for i := range 50 {
		ids = append(ids, f.delivery(w, e, ts(time.Duration(i)*time.Millisecond)).ID)
	}
	claimRace(t, ids, func(token string) ([]string, error) {
		deliveries, err := w.ClaimWebhookDeliveries(ctx, ts(time.Hour), ts(2*time.Hour), token, 5, nil)
		if err != nil {
			return nil, err
		}
		for _, d := range deliveries {
			done := *d
			finished := ts(time.Hour)
			done.State, done.Attempts, done.FinishedAt = domain.DeliveryDelivered, 1, &finished
			if err := w.FinishWebhookAttempt(ctx, &done, token); err != nil {
				return nil, err
			}
		}
		return deliveryIDs(deliveries), nil
	})
}

// together runs the functions at the same moment and returns their errors in
// the same order.
func together(fns ...func() error) []error {
	var wg sync.WaitGroup
	errs := make([]error, len(fns))
	start := make(chan struct{})
	for i, fn := range fns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = fn()
		}()
	}
	close(start)
	wg.Wait()
	return errs
}

func testWebhookRequeueRace(t *testing.T, f fixture) {
	w := f.st
	tn := f.tenant("acme")
	e := f.endpoint(w, tn.ID, ts(0))
	for range 10 {
		d := delivery(e, ts(0))
		d.State = domain.DeliveryFailed
		must(t, w.CreateWebhookDelivery(ctx, d))
		requeue := func() error { return w.RequeueWebhookDelivery(ctx, tn.ID, e.ID, d.ID, ts(0), ts(time.Hour)) }
		won := 0
		for _, err := range together(slices.Repeat([]func() error{requeue}, 8)...) {
			if err == nil {
				won++
				continue
			}
			wantErr(t, err, domain.ErrConflict)
		}
		if won != 1 {
			t.Fatalf("%d callers requeued the delivery, want 1", won)
		}
	}
}

// testWebhookEndpointDeleteRace: whatever is being added while an endpoint is
// deleted, nothing of it is left to send.
func testWebhookEndpointDeleteRace(t *testing.T, f fixture) {
	w := f.st
	tn := f.tenant("acme")
	kept := f.endpoint(w, tn.ID, ts(0))
	want := []string{}
	for range 10 {
		gone := f.endpoint(w, tn.ID, ts(0))
		var rows []*domain.WebhookEvent
		for range 8 {
			a, o := outboxEvent(tn.ID, ts(0))
			must(t, w.AppendAuditEventWithOutbox(ctx, a, o))
			rows = append(rows, o)
		}
		if got := claimEvents(t, w, ts(time.Hour), "fan", len(rows)); len(got) != len(rows) {
			t.Fatalf("claimed %d rows, want %d", len(got), len(rows))
		}
		var creates, others []func() error
		for _, o := range rows {
			lost, made := delivery(gone, ts(0)), delivery(gone, ts(0))
			stays := delivery(kept, ts(0))
			want = append(want, stays.ID)
			creates = append(creates, func() error { return w.CreateWebhookDelivery(ctx, made) })
			others = append(others, func() error {
				return w.FanOutWebhookEvent(ctx, o.ID, "fan", []*domain.WebhookDelivery{lost, stays})
			})
		}
		others = append(others, func() error { return w.DeleteWebhookEndpoint(ctx, tn.ID, gone.ID) })
		errs := together(append(creates, others...)...)
		for i, err := range errs {
			if i < len(creates) && errors.Is(err, domain.ErrNotFound) {
				continue
			}
			must(t, err)
		}
	}
	got := deliveryIDs(claimDeliveries(t, w, ts(time.Hour), "c", 1000))
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("%d deliveries can be claimed, want the %d of the endpoint that stays", len(got), len(want))
	}
}

// testWebhookDeliveryTenant: a delivery belongs to its endpoint's tenant.
func testWebhookDeliveryTenant(t *testing.T, f fixture) {
	w := f.st
	a, b := f.tenant("a"), f.tenant("b")
	inA, server := f.endpoint(w, a.ID, ts(0)), f.endpoint(w, "", ts(0))
	row, o := outboxEvent(a.ID, ts(0))
	must(t, w.AppendAuditEventWithOutbox(ctx, row, o))
	claimEvents(t, w, ts(time.Hour), "fan", 1)

	var wrong []*domain.WebhookDelivery
	for _, c := range []struct {
		e        *domain.WebhookEndpoint
		tenantID string
	}{{inA, b.ID}, {inA, ""}, {server, a.ID}} {
		d := delivery(c.e, ts(0))
		d.TenantID = c.tenantID
		wantErr(t, w.CreateWebhookDelivery(ctx, d), domain.ErrNotFound)
		d = delivery(c.e, ts(0))
		d.TenantID = c.tenantID
		wrong = append(wrong, d)
	}
	right := delivery(inA, ts(0))
	all := append(wrong, right)
	slices.SortFunc(all, func(a, b *domain.WebhookDelivery) int { return cmp.Compare(b.EndpointID, a.EndpointID) })
	given := slices.Clone(all)
	must(t, w.FanOutWebhookEvent(ctx, o.ID, "fan", all))
	if !slices.Equal(all, given) {
		t.Fatal("the fan-out reordered the caller's deliveries")
	}
	if got := claimDeliveries(t, w, ts(time.Hour), "c", 10); !slices.Equal(deliveryIDs(got), []string{right.ID}) {
		t.Fatalf("claimable = %v, want only the delivery of the endpoint's tenant", deliveryIDs(got))
	}
}

// testWebhookDeleteDuringExpiry: an endpoint is deleted while its expired
// deliveries are being swept. The two take the rows in different orders, which
// a database may answer with a deadlock. Neither call may fail.
func testWebhookDeleteDuringExpiry(t *testing.T, f fixture) {
	w := f.st
	tn := f.tenant("acme")
	const n = 300
	for round := range 3 {
		e := f.endpoint(w, tn.ID, ts(0))
		for i := range n {
			d := delivery(e, ts(time.Duration(i)*time.Millisecond))
			// 7 has no factor in common with n: every delivery gets its own
			// expiry, in another order than they were made.
			d.ExpiresAt = ts(time.Duration(i*7%n) * time.Second)
			must(t, w.CreateWebhookDelivery(ctx, d))
		}
		errs := together(
			func() error { _, err := f.st.DeleteExpired(ctx, ts(time.Hour)); return err },
			func() error { return w.DeleteWebhookEndpoint(ctx, tn.ID, e.ID) },
		)
		for i, err := range errs {
			if err != nil {
				t.Fatalf("round %d, call %d: %v", round, i, err)
			}
		}
		_, err := w.GetWebhookEndpoint(ctx, tn.ID, e.ID)
		wantErr(t, err, domain.ErrNotFound)
		_, total, err := w.ListWebhookDeliveries(ctx, tn.ID, e.ID, store.WebhookDeliveryFilter{}, store.Page{Limit: 1})
		must(t, err)
		if left := claimDeliveries(t, w, ts(time.Hour), "c", n); total != 0 || len(left) != 0 {
			t.Fatalf("round %d: %d deliveries left, %d claimable", round, total, len(left))
		}
	}
}
