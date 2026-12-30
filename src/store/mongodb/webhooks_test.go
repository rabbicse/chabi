package mongostore

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// TestMongoWebhookClaimsUseAnIndex: an index gives each claim its candidates in
// order, so that a claim never sorts the whole backlog.
func TestMongoWebhookClaimsUseAnIndex(t *testing.T) {
	st := newStore(t)
	for name, c := range map[string]struct {
		c *mongo.Collection
		q claimQuery
	}{
		"events":     {st.webhookOutbox, eventsDue(now, 10)},
		"deliveries": {st.webhookDeliveries, deliveriesDue(now, 10)},
	} {
		var got struct {
			Planner struct {
				Winning bson.Raw `bson:"winningPlan"`
			} `bson:"queryPlanner"`
		}
		must(t, c.c.Database().RunCommand(t.Context(), bson.D{
			eq("explain", bson.D{eq("find", c.c.Name()), eq("filter", c.q.filter), eq("sort", c.q.sort), eq("limit", c.q.limit)}),
			eq("verbosity", "queryPlanner"),
		}).Decode(&got))
		stages := planStages(got.Planner.Winning)
		if !slices.Contains(stages, "IXSCAN") || slices.Contains(stages, "SORT") {
			t.Errorf("%s: stages %v, want an index scan and no sort", name, stages)
		}
	}
}

// TestMongoWebhookClaimReadsAreBounded: however long the backlog of one tenant
// is, a claim that leaves it out does not walk through it. Nor does it walk
// through the sent or waiting deliveries of the others. MongoDB does the
// counting, for each query that the claims below made.
func TestMongoWebhookClaimReadsAreBounded(t *testing.T) {
	type query struct {
		name    string
		command bson.Raw
	}
	var mu sync.Mutex
	var queries []query
	st := newStore(t, func(command, collection string, full bson.Raw) {
		if (command == "find" || command == "aggregate") && strings.HasPrefix(collection, "webhook_") {
			mu.Lock()
			defer mu.Unlock()
			queries = append(queries, query{command, slices.Clone(full)})
		}
	})
	ctx := t.Context()
	const backlog, most = 5000, 2500
	due := map[string]*domain.WebhookEndpoint{}
	for _, id := range []string{"long", "old", "own", "later"} {
		must(t, st.CreateTenant(ctx, &domain.Tenant{ID: id, Slug: id, Name: id, Status: domain.StatusActive, CreatedAt: now, UpdatedAt: now}))
		due[id] = webhookEndpoint(id)
		must(t, st.CreateWebhookEndpoint(ctx, due[id]))
	}
	add := func(tenantID, kind, state string, n int, at time.Time) {
		t.Helper()
		var docs []any
		for i := range n {
			d := webhookDelivery(due[tenantID])
			d.ID, d.State, d.NextAttemptAt = fmt.Sprintf("%s-%s-%04d", tenantID, kind, i), state, at.Add(time.Duration(i)*time.Millisecond)
			docs = append(docs, (*webhookDeliveryDoc)(d))
		}
		_, err := st.webhookDeliveries.InsertMany(ctx, docs)
		must(t, err)
	}
	add("long", "due", domain.DeliveryPending, backlog, now)
	add("old", "sent", domain.DeliveryDelivered, backlog, now)
	add("old", "waits", domain.DeliveryPending, backlog, now.Add(24*time.Hour))
	add("old", "due", domain.DeliveryPending, 2, now.Add(time.Minute))
	add("own", "due", domain.DeliveryPending, backlog, now.Add(2*time.Minute))
	add("later", "waits", domain.DeliveryPending, backlog, now.Add(23*time.Hour))

	hour, early := now.Add(time.Hour), now.Add(-time.Hour)
	for _, c := range []struct {
		at         time.Time
		skip, want []string
	}{
		{hour, []string{"long"}, []string{"old-due-0000", "old-due-0001", "own-due-0000", "own-due-0001", "own-due-0002"}},
		{hour, []string{"long", "own"}, nil}, // the two of "old" are taken
		{early, []string{"long"}, nil},       // nothing is due yet
		{early, nil, nil},
	} {
		mu.Lock()
		queries = nil
		mu.Unlock()
		got, err := st.ClaimWebhookDeliveries(ctx, c.at, c.at.Add(time.Minute), "c", 5, c.skip)
		must(t, err)
		var ids []string
		for _, d := range got {
			ids = append(ids, d.ID)
		}
		if !slices.Equal(ids, c.want) {
			t.Errorf("skipping %v: claimed %v, want %v", c.skip, ids, c.want)
		}
		mu.Lock()
		made := slices.Clone(queries)
		mu.Unlock()
		if len(made) == 0 {
			t.Fatalf("skipping %v: no query was seen", c.skip)
		}
		read := 0
		for _, q := range made {
			command := bson.D{}
			fields, err := q.command.Elements()
			must(t, err)
			for _, f := range fields {
				// The driver adds these, and they have no place inside an explain.
				if k := f.Key(); !strings.HasPrefix(k, "$") && !slices.Contains([]string{"lsid", "txnNumber", "readConcern", "maxTimeMS"}, k) {
					command = append(command, eq(k, f.Value()))
				}
			}
			plan, err := st.webhookDeliveries.Database().RunCommand(ctx,
				bson.D{eq("explain", command), eq("verbosity", "executionStats")}).Raw()
			must(t, err)
			n := examined(plan)
			t.Logf("skipping %v: %s examined %d keys and documents", c.skip, q.name, n)
			read += n
		}
		if read > most || read < 1 && c.at.Equal(hour) { // without due ones, there may be nothing to read
			t.Errorf("skipping %v: %d keys and documents examined, want at most %d", c.skip, read, most)
		}
	}
}

// examined adds up the totals in an explained query, those of a $lookup
// included.
func examined(doc bson.Raw) (n int) {
	elems, _ := doc.Elements()
	for _, e := range elems {
		v := e.Value()
		switch {
		case e.Key() == "totalKeysExamined" || e.Key() == "totalDocsExamined":
			if total, ok := v.AsInt64OK(); ok {
				n += int(total)
			}
		case v.Type == bson.TypeEmbeddedDocument || v.Type == bson.TypeArray:
			n += examined(bson.Raw(v.Value))
		}
	}
	return n
}

// planStages returns the name of every stage in a query plan.
func planStages(doc bson.Raw) []string { return planStrings(doc, "stage") }

// planStrings returns every text with this key in a query plan.
func planStrings(doc bson.Raw, key string) []string {
	elems, _ := doc.Elements()
	var out []string
	for _, e := range elems {
		v := e.Value()
		switch v.Type {
		case bson.TypeString:
			if e.Key() == key {
				out = append(out, v.StringValue())
			}
		case bson.TypeEmbeddedDocument, bson.TypeArray:
			out = append(out, planStrings(bson.Raw(v.Value), key)...)
		}
	}
	return out
}

// TestMongoWebhookRepeatedFanOutRemovesFromAClosedEndpoint: a fan-out that
// finds its delivery already there checks the endpoint like a new one, whether
// it was closed before the fan-out looked or just after.
func TestMongoWebhookRepeatedFanOutRemovesFromAClosedEndpoint(t *testing.T) {
	var next atomic.Pointer[func()]
	st := newStore(t, func(command, collection string, _ bson.Raw) {
		if command == "insert" && collection == "webhook_deliveries" {
			if do := next.Swap(nil); do != nil {
				(*do)()
			}
		}
	})
	p := addPeople(t, st)
	ctx := t.Context()
	for name, during := range map[string]bool{"closed before": false, "closed between the check and the insert": true} {
		e := webhookEndpoint(p.tenant.ID)
		must(t, st.CreateWebhookEndpoint(ctx, e))
		d := webhookDelivery(e)
		must(t, st.CreateWebhookDelivery(ctx, d))
		closeIt := func() {
			if _, err := closeRecords(context.Background(), st.webhookEndpoints, owned(e.TenantID, e.ID)); err != nil {
				t.Errorf("%s: close: %v", name, err)
			}
		}
		if during {
			next.Store(&closeIt)
		} else {
			closeIt()
		}
		a, o := webhookRow(p.tenant.ID)
		o.LeaseToken = "fan"
		must(t, st.AppendAuditEventWithOutbox(ctx, a, o))
		must(t, st.FanOutWebhookEvent(ctx, o.ID, "fan", []*domain.WebhookDelivery{d}))
		if next.Swap(nil) != nil {
			t.Fatalf("%s: there was no insert", name)
		}
		if n := count(t, st.webhookDeliveries, bson.D{eq("_id", d.ID)}); n != 0 {
			t.Errorf("%s: the delivery of a closed endpoint is still there", name)
		}
	}
}

// TestMongoWebhookFanOutKeepsWhatItCannotCheck cancels a fan-out at the recheck
// of the endpoint. Whether the endpoint is there is unknown, so the delivery
// stays, and so does the outbox row, for the next fan-out to check again.
func TestMongoWebhookFanOutKeepsWhatItCannotCheck(t *testing.T) {
	var cancel atomic.Pointer[context.CancelFunc]
	st := newStore(t, func(command, collection string, full bson.Raw) {
		if c := cancel.Load(); c != nil && command == "find" && collection == "webhook_endpoints" && linearizable(full) {
			(*c)()
		}
	})
	p := addPeople(t, st)
	e := webhookEndpoint(p.tenant.ID)
	must(t, st.CreateWebhookEndpoint(t.Context(), e))
	a, o := webhookRow(p.tenant.ID)
	o.LeaseToken = "fan"
	must(t, st.AppendAuditEventWithOutbox(t.Context(), a, o))
	d := webhookDelivery(e)

	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	cancel.Store(&stop)
	err := st.FanOutWebhookEvent(ctx, o.ID, "fan", []*domain.WebhookDelivery{d})
	cancel.Store(nil)
	if err == nil {
		t.Fatal("the fan-out was not cancelled")
	}
	if n, rows := count(t, st.webhookDeliveries, bson.D{eq("_id", d.ID)}), count(t, st.webhookOutbox, bson.D{eq("_id", o.ID)}); n != 1 || rows != 1 {
		t.Errorf("%d deliveries and %d outbox rows, want 1 and 1", n, rows)
	}
	must(t, st.FanOutWebhookEvent(t.Context(), o.ID, "fan", []*domain.WebhookDelivery{d}))
	if n, rows := count(t, st.webhookDeliveries, bson.D{eq("_id", d.ID)}), count(t, st.webhookOutbox, bson.D{eq("_id", o.ID)}); n != 1 || rows != 0 {
		t.Errorf("after the next fan-out: %d deliveries and %d outbox rows, want 1 and 0", n, rows)
	}
}

// TestMongoWebhookClosedEndpointIsNotActive: an endpoint that is being deleted
// gets no more events.
func TestMongoWebhookClosedEndpointIsNotActive(t *testing.T) {
	st := newStore(t)
	p := addPeople(t, st)
	ctx := t.Context()
	gone, kept := webhookEndpoint(p.tenant.ID), webhookEndpoint(p.tenant.ID)
	must(t, st.CreateWebhookEndpoint(ctx, gone))
	must(t, st.CreateWebhookEndpoint(ctx, kept))
	_, err := closeRecords(ctx, st.webhookEndpoints, owned(gone.TenantID, gone.ID))
	must(t, err)
	active, err := st.ListActiveWebhookEndpoints(ctx, p.tenant.ID)
	must(t, err)
	if len(active) != 1 || active[0].ID != kept.ID {
		t.Errorf("%d active endpoints, want only the one that stays", len(active))
	}
}

// TestMongoWebhookDocKeys pins the field names that filters, updates and
// indexes use. It needs no server.
func TestMongoWebhookDocKeys(t *testing.T) {
	for name, c := range map[string]struct {
		doc  any
		want []string
	}{
		"endpoint": {&webhookEndpointDoc{}, []string{"_id", "consecutive_failures", "created_at", "description",
			"disabled_reason", "event_types", "failing_since", "last_failure_at", "last_success_at", "previous_secret",
			"previous_secret_until", "secret", "status", "tenant_id", "updated_at", "url"}},
		"event": {&webhookEventDoc{}, []string{"_id", "created_at", "expires_at", "lease_token", "lease_until",
			"payload", "tenant_id", "type"}},
		"delivery": {&webhookDeliveryDoc{}, []string{"_id", "attempts", "created_at", "endpoint_id", "event_id",
			"event_type", "expires_at", "finished_at", "last_error", "last_status", "lease_token", "lease_until",
			"next_attempt_at", "payload", "state", "tenant_id"}},
	} {
		raw, err := bson.Marshal(c.doc)
		must(t, err)
		var m bson.M
		must(t, bson.Unmarshal(raw, &m))
		if got := slices.Sorted(maps.Keys(m)); !slices.Equal(got, c.want) {
			t.Errorf("%s: keys %v, want %v", name, got, c.want)
		}
	}
}

func webhookEndpoint(tenantID string) *domain.WebhookEndpoint {
	return &domain.WebhookEndpoint{ID: security.NewID(), TenantID: tenantID, URL: "https://hooks.example/",
		EventTypes: []string{"*"}, Status: domain.WebhookActive, CreatedAt: now, UpdatedAt: now}
}

func webhookDelivery(e *domain.WebhookEndpoint) *domain.WebhookDelivery {
	return &domain.WebhookDelivery{ID: security.NewID(), EndpointID: e.ID, TenantID: e.TenantID, EventID: security.NewID(),
		EventType: "a.b", Payload: "{}", State: domain.DeliveryPending, NextAttemptAt: now, CreatedAt: now,
		ExpiresAt: now.Add(time.Hour)}
}

func webhookRow(tenantID string) (*domain.AuditEvent, *domain.WebhookEvent) {
	id := security.NewID()
	return &domain.AuditEvent{ID: id, TenantID: tenantID, Type: "a.b", CreatedAt: now},
		&domain.WebhookEvent{ID: id, TenantID: tenantID, Type: "a.b", Payload: "{}", CreatedAt: now,
			ExpiresAt: now.Add(time.Hour)}
}

// TestMongoWebhookDeliveryOnAnEndpointBeingDeleted: once deleting an endpoint
// has begun, no delivery can be added to it, neither directly nor by fan-out.
func TestMongoWebhookDeliveryOnAnEndpointBeingDeleted(t *testing.T) {
	st := newStore(t)
	p := addPeople(t, st)
	ctx := t.Context()
	for _, tenantID := range []string{p.tenant.ID, ""} {
		e := webhookEndpoint(tenantID)
		must(t, st.CreateWebhookEndpoint(ctx, e))
		_, err := closeRecords(ctx, st.webhookEndpoints, owned(e.TenantID, e.ID))
		must(t, err)
		if err := st.CreateWebhookDelivery(ctx, webhookDelivery(e)); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("tenant %q: got %v, want ErrNotFound", tenantID, err)
		}
		a, o := webhookRow(p.tenant.ID)
		o.LeaseToken = "fan"
		must(t, st.AppendAuditEventWithOutbox(ctx, a, o))
		must(t, st.FanOutWebhookEvent(ctx, o.ID, "fan", []*domain.WebhookDelivery{webhookDelivery(e)}))
		if n := count(t, st.webhookDeliveries, bson.D{eq("endpoint_id", e.ID)}); n != 0 {
			t.Errorf("tenant %q: %d deliveries were added", tenantID, n)
		}
		// Deleting again finishes what was begun.
		must(t, st.DeleteWebhookEndpoint(ctx, e.TenantID, e.ID))
	}
}

// TestMongoWebhookClaimKeepsWhatItTook cancels a claim as it takes its second
// row. It returns the row it had taken, which would otherwise wait for its
// lease to run out.
func TestMongoWebhookClaimKeepsWhatItTook(t *testing.T) {
	var cancel atomic.Pointer[context.CancelFunc]
	var takes atomic.Int32
	st := newStore(t, func(command, collection string, _ bson.Raw) {
		if c := cancel.Load(); c != nil && command == "findAndModify" && takes.Add(1) == 2 {
			(*c)()
		}
	})
	p := addPeople(t, st)
	e := webhookEndpoint(p.tenant.ID)
	must(t, st.CreateWebhookEndpoint(t.Context(), e))
	for range 3 {
		must(t, st.CreateWebhookDelivery(t.Context(), webhookDelivery(e)))
		a, o := webhookRow(p.tenant.ID)
		must(t, st.AppendAuditEventWithOutbox(t.Context(), a, o))
	}
	for name, claim := range map[string]func(context.Context) (int, error){
		"deliveries": func(ctx context.Context) (int, error) {
			got, err := st.ClaimWebhookDeliveries(ctx, now, now.Add(time.Minute), "c", 10, nil)
			return len(got), err
		},
		"events": func(ctx context.Context) (int, error) {
			got, err := st.ClaimWebhookEvents(ctx, now.Add(time.Second), now.Add(time.Minute), "c", 10)
			return len(got), err
		},
	} {
		ctx, stop := context.WithCancel(t.Context())
		takes.Store(0)
		cancel.Store(&stop)
		n, err := claim(ctx)
		cancel.Store(nil)
		stop()
		if err != nil || n != 1 {
			t.Errorf("%s: claimed %d, err=%v; want the 1 taken before the cancel", name, n, err)
		}
	}
}

// TestMongoWebhookAuditStaysWithoutOutbox: the two inserts are not one
// transaction, so the audit event stays when the outbox row is refused.
func TestMongoWebhookAuditStaysWithoutOutbox(t *testing.T) {
	st := newStore(t)
	p := addPeople(t, st)
	a, o := webhookRow(p.tenant.ID)
	must(t, insert(t.Context(), st.webhookOutbox, (*webhookEventDoc)(o)))
	if err := st.AppendAuditEventWithOutbox(t.Context(), a, o); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("got %v, want ErrConflict", err)
	}
	events, _, err := st.ListAuditEvents(t.Context(), p.tenant.ID, store.AuditFilter{}, store.Page{Limit: 10})
	must(t, err)
	if len(events) != 1 || events[0].ID != a.ID {
		t.Errorf("audit events = %v, want the one appended", events)
	}
}
