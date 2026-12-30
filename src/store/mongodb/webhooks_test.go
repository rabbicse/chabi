package mongostore

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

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
			got, err := st.ClaimWebhookDeliveries(ctx, now, now.Add(time.Minute), "c", 10)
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
