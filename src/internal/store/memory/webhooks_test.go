package memory_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
)

// The memory store writes all or nothing, as the SQL stores do in a
// transaction. The conformance suite cannot ask this of MongoDB.
func TestWebhookWritesAreAtomic(t *testing.T) {
	ctx, s := context.Background(), memory.New()
	at := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	tn := &domain.Tenant{ID: "t", Slug: "t"}
	row := &domain.WebhookEvent{ID: "ev1", TenantID: "t"}
	for _, err := range []error{
		s.CreateTenant(ctx, tn),
		s.CreateWebhookEndpoint(ctx, &domain.WebhookEndpoint{ID: "ep", TenantID: "t"}),
		s.AppendAuditEventWithOutbox(ctx, &domain.AuditEvent{ID: "ev1", TenantID: "t"}, row),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	// The outbox row is taken, so the other audit event must not be written.
	if err := s.AppendAuditEventWithOutbox(ctx, &domain.AuditEvent{ID: "ev2", TenantID: "t"}, row); err == nil {
		t.Fatal("a second outbox row with the same ID was stored")
	}
	if _, total, err := s.ListAuditEvents(ctx, "t", store.AuditFilter{}, store.Page{Limit: 10}); err != nil || total != 1 {
		t.Fatalf("audit events = %d, %v; want 1", total, err)
	}

	if _, err := s.ClaimWebhookEvents(ctx, at, at.Add(time.Minute), "mine", 1); err != nil {
		t.Fatal(err)
	}
	d := &domain.WebhookDelivery{ID: "d", EndpointID: "ep", TenantID: "t"}
	if err := s.FanOutWebhookEvent(ctx, "ev1", "other", []*domain.WebhookDelivery{d}); !errors.Is(err, store.ErrStale) {
		t.Fatalf("fan-out with another token = %v", err)
	}
	if _, err := s.GetWebhookDelivery(ctx, "t", "ep", "d"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("a refused fan-out left a delivery: %v", err)
	}
}
