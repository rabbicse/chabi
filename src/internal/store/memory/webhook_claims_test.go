package memory

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// However long the backlog of one tenant is, a claim that leaves it out does
// not walk through it. Nor does a claim walk through what waits or was sent.
func TestWebhookClaimReadsAreBounded(t *testing.T) {
	ctx, s := context.Background(), New()
	at := time.Date(2030, 1, 1, 12, 0, 0, 0, time.UTC)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	add := func(tenantID, kind, state string, n int, due time.Time) {
		t.Helper()
		for i := range n {
			must(s.CreateWebhookDelivery(ctx, &domain.WebhookDelivery{ID: fmt.Sprintf("%s-%s-%d", tenantID, kind, i),
				EndpointID: tenantID, TenantID: tenantID, State: state, NextAttemptAt: due}))
		}
	}
	const backlog, most = 5000, 20
	for _, id := range []string{"long", "other"} {
		must(s.CreateTenant(ctx, &domain.Tenant{ID: id, Slug: id}))
		must(s.CreateWebhookEndpoint(ctx, &domain.WebhookEndpoint{ID: id, TenantID: id}))
	}
	add("long", "due", domain.DeliveryPending, backlog, at)
	add("other", "sent", domain.DeliveryDelivered, backlog, at)
	add("other", "waits", domain.DeliveryPending, backlog, at.Add(time.Hour))
	add("other", "due", domain.DeliveryPending, 1, at)

	for _, c := range []struct {
		name string
		skip []string
		want int
	}{
		{"the other tenant's", []string{"long"}, 1},
		{"nothing", []string{"long"}, 0},
		{"nobody left out", nil, 5},
	} {
		got, err := s.ClaimWebhookDeliveries(ctx, at.Add(time.Second), at.Add(time.Minute), "c", 5, c.skip)
		must(err)
		if len(got) != c.want {
			t.Errorf("%s: claimed %d, want %d", c.name, len(got), c.want)
		}
		if s.webhookClaimReads < 1 || s.webhookClaimReads > most {
			t.Errorf("%s: the claim read %d deliveries, want at most %d", c.name, s.webhookClaimReads, most)
		}
	}
}
