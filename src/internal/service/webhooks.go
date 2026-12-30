// Webhooks post audit events to endpoints that a tenant administrator, or the
// root administrator for the whole server, registered. They are off unless
// Options.WebhookKey is set. New, not independently reviewed.
package service

import (
	"encoding/binary"
	"time"

	"github.com/rabbicse/chabi/src/internal/security"
)

const (
	// webhookMaxEndpoints is per tenant, and again for the server-wide ones.
	// It is approximate: the count is read before the create, so creates that
	// run at the same time can exceed it by a few.
	webhookMaxEndpoints = 10
	webhookMaxFilters   = 50
	// webhookMaxFilterLength keeps a filter list small enough to store on
	// every database.
	webhookMaxFilterLength = 100
	webhookMaxURL          = 2048

	webhookLease       = time.Minute
	webhookBatch       = 20
	webhookParallel    = 8
	webhookMaxAttempts = 10

	webhookDisableAfter       = 24 * time.Hour
	webhookDisableMinFailures = 5

	webhookKeepDelivered   = 7 * 24 * time.Hour
	webhookKeepFailed      = 30 * 24 * time.Hour
	webhookEventTTL        = 7 * 24 * time.Hour
	webhookRotationOverlap = 24 * time.Hour
)

// webhookBackoff[n-1] is the wait after the n-th failed attempt.
var webhookBackoff = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour,
	2 * time.Hour, 4 * time.Hour, 4 * time.Hour, 6 * time.Hour, 6 * time.Hour}

// defaultWebhookJitter lengthens d by up to a tenth, so that deliveries that
// failed together are not all retried together.
func defaultWebhookJitter(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	n := binary.BigEndian.Uint64(security.RandomBytes(8))
	return d + time.Duration(n%uint64(d/10+1))
}

// WebhooksEnabled reports whether webhooks are on.
func (s *Service) WebhooksEnabled() bool { return s.webhookVault != nil }
