package memory

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

var _ store.Webhooks = (*Store)(nil)

func cloneWebhookEndpoint(e *domain.WebhookEndpoint) *domain.WebhookEndpoint {
	c := *e
	c.EventTypes = slices.Clone(e.EventTypes)
	c.PreviousSecretUntil = timePtr(e.PreviousSecretUntil)
	c.FailingSince, c.LastSuccessAt, c.LastFailureAt = timePtr(e.FailingSince), timePtr(e.LastSuccessAt), timePtr(e.LastFailureAt)
	return &c
}

// webhookEndpointLocked returns the stored endpoint of exactly that tenant.
func (s *Store) webhookEndpointLocked(tenantID, id string) (*domain.WebhookEndpoint, error) {
	e := s.webhookEndpoints[id]
	if e == nil || e.TenantID != tenantID {
		return nil, domain.ErrNotFound
	}
	return e, nil
}

func (s *Store) CreateWebhookEndpoint(_ context.Context, e *domain.WebhookEndpoint) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tenants[e.TenantID]; e.TenantID != "" && !ok {
		return domain.ErrNotFound
	}
	if _, ok := s.webhookEndpoints[e.ID]; ok {
		return domain.ErrConflict
	}
	s.webhookEndpoints[e.ID] = cloneWebhookEndpoint(e)
	return nil
}

func (s *Store) GetWebhookEndpoint(_ context.Context, tenantID, id string) (*domain.WebhookEndpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.webhookEndpointLocked(tenantID, id)
	if err != nil {
		return nil, err
	}
	return cloneWebhookEndpoint(e), nil
}

func (s *Store) ListWebhookEndpoints(_ context.Context, tenantID string, p store.Page) ([]*domain.WebhookEndpoint, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*domain.WebhookEndpoint
	for _, e := range s.webhookEndpoints {
		if e.TenantID == tenantID {
			all = append(all, cloneWebhookEndpoint(e))
		}
	}
	out, total := page(all, p, func(e *domain.WebhookEndpoint) time.Time { return e.CreatedAt },
		func(e *domain.WebhookEndpoint) string { return e.ID })
	return out, total, nil
}

func (s *Store) ListActiveWebhookEndpoints(_ context.Context, tenantID string) ([]*domain.WebhookEndpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*domain.WebhookEndpoint{}
	for _, e := range s.webhookEndpoints {
		if e.Status == domain.WebhookActive && (e.TenantID == tenantID || e.TenantID == "") {
			out = append(out, cloneWebhookEndpoint(e))
		}
	}
	return out, nil
}

func (s *Store) UpdateWebhookEndpoint(_ context.Context, e *domain.WebhookEndpoint, expect time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.webhookEndpointLocked(e.TenantID, e.ID)
	if err != nil {
		return err
	}
	if stale(cur.UpdatedAt, expect) {
		return store.ErrStale
	}
	c := cloneWebhookEndpoint(e)
	cur.URL, cur.Description, cur.EventTypes = c.URL, c.Description, c.EventTypes
	cur.Secret, cur.PreviousSecret, cur.PreviousSecretUntil = c.Secret, c.PreviousSecret, c.PreviousSecretUntil
	cur.Status, cur.DisabledReason, cur.UpdatedAt = c.Status, c.DisabledReason, c.UpdatedAt
	return nil
}

func (s *Store) ClearWebhookFailures(_ context.Context, tenantID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.webhookEndpointLocked(tenantID, id)
	if err != nil {
		return err
	}
	e.ConsecutiveFailures, e.FailingSince = 0, nil
	return nil
}

func (s *Store) RecordWebhookResult(_ context.Context, tenantID, id string, r store.WebhookResult) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.webhookEndpointLocked(tenantID, id)
	if err != nil {
		return false, err
	}
	at := r.At
	if r.Success {
		e.ConsecutiveFailures, e.FailingSince, e.LastSuccessAt = 0, nil, &at
		return false, nil
	}
	e.ConsecutiveFailures++
	e.LastFailureAt = &at
	if e.FailingSince == nil {
		e.FailingSince = timePtr(&at)
	}
	if e.Status != domain.WebhookActive || r.DisableIfFailingSince.IsZero() ||
		e.FailingSince.UnixMilli() > r.DisableIfFailingSince.UnixMilli() || e.ConsecutiveFailures < r.MinFailures {
		return false, nil
	}
	// updated_at must move, so that an update made from an earlier read of the
	// endpoint is refused.
	if next := e.UpdatedAt.Add(time.Millisecond); at.UnixMilli() < next.UnixMilli() {
		at = next
	}
	e.Status, e.DisabledReason, e.UpdatedAt = domain.WebhookDisabled, domain.WebhookReasonFailures, at
	return true, nil
}

func (s *Store) DeleteWebhookEndpoint(_ context.Context, tenantID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.webhookEndpointLocked(tenantID, id); err != nil {
		return err
	}
	delete(s.webhookEndpoints, id)
	delete(s.webhookQueues, id)
	for did, d := range s.webhookDeliveries {
		if d.EndpointID == id {
			delete(s.webhookDeliveries, did)
		}
	}
	return nil
}

func cloneWebhookEvent(o *domain.WebhookEvent) *domain.WebhookEvent {
	c := *o
	return &c
}

func cloneWebhookDelivery(d *domain.WebhookDelivery) *domain.WebhookDelivery {
	c := *d
	c.FinishedAt = timePtr(d.FinishedAt)
	return &c
}

func (s *Store) AppendAuditEventWithOutbox(_ context.Context, e *domain.AuditEvent, o *domain.WebhookEvent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// Both or neither: check before writing either.
	if s.webhookOutbox[o.ID] != nil || s.auditIDs[e.ID] {
		return domain.ErrConflict
	}
	s.appendAuditLocked(e)
	s.webhookOutbox[o.ID] = cloneWebhookEvent(o)
	return nil
}

func (s *Store) ClaimWebhookEvents(_ context.Context, now, leaseUntil time.Time, token string, limit int) ([]*domain.WebhookEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var due []*domain.WebhookEvent
	for _, o := range s.webhookOutbox {
		if o.LeaseUntil.UnixMilli() < now.UnixMilli() {
			due = append(due, o)
		}
	}
	slices.SortFunc(due, func(a, b *domain.WebhookEvent) int {
		return cmp.Or(cmp.Compare(a.CreatedAt.UnixMilli(), b.CreatedAt.UnixMilli()), cmp.Compare(a.ID, b.ID))
	})
	out := []*domain.WebhookEvent{}
	for _, o := range due[:max(0, min(limit, len(due)))] {
		o.LeaseToken, o.LeaseUntil = token, leaseUntil
		out = append(out, cloneWebhookEvent(o))
	}
	return out, nil
}

func (s *Store) FanOutWebhookEvent(_ context.Context, eventID, token string, deliveries []*domain.WebhookDelivery) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o := s.webhookOutbox[eventID]; o == nil || token == "" || o.LeaseToken != token {
		return store.ErrStale
	}
	for _, d := range deliveries {
		if s.webhookDeliveries[d.ID] == nil && s.endpointOfLocked(d) {
			s.addDeliveryLocked(cloneWebhookDelivery(d))
		}
	}
	delete(s.webhookOutbox, eventID)
	return nil
}

func (s *Store) CreateWebhookDelivery(_ context.Context, d *domain.WebhookDelivery) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.endpointOfLocked(d) {
		return domain.ErrNotFound
	}
	if s.webhookDeliveries[d.ID] != nil {
		return domain.ErrConflict
	}
	s.addDeliveryLocked(cloneWebhookDelivery(d))
	return nil
}

// endpointOfLocked reports whether d's endpoint exists and is of d's tenant.
func (s *Store) endpointOfLocked(d *domain.WebhookDelivery) bool {
	_, err := s.webhookEndpointLocked(d.TenantID, d.EndpointID)
	return err == nil
}

// webhookDeliveryLocked returns the stored delivery of exactly that tenant and
// endpoint.
func (s *Store) webhookDeliveryLocked(tenantID, endpointID, id string) (*domain.WebhookDelivery, error) {
	d := s.webhookDeliveries[id]
	if d == nil || d.TenantID != tenantID || d.EndpointID != endpointID {
		return nil, domain.ErrNotFound
	}
	return d, nil
}

func (s *Store) GetWebhookDelivery(_ context.Context, tenantID, endpointID, id string) (*domain.WebhookDelivery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.webhookDeliveryLocked(tenantID, endpointID, id)
	if err != nil {
		return nil, err
	}
	return cloneWebhookDelivery(d), nil
}

func (s *Store) ListWebhookDeliveries(_ context.Context, tenantID, endpointID string, f store.WebhookDeliveryFilter, p store.Page) ([]*domain.WebhookDelivery, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*domain.WebhookDelivery
	for _, d := range s.webhookDeliveries {
		if d.TenantID == tenantID && d.EndpointID == endpointID && (f.State == "" || d.State == f.State) {
			all = append(all, cloneWebhookDelivery(d))
		}
	}
	out, total := page(all, p, func(d *domain.WebhookDelivery) time.Time { return d.CreatedAt },
		func(d *domain.WebhookDelivery) string { return d.ID })
	return out, total, nil
}

// byDueTime orders deliveries as a claim takes them.
func byDueTime(a, b *domain.WebhookDelivery) int {
	return cmp.Or(cmp.Compare(a.NextAttemptAt.UnixMilli(), b.NextAttemptAt.UnixMilli()), cmp.Compare(a.ID, b.ID))
}

// addDeliveryLocked stores d, which the caller gives away, and queues it if it
// is pending.
func (s *Store) addDeliveryLocked(d *domain.WebhookDelivery) {
	s.webhookDeliveries[d.ID] = d
	s.queueDeliveryLocked(d)
}

// changeDeliveryLocked runs change, which may set the state and the due time of
// the stored delivery d, and keeps the queue of its endpoint in order.
func (s *Store) changeDeliveryLocked(d *domain.WebhookDelivery, change func()) {
	queue := s.webhookQueues[d.EndpointID]
	if i, ok := slices.BinarySearchFunc(queue, d, byDueTime); ok {
		s.webhookQueues[d.EndpointID] = slices.Delete(queue, i, i+1)
	}
	change()
	s.queueDeliveryLocked(d)
}

func (s *Store) queueDeliveryLocked(d *domain.WebhookDelivery) {
	if d.State != domain.DeliveryPending {
		return
	}
	queue := s.webhookQueues[d.EndpointID]
	i, _ := slices.BinarySearchFunc(queue, d, byDueTime)
	s.webhookQueues[d.EndpointID] = slices.Insert(queue, i, d)
}

// ClaimWebhookDeliveries reads the head of each endpoint's queue, so that what
// is due for the tenants in skipTenants costs nothing.
func (s *Store) ClaimWebhookDeliveries(_ context.Context, now, leaseUntil time.Time, token string, limit int, skipTenants []string) ([]*domain.WebhookDelivery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.webhookClaimReads = 0
	var due []*domain.WebhookDelivery
	for _, queue := range s.webhookQueues {
		if len(queue) == 0 || slices.Contains(skipTenants, queue[0].TenantID) {
			continue
		}
		found := 0
		for _, d := range queue {
			s.webhookClaimReads++
			if found >= limit || d.NextAttemptAt.UnixMilli() > now.UnixMilli() {
				break
			}
			if d.LeaseUntil.UnixMilli() < now.UnixMilli() {
				due = append(due, d)
				found++
			}
		}
	}
	slices.SortFunc(due, byDueTime)
	out := []*domain.WebhookDelivery{}
	for _, d := range due[:max(0, min(limit, len(due)))] {
		d.LeaseToken, d.LeaseUntil = token, leaseUntil
		out = append(out, cloneWebhookDelivery(d))
	}
	return out, nil
}

func (s *Store) FinishWebhookAttempt(_ context.Context, d *domain.WebhookDelivery, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.webhookDeliveries[d.ID]
	if cur == nil || cur.State != domain.DeliveryPending || token == "" || cur.LeaseToken != token {
		return store.ErrStale
	}
	s.changeDeliveryLocked(cur, func() {
		cur.State, cur.Attempts, cur.NextAttemptAt = d.State, d.Attempts, d.NextAttemptAt
	})
	cur.LastStatus, cur.LastError = d.LastStatus, d.LastError
	cur.FinishedAt, cur.ExpiresAt = timePtr(d.FinishedAt), d.ExpiresAt
	cur.LeaseToken, cur.LeaseUntil = "", time.Time{}
	return nil
}

func (s *Store) RequeueWebhookDelivery(_ context.Context, tenantID, endpointID, id string, at, expires time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, err := s.webhookDeliveryLocked(tenantID, endpointID, id)
	if err != nil {
		return err
	}
	if d.State == domain.DeliveryPending {
		return domain.ErrConflict
	}
	s.changeDeliveryLocked(d, func() {
		d.State, d.Attempts, d.NextAttemptAt = domain.DeliveryPending, 0, at
	})
	d.FinishedAt, d.ExpiresAt = nil, expires
	d.LeaseToken, d.LeaseUntil = "", time.Time{}
	return nil
}

// deleteExpiredWebhooksLocked deletes outbox rows and deliveries that expired
// before the cutoff and returns how many.
func (s *Store) deleteExpiredWebhooksLocked(before time.Time) int {
	n := 0
	for id, o := range s.webhookOutbox {
		if o.ExpiresAt.UnixMilli() < before.UnixMilli() {
			delete(s.webhookOutbox, id)
			n++
		}
	}
	expired := func(d *domain.WebhookDelivery) bool { return d.ExpiresAt.UnixMilli() < before.UnixMilli() }
	for id, queue := range s.webhookQueues {
		s.webhookQueues[id] = slices.DeleteFunc(queue, expired)
	}
	for id, d := range s.webhookDeliveries {
		if expired(d) {
			delete(s.webhookDeliveries, id)
			n++
		}
	}
	return n
}

func (s *Store) CountUnsentWebhooks(_ context.Context, before time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, o := range s.webhookOutbox {
		if o.ExpiresAt.UnixMilli() < before.UnixMilli() {
			n++
		}
	}
	for _, d := range s.webhookDeliveries {
		if d.State == domain.DeliveryPending && d.ExpiresAt.UnixMilli() < before.UnixMilli() {
			n++
		}
	}
	return n, nil
}
