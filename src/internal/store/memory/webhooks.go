package memory

import (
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
		e.FailingSince.After(r.DisableIfFailingSince) || e.ConsecutiveFailures < r.MinFailures {
		return false, nil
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
	return nil
}
