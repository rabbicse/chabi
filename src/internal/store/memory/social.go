package memory

import (
	"context"
	"slices"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

func idpKey(tenantID, provider string) string { return tenantID + "\x00" + provider }

func cloneIdentityProvider(p *domain.IdentityProvider) *domain.IdentityProvider {
	x := *p
	x.AllowedDomains = slices.Clone(p.AllowedDomains)
	// Never nil: an empty list reads back as one, as from the databases.
	x.Scopes = append([]string{}, p.Scopes...)
	return &x
}

func cloneExternalIdentity(x *domain.ExternalIdentity) *domain.ExternalIdentity {
	c := *x
	c.LastUsedAt = timePtr(x.LastUsedAt)
	return &c
}

func cloneExternalLogin(l *domain.ExternalLogin) *domain.ExternalLogin {
	c := *l
	c.UsedAt = timePtr(l.UsedAt)
	return &c
}

func (s *Store) PutIdentityProvider(_ context.Context, p *domain.IdentityProvider, cond store.PutCondition) error {
	if err := cond.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tenants[p.TenantID] == nil {
		return domain.ErrNotFound
	}
	c := cloneIdentityProvider(p)
	old := s.idps[idpKey(p.TenantID, p.Provider)]
	switch {
	case old != nil && cond.MustNotExist:
		return store.ErrStale
	case old == nil && !cond.Expect.IsZero():
		return domain.ErrNotFound
	case old != nil && stale(old.UpdatedAt, cond.Expect):
		return store.ErrStale
	}
	if old != nil {
		c.CreatedAt = old.CreatedAt
	}
	s.idps[idpKey(p.TenantID, p.Provider)] = c
	return nil
}

func (s *Store) GetIdentityProvider(_ context.Context, tenantID, provider string) (*domain.IdentityProvider, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.idps[idpKey(tenantID, provider)]
	if p == nil {
		return nil, domain.ErrNotFound
	}
	return cloneIdentityProvider(p), nil
}

func (s *Store) ListIdentityProviders(_ context.Context, tenantID string) ([]*domain.IdentityProvider, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*domain.IdentityProvider
	for _, p := range s.idps {
		if p.TenantID == tenantID {
			out = append(out, cloneIdentityProvider(p))
		}
	}
	slices.SortFunc(out, func(a, b *domain.IdentityProvider) int { return cmpString(a.Provider, b.Provider) })
	return out, nil
}

func (s *Store) DeleteIdentityProvider(_ context.Context, tenantID, provider string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.idps[idpKey(tenantID, provider)] == nil {
		return domain.ErrNotFound
	}
	delete(s.idps, idpKey(tenantID, provider))
	return nil
}

func (s *Store) CreateExternalIdentity(_ context.Context, x *domain.ExternalIdentity) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.userLocked(x.TenantID, x.UserID); err != nil {
		return err
	}
	for _, o := range s.extIdentities {
		if o.ID == x.ID || (o.TenantID == x.TenantID && o.Provider == x.Provider &&
			(o.Subject == x.Subject || o.UserID == x.UserID)) {
			return domain.ErrConflict
		}
	}
	s.extIdentities[x.ID] = cloneExternalIdentity(x)
	return nil
}

func (s *Store) GetExternalIdentity(_ context.Context, tenantID, provider, subject string) (*domain.ExternalIdentity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.extIdentities {
		if x.TenantID == tenantID && x.Provider == provider && x.Subject == subject {
			return cloneExternalIdentity(x), nil
		}
	}
	return nil, domain.ErrNotFound
}

func (s *Store) ListExternalIdentities(_ context.Context, tenantID, userID string) ([]*domain.ExternalIdentity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*domain.ExternalIdentity
	for _, x := range s.extIdentities {
		if x.TenantID == tenantID && x.UserID == userID {
			out = append(out, cloneExternalIdentity(x))
		}
	}
	slices.SortFunc(out, func(a, b *domain.ExternalIdentity) int {
		if d := a.CreatedAt.Compare(b.CreatedAt); d != 0 {
			return d
		}
		return cmpString(a.ID, b.ID)
	})
	return out, nil
}

func (s *Store) UseExternalIdentity(_ context.Context, tenantID, id, email string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.extIdentities[id]
	if x == nil || x.TenantID != tenantID {
		return domain.ErrNotFound
	}
	x.Email, x.LastUsedAt = email, timePtr(&at)
	return nil
}

func (s *Store) DeleteExternalIdentity(_ context.Context, tenantID, userID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.extIdentities[id]
	if x == nil || x.TenantID != tenantID || x.UserID != userID {
		return domain.ErrNotFound
	}
	delete(s.extIdentities, id)
	return nil
}

func (s *Store) CreateExternalLogin(_ context.Context, l *domain.ExternalLogin) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.extLogins[l.ID] != nil {
		return domain.ErrConflict
	}
	s.extLogins[l.ID] = cloneExternalLogin(l)
	return nil
}

func (s *Store) ConsumeExternalLogin(_ context.Context, id string, at time.Time) (*domain.ExternalLogin, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.extLogins[id]
	if l == nil || l.UsedAt != nil || !l.ExpiresAt.After(at) {
		return nil, domain.ErrNotFound
	}
	l.UsedAt = timePtr(&at)
	return cloneExternalLogin(l), nil
}

// deleteExpiredExternalLoginsLocked deletes logins that expired before the
// cutoff, used or not, and returns how many.
func (s *Store) deleteExpiredExternalLoginsLocked(before time.Time) int {
	n := 0
	for id, l := range s.extLogins {
		if l.ExpiresAt.Before(before) {
			delete(s.extLogins, id)
			n++
		}
	}
	return n
}
