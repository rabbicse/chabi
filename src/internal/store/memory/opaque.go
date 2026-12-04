package memory

import (
	"bytes"
	"context"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

func opaqueKey(tenantID, userID string) string { return tenantID + "/" + userID }

func cloneOPAQUERecord(r *domain.OPAQUERecord) *domain.OPAQUERecord {
	c := *r
	c.Record = bytes.Clone(r.Record)
	return &c
}

func cloneOPAQUELogin(l *domain.OPAQUELogin) *domain.OPAQUELogin {
	c := *l
	c.UsedAt = timePtr(l.UsedAt)
	return &c
}

func (s *Store) SetOPAQUERecord(_ context.Context, r *domain.OPAQUERecord, updatedAt, expect time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.userLocked(r.TenantID, r.UserID)
	if err != nil {
		return err
	}
	if stale(u.UpdatedAt, expect) {
		return store.ErrStale
	}
	s.opaque[opaqueKey(r.TenantID, r.UserID)] = cloneOPAQUERecord(r)
	u.PasswordHash, u.UpdatedAt = r.PasswordHash(), updatedAt
	return nil
}

func (s *Store) GetOPAQUERecord(_ context.Context, tenantID, userID string) (*domain.OPAQUERecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.opaque[opaqueKey(tenantID, userID)]
	if r == nil {
		return nil, domain.ErrNotFound
	}
	return cloneOPAQUERecord(r), nil
}

func (s *Store) CreateOPAQUELogin(_ context.Context, l *domain.OPAQUELogin) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.opaqueLogins[l.ID] != nil {
		return domain.ErrConflict
	}
	s.opaqueLogins[l.ID] = cloneOPAQUELogin(l)
	return nil
}

func (s *Store) ConsumeOPAQUELogin(_ context.Context, id string, at time.Time) (*domain.OPAQUELogin, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.opaqueLogins[id]
	if l == nil || l.UsedAt != nil || !l.ExpiresAt.After(at) {
		return nil, domain.ErrNotFound
	}
	l.UsedAt = timePtr(&at)
	return cloneOPAQUELogin(l), nil
}

// deleteExpiredOPAQUELoginsLocked deletes logins that expired before the
// cutoff, used or not, and returns how many.
func (s *Store) deleteExpiredOPAQUELoginsLocked(before time.Time) int {
	n := 0
	for id, l := range s.opaqueLogins {
		if l.ExpiresAt.Before(before) {
			delete(s.opaqueLogins, id)
			n++
		}
	}
	return n
}
