package memory

import (
	"context"
	"slices"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

func cloneSSO(x *domain.SSOSession) *domain.SSOSession {
	c := *x
	c.EndedAt = timePtr(x.EndedAt)
	c.AuthMethods = slices.Clone(x.AuthMethods)
	return &c
}

func (s *Store) CreateSSOSession(_ context.Context, x *domain.SSOSession) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u, a := s.users[x.UserID], s.apps[x.ApplicationID]
	if u == nil || u.TenantID != x.TenantID || a == nil || a.TenantID != x.TenantID {
		return domain.ErrNotFound
	}
	if s.sso[x.ID] != nil || s.ssoByHash[x.TokenHash] != nil {
		return domain.ErrConflict
	}
	c := cloneSSO(x)
	s.sso[c.ID], s.ssoByHash[c.TokenHash] = c, c
	return nil
}

func (s *Store) GetSSOSession(_ context.Context, tenantID, id string) (*domain.SSOSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.sso[id]
	if x == nil || x.TenantID != tenantID {
		return nil, domain.ErrNotFound
	}
	return cloneSSO(x), nil
}

func (s *Store) GetSSOSessionByHash(_ context.Context, tenantID, tokenHash string) (*domain.SSOSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.ssoByHash[tokenHash]
	if x == nil || x.TenantID != tenantID {
		return nil, domain.ErrNotFound
	}
	return cloneSSO(x), nil
}

// usableSSOLocked returns the shared sign-in if it is in the tenant, has the
// token hash and has not ended.
func (s *Store) usableSSOLocked(tenantID, id, tokenHash string) *domain.SSOSession {
	x := s.sso[id]
	if x == nil || x.TenantID != tenantID || x.TokenHash != tokenHash || x.EndedAt != nil {
		return nil
	}
	return x
}

func (s *Store) TouchSSOSession(_ context.Context, tenantID, id, tokenHash string, lastUsed time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.usableSSOLocked(tenantID, id, tokenHash)
	if x == nil {
		return domain.ErrConflict
	}
	if lastUsed.After(x.LastUsedAt) {
		x.LastUsedAt = lastUsed
	}
	return nil
}

func (s *Store) RenewSSOSession(_ context.Context, x *domain.SSOSession, oldTokenHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.usableSSOLocked(x.TenantID, x.ID, oldTokenHash)
	if cur == nil || cur.UserID != x.UserID || cur.ApplicationID != x.ApplicationID {
		return domain.ErrConflict
	}
	if taken := s.ssoByHash[x.TokenHash]; taken != nil && taken != cur {
		return domain.ErrConflict
	}
	delete(s.ssoByHash, cur.TokenHash)
	cur.TokenHash, cur.SecurityStamp, cur.AuthTime = x.TokenHash, x.SecurityStamp, x.AuthTime
	cur.LastUsedAt, cur.ExpiresAt = x.LastUsedAt, x.ExpiresAt
	cur.AuthMethods = slices.Clone(x.AuthMethods)
	s.ssoByHash[cur.TokenHash] = cur
	return nil
}

// ssoMatches reports whether f selects a shared sign-in, or a session's link
// to one, with these IDs.
func ssoMatches(f store.SSOFilter, id, userID string) bool {
	switch {
	case id == "":
		return false // an ordinary session
	case f.ID != "":
		return id == f.ID
	case f.UserID != "":
		return userID == f.UserID
	}
	return f.All
}

func (s *Store) EndSSOSessions(_ context.Context, tenantID string, f store.SSOFilter, at time.Time) (int, error) {
	if err := f.Validate(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, x := range s.sso {
		if x.TenantID == tenantID && x.EndedAt == nil && ssoMatches(f, x.ID, x.UserID) {
			x.EndedAt = timePtr(&at)
			n++
		}
	}
	return n, nil
}

func (s *Store) RevokeSSOSessions(_ context.Context, tenantID string, f store.SSOFilter, at time.Time) (int, error) {
	if err := f.Validate(); err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, x := range s.sessions {
		if x.TenantID == tenantID && x.RevokedAt == nil && ssoMatches(f, x.SSOSessionID, x.UserID) {
			x.RevokedAt = timePtr(&at)
			n++
		}
	}
	return n, nil
}

func (s *Store) CheckSSOSession(_ context.Context, tenantID, userID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.sso[id]
	if x == nil || x.TenantID != tenantID || x.UserID != userID || x.EndedAt != nil {
		return domain.ErrNotFound
	}
	return nil
}

// deleteSSOLocked deletes the shared sign-ins that match, and returns how many.
func (s *Store) deleteSSOLocked(match func(*domain.SSOSession) bool) int {
	n := 0
	for id, x := range s.sso {
		if match(x) {
			delete(s.sso, id)
			delete(s.ssoByHash, x.TokenHash)
			n++
		}
	}
	return n
}

// deleteExpiredSSOLocked deletes shared sign-ins that expired before the
// cutoff and that no session links to, even a revoked one.
func (s *Store) deleteExpiredSSOLocked(before time.Time) int {
	linked := map[string]bool{}
	for _, x := range s.sessions {
		linked[x.SSOSessionID] = true
	}
	return s.deleteSSOLocked(func(x *domain.SSOSession) bool { return x.ExpiresAt.Before(before) && !linked[x.ID] })
}
