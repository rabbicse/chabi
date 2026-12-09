package memory

import (
	"bytes"
	"context"
	"slices"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
)

func cloneWebAuthnCredential(c *domain.WebAuthnCredential) *domain.WebAuthnCredential {
	x := *c
	x.CredentialID, x.PublicKey, x.AAGUID = bytes.Clone(c.CredentialID), bytes.Clone(c.PublicKey), bytes.Clone(c.AAGUID)
	x.Transports = slices.Clone(c.Transports)
	x.LastUsedAt = timePtr(c.LastUsedAt)
	return &x
}

func cloneWebAuthnChallenge(c *domain.WebAuthnChallenge) *domain.WebAuthnChallenge {
	x := *c
	x.Challenge, x.UserHandle = bytes.Clone(c.Challenge), bytes.Clone(c.UserHandle)
	x.UsedAt = timePtr(c.UsedAt)
	return &x
}

// webauthnKeyLocked returns the user's key with that ID.
func (s *Store) webauthnKeyLocked(tenantID, userID, id string) *domain.WebAuthnCredential {
	c := s.webauthn[id]
	if c == nil || c.TenantID != tenantID || c.UserID != userID {
		return nil
	}
	return c
}

// deleteWebAuthnLocked deletes the keys that match.
func (s *Store) deleteWebAuthnLocked(match func(*domain.WebAuthnCredential) bool) {
	for id, c := range s.webauthn {
		if match(c) {
			delete(s.webauthn, id)
		}
	}
}

func (s *Store) CreateWebAuthnCredential(_ context.Context, c *domain.WebAuthnCredential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.mfa[c.UserID]
	if m == nil || m.TenantID != c.TenantID || m.ID != c.MFAID || m.ConfirmedAt == nil {
		return domain.ErrNotFound
	}
	if _, err := s.userLocked(c.TenantID, c.UserID); err != nil {
		return err
	}
	for _, x := range s.webauthn {
		if x.ID == c.ID || (x.RPID == c.RPID && bytes.Equal(x.CredentialID, c.CredentialID)) {
			return domain.ErrConflict
		}
	}
	s.webauthn[c.ID] = cloneWebAuthnCredential(c)
	return nil
}

func (s *Store) ListWebAuthnCredentials(_ context.Context, tenantID, userID, mfaID string) ([]*domain.WebAuthnCredential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*domain.WebAuthnCredential
	for _, c := range s.webauthn {
		if c.TenantID == tenantID && c.UserID == userID && c.MFAID == mfaID {
			out = append(out, cloneWebAuthnCredential(c))
		}
	}
	slices.SortFunc(out, func(a, b *domain.WebAuthnCredential) int {
		if d := a.CreatedAt.Compare(b.CreatedAt); d != 0 {
			return d
		}
		return cmpString(a.ID, b.ID)
	})
	return out, nil
}

func cmpString(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func (s *Store) GetWebAuthnCredential(_ context.Context, tenantID, userID, mfaID, rpID string, credentialID []byte) (*domain.WebAuthnCredential, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.webauthn {
		if c.TenantID == tenantID && c.UserID == userID && c.MFAID == mfaID && c.RPID == rpID && bytes.Equal(c.CredentialID, credentialID) {
			return cloneWebAuthnCredential(c), nil
		}
	}
	return nil, domain.ErrNotFound
}

func (s *Store) DeleteWebAuthnCredential(_ context.Context, tenantID, userID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.webauthnKeyLocked(tenantID, userID, id) == nil {
		return domain.ErrNotFound
	}
	delete(s.webauthn, id)
	return nil
}

func (s *Store) UseWebAuthnCredential(_ context.Context, tenantID, userID, id string, oldCount, newCount uint32, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.webauthnKeyLocked(tenantID, userID, id)
	if c == nil {
		return domain.ErrNotFound
	}
	if c.SignCount != oldCount {
		return domain.ErrConflict
	}
	c.SignCount, c.LastUsedAt = newCount, timePtr(&at)
	return nil
}

func (s *Store) CreateWebAuthnChallenge(_ context.Context, c *domain.WebAuthnChallenge) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.webauthnChallenges[c.ID] != nil {
		return domain.ErrConflict
	}
	s.webauthnChallenges[c.ID] = cloneWebAuthnChallenge(c)
	return nil
}

func (s *Store) ConsumeWebAuthnChallenge(_ context.Context, id string, at time.Time) (*domain.WebAuthnChallenge, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.webauthnChallenges[id]
	if c == nil || c.UsedAt != nil || !c.ExpiresAt.After(at) {
		return nil, domain.ErrNotFound
	}
	c.UsedAt = timePtr(&at)
	return cloneWebAuthnChallenge(c), nil
}

func (s *Store) WebAuthnCredentialExists(_ context.Context, rpID string, credentialID []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.webauthn {
		if c.RPID == rpID && bytes.Equal(c.CredentialID, credentialID) {
			return true, nil
		}
	}
	return false, nil
}

// deleteExpiredWebAuthnChallengesLocked deletes challenges that expired
// before the cutoff, used or not, and returns how many.
func (s *Store) deleteExpiredWebAuthnChallengesLocked(before time.Time) int {
	n := 0
	for id, c := range s.webauthnChallenges {
		if c.ExpiresAt.Before(before) {
			delete(s.webauthnChallenges, id)
			n++
		}
	}
	return n
}
