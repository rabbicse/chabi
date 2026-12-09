package memory

import (
	"bytes"
	"context"
	"slices"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
)

func clonePasskey(k *domain.Passkey) *domain.Passkey {
	x := *k
	x.CredentialID, x.PublicKey = bytes.Clone(k.CredentialID), bytes.Clone(k.PublicKey)
	x.AAGUID, x.UserHandle = bytes.Clone(k.AAGUID), bytes.Clone(k.UserHandle)
	x.Transports = slices.Clone(k.Transports)
	x.LastUsedAt = timePtr(k.LastUsedAt)
	return &x
}

// passkeyLocked returns the user's passkey with that ID.
func (s *Store) passkeyLocked(tenantID, userID, id string) *domain.Passkey {
	k := s.passkeys[id]
	if k == nil || k.TenantID != tenantID || k.UserID != userID {
		return nil
	}
	return k
}

// passkeyByCredentialLocked returns the passkey of that pair, in any tenant.
func (s *Store) passkeyByCredentialLocked(rpID string, credentialID []byte) *domain.Passkey {
	for _, k := range s.passkeys {
		if k.RPID == rpID && bytes.Equal(k.CredentialID, credentialID) {
			return k
		}
	}
	return nil
}

// deletePasskeysLocked deletes the user's passkeys and returns how many.
func (s *Store) deletePasskeysLocked(tenantID, userID string) int {
	n := 0
	for id, k := range s.passkeys {
		if k.TenantID == tenantID && k.UserID == userID {
			delete(s.passkeys, id)
			n++
		}
	}
	return n
}

func (s *Store) CreatePasskey(_ context.Context, k *domain.Passkey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.userLocked(k.TenantID, k.UserID); err != nil {
		return err
	}
	if s.passkeys[k.ID] != nil || s.passkeyByCredentialLocked(k.RPID, k.CredentialID) != nil {
		return domain.ErrConflict
	}
	s.passkeys[k.ID] = clonePasskey(k)
	return nil
}

func (s *Store) ListPasskeys(_ context.Context, tenantID, userID string) ([]*domain.Passkey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*domain.Passkey
	for _, k := range s.passkeys {
		if k.TenantID == tenantID && k.UserID == userID {
			out = append(out, clonePasskey(k))
		}
	}
	slices.SortFunc(out, func(a, b *domain.Passkey) int {
		if d := a.CreatedAt.Compare(b.CreatedAt); d != 0 {
			return d
		}
		return cmpString(a.ID, b.ID)
	})
	return out, nil
}

func (s *Store) GetPasskeyByCredential(_ context.Context, tenantID, rpID string, credentialID []byte) (*domain.Passkey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.passkeyByCredentialLocked(rpID, credentialID)
	if k == nil || k.TenantID != tenantID {
		return nil, domain.ErrNotFound
	}
	return clonePasskey(k), nil
}

func (s *Store) DeletePasskey(_ context.Context, tenantID, userID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.passkeyLocked(tenantID, userID, id) == nil {
		return domain.ErrNotFound
	}
	delete(s.passkeys, id)
	return nil
}

func (s *Store) DeleteUserPasskeys(_ context.Context, tenantID, userID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deletePasskeysLocked(tenantID, userID), nil
}

func (s *Store) UsePasskey(_ context.Context, tenantID, userID, id string, oldCount, newCount uint32, backupState bool, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.passkeyLocked(tenantID, userID, id)
	if k == nil {
		return domain.ErrNotFound
	}
	if k.SignCount != oldCount {
		return domain.ErrConflict
	}
	k.SignCount, k.BackupState, k.LastUsedAt = newCount, backupState, timePtr(&at)
	return nil
}

func (s *Store) PasskeyCredentialExists(_ context.Context, rpID string, credentialID []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.passkeyByCredentialLocked(rpID, credentialID) != nil, nil
}
