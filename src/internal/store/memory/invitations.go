package memory

import (
	"context"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

var _ store.Invitations = (*Store)(nil)

func cloneInvitation(i *domain.Invitation) *domain.Invitation {
	c := *i
	c.RoleIDs = append([]string{}, i.RoleIDs...)
	c.GroupIDs = append([]string{}, i.GroupIDs...)
	c.Fields = cloneFieldValues(i.Fields)
	c.ClosedAt = timePtr(i.ClosedAt)
	return &c
}

// readInvitation is the copy a read returns: without the fields if it has
// expired, or if the reader gave no time to tell.
func readInvitation(i *domain.Invitation, now time.Time) *domain.Invitation {
	c := cloneInvitation(i)
	if now.IsZero() || c.StatusAt(now) == domain.InvitationExpired {
		c.Fields = nil
	}
	return c
}

func closeInvitation(i *domain.Invitation, status, userID string, at time.Time) {
	i.Status, i.UserID, i.Fields = status, userID, nil
	i.ClosedAt, i.UpdatedAt, i.DeleteAt = timePtr(&at), at, at.Add(domain.InvitationRetention)
}

// pendingInvitationLocked returns the tenant's invitation if it is pending,
// expired or not.
func (s *Store) pendingInvitationLocked(tenantID, id string) (*domain.Invitation, error) {
	i, ok := s.invitations[id]
	if !ok || i.TenantID != tenantID || i.Status != domain.InvitationPending {
		return nil, domain.ErrNotFound
	}
	return i, nil
}

// invitationHashUsedLocked reports whether an invitation other than id has the
// token hash.
func (s *Store) invitationHashUsedLocked(hash, id string) bool {
	for _, x := range s.invitations {
		if x.TokenHash == hash && x.ID != id {
			return true
		}
	}
	return false
}

func (s *Store) CreateInvitation(_ context.Context, inv *domain.Invitation) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tenants[inv.TenantID]; !ok {
		return "", domain.ErrNotFound
	}
	if _, ok := s.invitations[inv.ID]; ok || s.invitationHashUsedLocked(inv.TokenHash, inv.ID) {
		return "", domain.ErrConflict
	}
	replaced := ""
	for _, x := range s.invitations {
		if x.TenantID == inv.TenantID && x.Email == inv.Email && x.Status == domain.InvitationPending {
			closeInvitation(x, domain.InvitationRevoked, "", inv.CreatedAt)
			replaced = x.ID
		}
	}
	c := cloneInvitation(inv)
	c.Status, c.UserID, c.ClosedAt = domain.InvitationPending, "", nil
	c.DeleteAt = c.ExpiresAt.Add(domain.InvitationRetention)
	s.invitations[c.ID] = c
	return replaced, nil
}

func (s *Store) GetInvitation(_ context.Context, tenantID, id string, now time.Time) (*domain.Invitation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.invitations[id]
	if !ok || i.TenantID != tenantID {
		return nil, domain.ErrNotFound
	}
	return readInvitation(i, now), nil
}

func (s *Store) GetInvitationByTokenHash(_ context.Context, hash string, at time.Time) (*domain.Invitation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, i := range s.invitations {
		if i.TokenHash == hash && i.StatusAt(at) == domain.InvitationPending {
			return readInvitation(i, at), nil
		}
	}
	return nil, domain.ErrNotFound
}

func (s *Store) ListInvitations(_ context.Context, tenantID string, f store.InvitationFilter, p store.Page) ([]*domain.Invitation, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []*domain.Invitation
	for _, i := range s.invitations {
		if i.TenantID == tenantID && (f.Status == "" || i.StatusAt(f.Now) == f.Status) {
			all = append(all, readInvitation(i, f.Now))
		}
	}
	out, total := page(all, p, func(i *domain.Invitation) time.Time { return i.CreatedAt }, func(i *domain.Invitation) string { return i.ID })
	return out, total, nil
}

func (s *Store) ResendInvitation(_ context.Context, inv *domain.Invitation, oldHash string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, err := s.pendingInvitationLocked(inv.TenantID, inv.ID)
	if err != nil {
		return err
	}
	if i.TokenHash != oldHash {
		return domain.ErrNotFound
	}
	if s.invitationHashUsedLocked(inv.TokenHash, inv.ID) {
		return domain.ErrConflict
	}
	if i.StatusAt(inv.UpdatedAt) == domain.InvitationExpired {
		i.Fields = nil
	}
	i.TokenHash, i.ExpiresAt, i.Mailed = inv.TokenHash, inv.ExpiresAt, inv.Mailed
	i.InvitedByType, i.InvitedBy, i.UpdatedAt = inv.InvitedByType, inv.InvitedBy, inv.UpdatedAt
	i.DeleteAt = inv.ExpiresAt.Add(domain.InvitationRetention)
	return nil
}

func (s *Store) RevokeInvitation(_ context.Context, tenantID, id string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	i, err := s.pendingInvitationLocked(tenantID, id)
	if err != nil {
		return err
	}
	closeInvitation(i, domain.InvitationRevoked, "", at)
	return nil
}

func (s *Store) AcceptInvitation(_ context.Context, a store.InvitationAcceptance) (store.InvitationOutcome, error) {
	var out store.InvitationOutcome
	roleIDs, groupIDs, err := a.Rights()
	if err != nil {
		return out, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, err := s.pendingInvitationLocked(a.User.TenantID, a.InvitationID)
	if err != nil {
		return out, err
	}
	if i.Email != a.User.Email || i.TokenHash != a.TokenHash || !i.ExpiresAt.After(a.At) {
		return out, domain.ErrNotFound
	}
	if err := s.createUserLocked(a.User); err != nil {
		return out, err
	}
	roles, groups := map[string]bool{}, map[string]bool{}
	for _, id := range roleIDs {
		if _, err := s.roleLocked(a.User.TenantID, id); err != nil {
			out.SkippedRoles = append(out.SkippedRoles, id)
			continue
		}
		roles[id] = true
	}
	for _, id := range groupIDs {
		if _, err := s.groupLocked(a.User.TenantID, id); err != nil {
			out.SkippedGroups = append(out.SkippedGroups, id)
			continue
		}
		groups[id] = true
	}
	s.userRoles[a.User.ID], s.userGroups[a.User.ID] = roles, groups
	if a.OPAQUE != nil {
		s.opaque[opaqueKey(a.User.TenantID, a.User.ID)] = cloneOPAQUERecord(a.OPAQUE)
	}
	closeInvitation(i, domain.InvitationAccepted, a.User.ID, a.At)
	return out, nil
}

func (s *Store) PurgeInvitations(_ context.Context, now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for id, i := range s.invitations {
		if !i.DeleteAt.After(now) {
			delete(s.invitations, id)
			n++
		} else if i.StatusAt(now) == domain.InvitationExpired {
			i.Fields = nil
		}
	}
	return n, nil
}
