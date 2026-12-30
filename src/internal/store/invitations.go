package store

import (
	"context"
	"errors"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// ErrInvitationBusy means that another call is accepting the invitation at this
// moment, or was stopped while it did so less than a minute ago. Only a store
// without transactions returns it, from AcceptInvitation, ResendInvitation,
// RevokeInvitation and, about the invitation to be replaced, CreateInvitation.
var ErrInvitationBusy = errors.New("invitation is being accepted")

// InvitationFilter narrows a tenant's invitations. An empty Status matches all;
// domain.InvitationPending leaves out the expired ones, which
// domain.InvitationExpired selects. Now must be set, whatever the Status:
// without it, no invitation counts as expired, and all are listed without their
// Fields.
type InvitationFilter struct {
	Status string
	Now    time.Time
}

// InvitationAcceptance is what AcceptInvitation writes. The caller has worked
// out everything in it: User is stored as it is, Fields and PasswordHash
// included, and with OPAQUE its PasswordHash must be OPAQUE.PasswordHash().
type InvitationAcceptance struct {
	InvitationID, TokenHash string
	User                    *domain.User // in the tenant of the invitation, with its address
	RoleIDs, GroupIDs       []string
	OPAQUE                  *domain.OPAQUERecord // the user's; nil with a password
	At                      time.Time
}

// Rights returns RoleIDs and GroupIDs without duplicates, in the order given,
// or domain.ErrUserGroupLimitReached if there are more than
// domain.MaxGroupsPerUser groups. Every AcceptInvitation starts with it.
func (a InvitationAcceptance) Rights() (roleIDs, groupIDs []string, err error) {
	roleIDs, groupIDs = distinct(a.RoleIDs), distinct(a.GroupIDs)
	if len(groupIDs) > domain.MaxGroupsPerUser {
		return nil, nil, domain.ErrUserGroupLimitReached
	}
	return roleIDs, groupIDs, nil
}

func distinct(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// InvitationOutcome is what AcceptInvitation reports.
type InvitationOutcome struct {
	// SkippedRoles and SkippedGroups are the IDs that name nothing in the
	// tenant any more, in the order given.
	SkippedRoles, SkippedGroups []string
	// RecoveredUserID is set only together with domain.ErrConflict, by a store
	// without transactions: an earlier attempt had created this user but not
	// closed the invitation, which is closed now.
	RecoveredUserID string
}

// Invitations is the persistence of invitations, a part of Store.
//
// A pending invitation is one with the status domain.InvitationPending, expired
// or not. At most one per address and tenant is pending, however many callers
// create at once. Closing one, by accepting, revoking or replacing it, clears
// its Fields for good, sets ClosedAt and UpdatedAt, and is final.
//
// The store sets DeleteAt, and ignores it in what it is given. No read returns
// the Fields of an invitation that has expired at the time given to the read,
// also before PurgeInvitations has cleared them. A read that is given a zero time
// returns no Fields at all.
//
// An invitation outlives the roles, the groups and the users that it names, and
// goes with its tenant.
type Invitations interface {
	// CreateInvitation stores inv as a new pending invitation: it ignores
	// Status, UserID and ClosedAt. A pending one for the same address, expired or
	// not, is closed as revoked at inv.CreatedAt, in the same transaction where
	// the store has them, and replacedID is its ID. It returns
	// domain.ErrNotFound if there is no tenant inv.TenantID, and
	// domain.ErrConflict if the ID or the token hash is used, in any tenant, or
	// if others kept inviting the same address at the same moment. It returns
	// ErrInvitationBusy, and does not store inv, while the pending one is being
	// accepted.
	CreateInvitation(ctx context.Context, inv *domain.Invitation) (replacedID string, err error)
	GetInvitation(ctx context.Context, tenantID, id string, now time.Time) (*domain.Invitation, error)
	// GetInvitationByTokenHash returns the pending invitation of any tenant that
	// has this token and expires after at; otherwise domain.ErrNotFound. The
	// caller must check the tenant.
	GetInvitationByTokenHash(ctx context.Context, hash string, at time.Time) (*domain.Invitation, error)
	ListInvitations(ctx context.Context, tenantID string, f InvitationFilter, p Page) ([]*domain.Invitation, int, error)
	// ResendInvitation writes TokenHash, ExpiresAt, Mailed, InvitedByType,
	// InvitedBy and UpdatedAt, only if the invitation is pending, expired or
	// not, and its token hash is still oldHash; otherwise domain.ErrNotFound. So
	// of two resends at once only one succeeds. If it had expired at
	// inv.UpdatedAt, its Fields are cleared and do not come back. While it is
	// being accepted, it returns ErrInvitationBusy.
	ResendInvitation(ctx context.Context, inv *domain.Invitation, oldHash string) error
	// RevokeInvitation closes a pending invitation, expired or not. Otherwise it
	// returns domain.ErrNotFound, or ErrInvitationBusy while it is being
	// accepted.
	RevokeInvitation(ctx context.Context, tenantID, id string, at time.Time) error
	// AcceptInvitation creates a.User with the roles, the groups and the OPAQUE
	// record, and closes the invitation as accepted with that user, all or
	// nothing. Of several calls for one invitation exactly one succeeds; the
	// others may get ErrInvitationBusy instead of domain.ErrNotFound. Roles
	// and groups that are not in the tenant are skipped and reported.
	//
	// It returns domain.ErrNotFound unless the invitation is in a.User.TenantID,
	// for a.User.Email, pending, has a.TokenHash and expires after a.At. It returns
	// domain.ErrConflict if the address or the user ID is taken, and
	// domain.ErrUserGroupLimitReached as Rights does; the existing user and the
	// invitation are then unchanged (but see RecoveredUserID).
	AcceptInvitation(ctx context.Context, a InvitationAcceptance) (InvitationOutcome, error)
	// PurgeInvitations clears the Fields of the invitations that have expired at
	// now, deletes those whose DeleteAt has come, and returns how many it
	// deleted, also together with an error. If clearing fails, it still deletes.
	// A store without transactions may keep an invitation that is due if it cannot
	// find out whether an acceptance that was stopped had created its user. It then
	// returns an error, and the next call tries again.
	PurgeInvitations(ctx context.Context, now time.Time) (int, error)
}
