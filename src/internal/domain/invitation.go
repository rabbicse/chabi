package domain

import (
	"encoding/json"
	"time"
)

// The values of Invitation.Status. InvitationExpired is never stored: StatusAt
// works it out.
const (
	InvitationPending  = "pending"
	InvitationAccepted = "accepted"
	InvitationRevoked  = "revoked"
	InvitationExpired  = "expired"
)

// InvitationRetention is how long an invitation is kept after it was accepted
// or revoked, or after it expired.
const InvitationRetention = 30 * 24 * time.Hour

// Invitation lets one person create an account in a tenant, with the roles, the
// groups and the field values that an administrator chose. An address has at
// most one pending invitation in a tenant.
type Invitation struct {
	ID       string
	TenantID string
	Email    string // normalised, as User.Email is
	Name     string
	// TokenHash is the hash of the token, which is not stored.
	TokenHash string `json:"-"`
	// RoleIDs and GroupIDs can name roles and groups that have been deleted
	// since. They are never nil when read from a store.
	RoleIDs  []string
	GroupIDs []string
	// Fields are values by the ID of the UserField, as User.Fields are. Only a
	// pending invitation that has not expired has them.
	Fields map[string]json.RawMessage `json:"-"`
	// Status is InvitationPending, InvitationAccepted or InvitationRevoked; see
	// StatusAt.
	Status string
	// InvitedByType and InvitedBy are the actor who sent it last.
	InvitedByType string
	InvitedBy     string
	// Mailed: Chabi sent the current token by mail and gave it to nobody else.
	Mailed    bool
	UserID    string // the user it created, "" until it is accepted
	ExpiresAt time.Time
	CreatedAt time.Time
	UpdatedAt time.Time
	ClosedAt  *time.Time // when it was accepted or revoked
	// DeleteAt is set by the store: InvitationRetention after ClosedAt, or after
	// ExpiresAt while it is pending.
	DeleteAt time.Time `json:"-"`
}

// StatusAt is the status at a moment: a pending invitation is expired from
// ExpiresAt on.
func (i *Invitation) StatusAt(now time.Time) string {
	if i.Status == InvitationPending && !i.ExpiresAt.After(now) {
		return InvitationExpired
	}
	return i.Status
}
