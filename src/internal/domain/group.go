package domain

import "time"

// The limits on groups. The store holds them, in the same atomic step as the
// write, so that requests at the same time cannot pass them together.
const (
	MaxGroupsPerTenant = 500
	MaxRolesPerGroup   = 50
	MaxGroupsPerUser   = 50
)

// Group is a named set of users in one tenant who all have the group's roles.
// Its roles and members are relations of their own: changing them changes
// neither UpdatedAt nor this record's JSON.
type Group struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenant_id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// GroupRef names a group.
type GroupRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// EffectiveRole is a role that a user has, and where it comes from: Direct if
// it is assigned to the user, and Groups, the user's groups that have it. A
// role can be both. Groups is never nil.
type EffectiveRole struct {
	Role   *Role
	Direct bool
	Groups []GroupRef
}
