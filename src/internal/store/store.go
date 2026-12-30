// Package store defines the persistence contract the identity core depends on.
// Implementations live in subpackages; none of them leak into domain logic.
package store

import (
	"context"
	"errors"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// Page selects part of a newest-first list (created_at descending, ties by ID
// ascending). Limit 0 means no limit. With After set, the page starts just
// past that position (keyset paging) and Offset must be 0; the total still
// counts every match.
type Page struct {
	Limit  int
	Offset int
	After  *Cursor
}

// Cursor is a position in a newest-first list: the created_at and ID of the
// last item already seen. The item need not still exist.
type Cursor struct {
	CreatedAt time.Time
	ID        string
}

// SSOFilter selects shared sign-ins in one tenant. Exactly one field must be
// set, so that an empty ID can never select the whole tenant.
type SSOFilter struct {
	ID     string
	UserID string
	All    bool
}

// ErrStale is returned by a conditional write whose expected updated_at no
// longer matches the stored record: someone else changed it in between.
var ErrStale = domain.E(domain.KindPreconditionFailed, "precondition_failed", "the resource was changed by another request")

// ErrInvalidPutCondition is returned for a PutCondition that sets both
// fields.
var ErrInvalidPutCondition = domain.E(domain.KindInvalid, "invalid_put_condition", "a put cannot both expect a version and require that none exists")

// PutCondition makes PutIdentityProvider conditional. The zero value writes
// unconditionally. With Expect set, the provider must exist with that
// updated_at (compared in milliseconds), otherwise ErrStale, or
// domain.ErrNotFound if there is none. With MustNotExist, an existing provider
// is ErrStale. Setting both is invalid: every store refuses it with
// ErrInvalidPutCondition before reading or writing anything.
type PutCondition struct {
	Expect       time.Time
	MustNotExist bool
}

// Validate returns ErrInvalidPutCondition if both fields are set.
func (c PutCondition) Validate() error {
	if c.MustNotExist && !c.Expect.IsZero() {
		return ErrInvalidPutCondition
	}
	return nil
}

// ErrInvalidSSOFilter means that an SSOFilter did not set exactly one field.
var ErrInvalidSSOFilter = errors.New("store: an SSOFilter must set exactly one field")

// Validate returns ErrInvalidSSOFilter unless exactly one field is set.
func (f SSOFilter) Validate() error {
	n := 0
	for _, set := range []bool{f.ID != "", f.UserID != "", f.All} {
		if set {
			n++
		}
	}
	if n != 1 {
		return ErrInvalidSSOFilter
	}
	return nil
}

type UserFilter struct {
	Email  string
	Status string
}

type SessionFilter struct {
	UserID     string
	ActiveOnly bool
	Now        time.Time
}

// AuditFilter narrows a tenant's audit events; a zero field matches all. From
// is inclusive and Until exclusive; a zero time leaves that side open.
type AuditFilter struct {
	Type    string
	ActorID string
	From    time.Time
	Until   time.Time
}

// WebhookResult is the outcome of one delivery attempt, as
// RecordWebhookResult applies it to the endpoint. A failure disables an active
// endpoint that has been failing since DisableIfFailingSince or longer and has
// MinFailures or more in a row; a zero DisableIfFailingSince never does.
type WebhookResult struct {
	Success               bool
	At                    time.Time
	DisableIfFailingSince time.Time
	MinFailures           int
}

// WebhookDeliveryFilter narrows an endpoint's deliveries; a zero field
// matches all.
type WebhookDeliveryFilter struct {
	State string
}

// WebhookClaimWindows bounds what a claim that leaves out tenants reads. A
// database looks for limit candidates among this many of the oldest due
// deliveries, first a few and then more. If those are not enough, it reads the
// oldest due ones of each endpoint of the other tenants. The work then grows with
// the number of endpoints, and never with the backlog of a tenant. The second
// look costs less than asking for each endpoint when there are many endpoints and
// the backlog is short.
func WebhookClaimWindows(limit int) []int { return []int{max(limit, 100), max(limit, 500)} }

// Webhooks is the persistence of webhooks, a part of Store.
//
// Every method that takes a tenant ID matches it exactly: "" selects
// server-wide records only, never a tenant's, and the other way round.
//
// Times, leases and due times included, are kept and compared to the
// millisecond. A lease token is never "": a write made with "" is ErrStale.
type Webhooks interface {
	// CreateWebhookEndpoint returns domain.ErrNotFound if e.TenantID is set
	// and there is no such tenant, and domain.ErrConflict on a duplicate ID. It
	// enforces no limit on the number of endpoints: the service counts before
	// it creates, so its limit of 10 is approximate under concurrent creates.
	CreateWebhookEndpoint(ctx context.Context, e *domain.WebhookEndpoint) error
	GetWebhookEndpoint(ctx context.Context, tenantID, id string) (*domain.WebhookEndpoint, error)
	ListWebhookEndpoints(ctx context.Context, tenantID string, p Page) ([]*domain.WebhookEndpoint, int, error)
	// ListActiveWebhookEndpoints returns the active endpoints of the tenant
	// and the active server-wide ones.
	ListActiveWebhookEndpoints(ctx context.Context, tenantID string) ([]*domain.WebhookEndpoint, error)
	// UpdateWebhookEndpoint writes URL, Description, EventTypes, Secret,
	// PreviousSecret, PreviousSecretUntil, Status, DisabledReason and
	// UpdatedAt, never the failure fields. It is compare-and-swap on expect,
	// as the updates of Store are.
	UpdateWebhookEndpoint(ctx context.Context, e *domain.WebhookEndpoint, expect time.Time) error
	// ClearWebhookFailures zeroes ConsecutiveFailures and FailingSince.
	ClearWebhookFailures(ctx context.Context, tenantID, id string) error
	// RecordWebhookResult applies one attempt. A success zeroes
	// ConsecutiveFailures, clears FailingSince and sets LastSuccessAt. A
	// failure counts up atomically, sets FailingSince if empty and
	// LastFailureAt, and then disables the endpoint as WebhookResult says, in
	// one conditional write that also sets UpdatedAt to the later of At and
	// the old UpdatedAt plus a millisecond. disabled is true for exactly the
	// caller whose write did that.
	RecordWebhookResult(ctx context.Context, tenantID, id string, r WebhookResult) (disabled bool, err error)
	// DeleteWebhookEndpoint also deletes the endpoint's deliveries.
	DeleteWebhookEndpoint(ctx context.Context, tenantID, id string) error

	// AppendAuditEventWithOutbox stores the event and its outbox row, in one
	// transaction where the store has them. An event or a row that exists is
	// domain.ErrConflict, and then no new outbox row is left.
	AppendAuditEventWithOutbox(ctx context.Context, e *domain.AuditEvent, o *domain.WebhookEvent) error
	// ClaimWebhookEvents takes up to limit outbox rows whose LeaseUntil is
	// before now, oldest CreatedAt first and ties by ID ascending, each by one
	// conditional write that sets token and leaseUntil. It returns only the
	// rows this call claimed; a limit of 0 or less claims nothing. An error is
	// returned only if no row was claimed: one that comes later ends the claim,
	// and the rows already taken are returned.
	ClaimWebhookEvents(ctx context.Context, now, leaseUntil time.Time, token string, limit int) ([]*domain.WebhookEvent, error)
	// FanOutWebhookEvent inserts the deliveries, skipping without error an ID
	// that exists and an endpoint that is gone, then deletes the outbox row if
	// it holds token. If it does not, it returns ErrStale; a store without
	// transactions may then keep the deliveries, whose IDs stop a later
	// fan-out from doubling them.
	FanOutWebhookEvent(ctx context.Context, eventID, token string, deliveries []*domain.WebhookDelivery) error

	// CreateWebhookDelivery stores d as given, its lease included. It returns
	// domain.ErrNotFound if there is no endpoint d.EndpointID of d.TenantID
	// (FanOutWebhookEvent skips such a delivery) and domain.ErrConflict on a
	// duplicate ID.
	CreateWebhookDelivery(ctx context.Context, d *domain.WebhookDelivery) error
	GetWebhookDelivery(ctx context.Context, tenantID, endpointID, id string) (*domain.WebhookDelivery, error)
	ListWebhookDeliveries(ctx context.Context, tenantID, endpointID string, f WebhookDeliveryFilter, p Page) ([]*domain.WebhookDelivery, int, error)
	// ClaimWebhookDeliveries takes, as ClaimWebhookEvents does, up to limit
	// pending deliveries with NextAttemptAt at or before now and LeaseUntil
	// before now, earliest NextAttemptAt first and ties by ID ascending. The
	// conditional write checks the state again, not only the lease. It leaves
	// out the deliveries of skipTenants, in which "" means the server-wide
	// ones; without "" those are not left out. How much it reads does not
	// depend on how many deliveries of skipTenants are due: see
	// WebhookClaimWindows.
	ClaimWebhookDeliveries(ctx context.Context, now, leaseUntil time.Time, token string, limit int, skipTenants []string) ([]*domain.WebhookDelivery, error)
	// FinishWebhookAttempt writes State, Attempts, NextAttemptAt, LastStatus,
	// LastError, FinishedAt and ExpiresAt of d and clears the lease, only if
	// the delivery is pending and holds token. Otherwise it returns ErrStale.
	FinishWebhookAttempt(ctx context.Context, d *domain.WebhookDelivery, token string) error
	// RequeueWebhookDelivery makes a delivered or failed delivery pending
	// again: Attempts 0, NextAttemptAt at, FinishedAt nil, ExpiresAt expires,
	// and no lease, so the token of an earlier attempt is spent. It is one
	// conditional write: a pending delivery is domain.ErrConflict, and of
	// several callers exactly one succeeds.
	RequeueWebhookDelivery(ctx context.Context, tenantID, endpointID, id string, at, expires time.Time) error
	// CountUnsentWebhooks counts what DeleteExpired(before) would drop unsent:
	// outbox rows and pending deliveries whose ExpiresAt is before before.
	CountUnsentWebhooks(ctx context.Context, before time.Time) (int, error)
}

// Groups is the persistence of groups, a part of Store.
//
// The three limits (domain.MaxGroupsPerTenant, MaxRolesPerGroup and
// MaxGroupsPerUser) are held here, in one atomic step with the write, so that
// several callers at once can never pass one together. CreateGroup,
// AssignGroupRole and AddGroupMember check in this order: a record that is
// missing or in another tenant is domain.ErrNotFound; an assignment or a
// membership that exists already is a success that writes nothing, also at the
// limit; then the limit.
//
// Changing a group's roles or members does not change its UpdatedAt.
//
// A list sorted by name is in byte order ("Zeta" before "alpha"), then by ID,
// on every backend, whatever the collation of its database.
//
// Deleting a group, a role or a user ends the assignments and memberships that
// name it: they give no roles, are in no list and do not count toward a limit.
type Groups interface {
	// CreateGroup returns domain.ErrNotFound if there is no tenant g.TenantID,
	// domain.ErrGroupLimitReached if it has MaxGroupsPerTenant groups, whether
	// or not the name is taken, and domain.ErrConflict if the name is taken in
	// the tenant or the ID is used in any.
	CreateGroup(ctx context.Context, g *domain.Group) error
	GetGroup(ctx context.Context, tenantID, id string) (*domain.Group, error)
	ListGroups(ctx context.Context, tenantID string, p Page) ([]*domain.Group, int, error)
	// UpdateGroup writes Name, Description and UpdatedAt. It is
	// compare-and-swap on expect, as the updates of Store are, and returns
	// domain.ErrConflict if another group of the tenant has the name.
	UpdateGroup(ctx context.Context, g *domain.Group, expect time.Time) error
	// DeleteGroup also ends its assignments and memberships. A group made
	// later under the same name has none of them.
	DeleteGroup(ctx context.Context, tenantID, id string) error

	// AssignGroupRole gives the group a role. Both must belong to tenantID,
	// otherwise domain.ErrNotFound. At MaxRolesPerGroup it returns
	// domain.ErrGroupRoleLimitReached.
	AssignGroupRole(ctx context.Context, tenantID, groupID, roleID string, at time.Time) error
	// UnassignGroupRole returns domain.ErrNotFound if the group does not have
	// the role.
	UnassignGroupRole(ctx context.Context, tenantID, groupID, roleID string) error
	// ListGroupRoles returns the group's roles with their permissions, sorted
	// by name in byte order; an empty list for an unknown group.
	ListGroupRoles(ctx context.Context, tenantID, groupID string) ([]*domain.Role, error)

	// AddGroupMember puts the user in the group. Both must belong to tenantID,
	// otherwise domain.ErrNotFound. At MaxGroupsPerUser it returns
	// domain.ErrUserGroupLimitReached.
	AddGroupMember(ctx context.Context, tenantID, groupID, userID string, at time.Time) error
	// RemoveGroupMember returns domain.ErrNotFound if the user is not in the
	// group.
	RemoveGroupMember(ctx context.Context, tenantID, groupID, userID string) error
	// ListGroupMembers lists the group's users, newest user first (by the
	// user's CreatedAt, not by when they joined); none for an unknown group.
	ListGroupMembers(ctx context.Context, tenantID, groupID string, p Page) ([]*domain.User, int, error)
	// ListUserGroups returns the user's groups, sorted by name in byte order; an
	// empty list for an unknown user.
	ListUserGroups(ctx context.Context, tenantID, userID string) ([]*domain.Group, error)

	// ListEffectiveUserRoles returns every role the user has, directly or
	// through a group, each once, with its permissions, sorted by name in byte
	// order and then ID. Groups is sorted the same way and never nil. The list
	// is empty for an unknown user. The tenant must match on the user's groups
	// and on the roles. ListUserRoles still returns the direct ones only.
	ListEffectiveUserRoles(ctx context.Context, tenantID, userID string) ([]*domain.EffectiveRole, error)
}

// UserFields is the persistence of the declarations of custom user fields, a
// part of Store. The values are in domain.User and the fields an application
// lists in domain.Application; both name a declaration by ID, and deleting it
// does not change them.
type UserFields interface {
	// CreateUserField returns domain.ErrNotFound if there is no tenant
	// f.TenantID, and domain.ErrConflict if the name is taken in the tenant or
	// the ID is used in any. It enforces no limit on the number of fields.
	CreateUserField(ctx context.Context, f *domain.UserField) error
	GetUserField(ctx context.Context, tenantID, id string) (*domain.UserField, error)
	// ListUserFields returns all fields of the tenant, oldest first and ties by
	// ID ascending; an empty list for an unknown tenant.
	ListUserFields(ctx context.Context, tenantID string) ([]*domain.UserField, error)
	// UpdateUserField never writes Name, Type or CreatedAt. It is
	// compare-and-swap on expect, as the updates of Store are.
	UpdateUserField(ctx context.Context, f *domain.UserField, expect time.Time) error
	DeleteUserField(ctx context.Context, tenantID, id string) error
}

// Lookup holds the reads that sign-in makes on almost every request. It may
// return a cached copy that is slightly out of date, so never change a record
// from a Lookup and write it back: that could undo someone else's change.
type Lookup interface {
	GetTenant(ctx context.Context, id string) (*domain.Tenant, error)
	GetApplicationByClientID(ctx context.Context, clientID string) (*domain.Application, error)
}

// Store is the single persistence port. Every tenant-owned read and write takes
// the tenant ID so isolation is enforced at the lowest layer, not by callers
// remembering to filter. Methods return domain.ErrNotFound / domain.ErrConflict.
//
// The update methods that take an expect time are compare-and-swap writes:
// a zero expect writes unconditionally; otherwise the write happens only if
// the stored updated_at equals expect (in milliseconds), atomically, and
// returns ErrStale if not. A missing record is still domain.ErrNotFound.
type Store interface {
	Webhooks
	Groups
	UserFields
	Invitations

	Ping(ctx context.Context) error
	Close() error

	CreateTenant(ctx context.Context, t *domain.Tenant) error
	GetTenant(ctx context.Context, id string) (*domain.Tenant, error)
	ListTenants(ctx context.Context, p Page) ([]*domain.Tenant, int, error)
	// UpdateTenant writes Slug, Name, Status, MFARememberDays, the policy
	// fields (MFARequired, PasswordMinLength, MaxFailedLogins, LockoutSeconds,
	// SignUp) and UpdatedAt. It never writes ID, CreatedAt or SSOApplicationID.
	// Every read returns an empty MFARequired as domain.MFARequiredOff and an
	// empty SignUp as domain.SignUpOpen; any other value is returned as stored.
	UpdateTenant(ctx context.Context, t *domain.Tenant, expect time.Time) error
	// SetTenantSSOApplication sets SSOApplicationID, or clears it if
	// applicationID is "". It does not check that the application exists. It is
	// separate from UpdateTenant so that an edit which read the tenant earlier
	// cannot undo the change.
	SetTenantSSOApplication(ctx context.Context, tenantID, applicationID string, at time.Time) error

	CreateApplication(ctx context.Context, a *domain.Application) error
	GetApplication(ctx context.Context, tenantID, id string) (*domain.Application, error)
	GetApplicationByClientID(ctx context.Context, clientID string) (*domain.Application, error)
	ListApplications(ctx context.Context, tenantID string, p Page) ([]*domain.Application, int, error)
	// UpdateApplication does not change SSOEnabled.
	UpdateApplication(ctx context.Context, a *domain.Application, expect time.Time) error
	// SetApplicationSSO sets SSOEnabled. It is separate from UpdateApplication
	// for the same reason as SetTenantSSOApplication.
	SetApplicationSSO(ctx context.Context, tenantID, id string, enabled bool, at time.Time) error
	DeleteApplication(ctx context.Context, tenantID, id string) error
	ListAllowedOrigins(ctx context.Context) ([]string, error)

	CreateUser(ctx context.Context, u *domain.User) error
	GetUser(ctx context.Context, tenantID, id string) (*domain.User, error)
	GetUserByEmail(ctx context.Context, tenantID, email string) (*domain.User, error)
	ListUsers(ctx context.Context, tenantID string, f UserFilter, p Page) ([]*domain.User, int, error)
	// UpdateUser writes profile and credential fields, and replaces all of
	// Fields. Lockout counters are only changed through the dedicated atomic
	// methods below.
	UpdateUser(ctx context.Context, u *domain.User, expect time.Time) error
	DeleteUser(ctx context.Context, tenantID, id string) error
	IncrementFailedLogins(ctx context.Context, tenantID, userID string) (int, error)
	LockUser(ctx context.Context, tenantID, userID string, until time.Time) error
	// ClearLoginFailures resets the counter and lock; a non-nil lastLogin is recorded.
	ClearLoginFailures(ctx context.Context, tenantID, userID string, lastLogin *time.Time) error
	// RecordLogin sets the last sign-in time and leaves the counter and the
	// lock as they are. It returns domain.ErrNotFound if there is no such user.
	RecordLogin(ctx context.Context, tenantID, userID string, at time.Time) error

	CreatePermission(ctx context.Context, p *domain.Permission) error
	ListPermissions(ctx context.Context, tenantID string, p Page) ([]*domain.Permission, int, error)
	DeletePermission(ctx context.Context, tenantID, id string) error

	CreateRole(ctx context.Context, r *domain.Role) error
	GetRole(ctx context.Context, tenantID, id string) (*domain.Role, error)
	ListRoles(ctx context.Context, tenantID string, p Page) ([]*domain.Role, int, error)
	UpdateRole(ctx context.Context, r *domain.Role, expect time.Time) error
	DeleteRole(ctx context.Context, tenantID, id string) error
	// SetRolePermissions replaces the role's permissions and sets its
	// updated_at to at, in one atomic write. Every name must exist in the
	// tenant's catalogue, otherwise domain.ErrNotFound.
	SetRolePermissions(ctx context.Context, tenantID, roleID string, names []string, at, expect time.Time) error
	AssignRole(ctx context.Context, tenantID, userID, roleID string, at time.Time) error
	UnassignRole(ctx context.Context, tenantID, userID, roleID string) error
	ListUserRoles(ctx context.Context, tenantID, userID string) ([]*domain.Role, error)
	// AssignApplicationRole gives an application a role. Both must belong to
	// tenantID, otherwise domain.ErrNotFound. Assigning a role twice succeeds.
	AssignApplicationRole(ctx context.Context, tenantID, applicationID, roleID string, at time.Time) error
	// UnassignApplicationRole returns domain.ErrNotFound if the application does
	// not have the role.
	UnassignApplicationRole(ctx context.Context, tenantID, applicationID, roleID string) error
	// ListApplicationRoles returns the application's roles with their
	// permissions, sorted by name; none for an unknown application.
	ListApplicationRoles(ctx context.Context, tenantID, applicationID string) ([]*domain.Role, error)

	// CreateSession returns domain.ErrNotFound if s.DeviceID is set and does
	// not name a device of s.UserID in s.TenantID. A session for a device that
	// DeleteDevice removes at the same time is either refused or revoked by it.
	CreateSession(ctx context.Context, s *domain.Session) error
	GetSession(ctx context.Context, id string) (*domain.Session, error)
	ListSessions(ctx context.Context, tenantID string, f SessionFilter, p Page) ([]*domain.Session, int, error)
	TouchSession(ctx context.Context, id string, lastUsed, expires time.Time) error
	RevokeSession(ctx context.Context, id string, at time.Time) error
	RevokeUserSessions(ctx context.Context, tenantID, userID, exceptSessionID string, at time.Time) (int, error)

	// DetachSession clears SSOSessionID, so that ending the shared sign-in does
	// not end this session. All four IDs must match, and the session must not
	// be revoked or expired. Otherwise it returns domain.ErrConflict, including
	// when ssoSessionID is "".
	//
	// It does not check the shared sign-in itself. The caller must check that
	// it has not ended both before and after this call, and revoke the session
	// if the second check fails. Otherwise the session could outlive a logout
	// that had already finished.
	DetachSession(ctx context.Context, tenantID, userID, id, ssoSessionID string, now time.Time) error

	// CreateSSOSession returns domain.ErrNotFound unless the user and the
	// application are both in x.TenantID, and domain.ErrConflict if the ID or
	// token hash is already used.
	CreateSSOSession(ctx context.Context, x *domain.SSOSession) error
	// GetSSOSession and GetSSOSessionByHash also return expired and ended
	// shared sign-ins, because logging out and renewing need them.
	GetSSOSession(ctx context.Context, tenantID, id string) (*domain.SSOSession, error)
	GetSSOSessionByHash(ctx context.Context, tenantID, tokenHash string) (*domain.SSOSession, error)
	// TouchSSOSession records a use. The ID, tenant and token hash must match
	// and it must not have ended; otherwise it returns domain.ErrConflict. It
	// never moves the last-used time back and never changes the expiry. The
	// caller checks the time limits.
	TouchSSOSession(ctx context.Context, tenantID, id, tokenHash string, lastUsed time.Time) error
	// RenewSSOSession replaces the token hash, security stamp, auth time,
	// sign-in methods (AuthMethods), last-used time and expiry with those in
	// x, in one conditional update.
	// The ID, tenant, user and sign-in app must match x, the stored hash must
	// be oldTokenHash and it must not have ended. Otherwise it returns
	// domain.ErrConflict, so that of two renewals at once only one succeeds.
	// It can renew an expired shared sign-in.
	RenewSSOSession(ctx context.Context, x *domain.SSOSession, oldTokenHash string) error

	// EndSSOSessions marks the shared sign-ins that f selects as ended, keeps
	// the first end time of any that had ended already, and returns how many
	// it changed. Once ended, nothing can make one work again.
	//
	// RevokeSSOSessions revokes the sessions that link to the shared sign-ins
	// that f selects, even if the shared sign-in itself is missing, keeps
	// earlier revoke times and returns how many it changed. Sessions not
	// opened from a shared sign-in never match.
	//
	// Both are safe to call again. Callers must end the shared sign-ins first,
	// so that none can open a new session after its sessions are revoked.
	EndSSOSessions(ctx context.Context, tenantID string, f SSOFilter, at time.Time) (int, error)
	RevokeSSOSessions(ctx context.Context, tenantID string, f SSOFilter, at time.Time) (int, error)
	// CheckSSOSession returns nil if the shared sign-in has these IDs and has
	// not ended, even if it has expired. Otherwise it returns
	// domain.ErrNotFound. Its answer includes every end that finished before
	// it was called.
	CheckSSOSession(ctx context.Context, tenantID, userID, id string) error

	// CreateDevice returns domain.ErrNotFound unless the user is in
	// d.TenantID, and domain.ErrConflict if the ID or token hash is used.
	CreateDevice(ctx context.Context, d *domain.Device) error
	// GetDevice returns domain.ErrNotFound unless the device belongs to the
	// user in the tenant.
	GetDevice(ctx context.Context, tenantID, userID, id string) (*domain.Device, error)
	// GetDeviceByHash finds a device of any tenant by its token hash. The
	// caller must check that it belongs to the user signing in.
	GetDeviceByHash(ctx context.Context, tokenHash string) (*domain.Device, error)
	// ListDevices lists the user's devices, newest first. An empty Page
	// lists all of them.
	ListDevices(ctx context.Context, tenantID, userID string, p Page) ([]*domain.Device, int, error)
	RenameDevice(ctx context.Context, tenantID, userID, id, name string) error
	// TouchDevice records a use. It never moves the last-seen time back.
	TouchDevice(ctx context.Context, tenantID, userID, id string, seen time.Time, ip, userAgent string) error
	// SetDeviceTrust sets TrustedUntil and TrustStamp of one device.
	SetDeviceTrust(ctx context.Context, tenantID, userID, id string, until time.Time, stamp string) error
	// ClearDeviceTrust clears TrustedUntil and TrustStamp of every device of
	// the user and returns how many were trusted.
	ClearDeviceTrust(ctx context.Context, tenantID, userID string) (int, error)
	// DeleteDevice deletes the device, then revokes every session opened on
	// it and returns how many it revoked. It returns domain.ErrNotFound
	// unless the device belongs to the user in the tenant.
	DeleteDevice(ctx context.Context, tenantID, userID, id string, at time.Time) (int, error)

	CreateRefreshToken(ctx context.Context, t *domain.RefreshToken) error
	GetRefreshTokenByHash(ctx context.Context, hash string) (*domain.RefreshToken, error)
	// ConsumeRefreshToken atomically marks the token used. reused is true when
	// it had already been used, which signals token theft to the caller.
	ConsumeRefreshToken(ctx context.Context, hash string, at time.Time) (t *domain.RefreshToken, reused bool, err error)

	// UseDPoPProof records that something that works once was used. It has two
	// uses: a DPoP proof that was seen, and the registration_id of an OPAQUE
	// sign-up that was finished. id is a hash, never the thing itself, and the
	// callers make sure that the IDs of the two never meet. It returns
	// domain.ErrConflict if a record with id exists, whether or not it has
	// expired: of several calls with one id exactly one succeeds. expiresAt is
	// when the thing itself stops working, so a record must not go before it:
	// only DeleteExpired removes records, those whose expiresAt is before the
	// time it is given.
	UseDPoPProof(ctx context.Context, id string, expiresAt time.Time) error

	CreateVerificationToken(ctx context.Context, t *domain.VerificationToken) error
	// ConsumeVerificationToken atomically marks an unused, unexpired token used.
	ConsumeVerificationToken(ctx context.Context, hash, purpose string, at time.Time) (*domain.VerificationToken, error)
	// GetVerificationToken returns an unused token that has not expired at
	// at, without using it up; otherwise domain.ErrNotFound.
	GetVerificationToken(ctx context.Context, hash, purpose string, at time.Time) (*domain.VerificationToken, error)

	CreateAuthorizationCode(ctx context.Context, c *domain.AuthorizationCode) error
	// GetAuthorizationCode returns the code, used or expired ones included,
	// and changes nothing.
	GetAuthorizationCode(ctx context.Context, hash string) (*domain.AuthorizationCode, error)
	// ConsumeAuthorizationCode atomically marks the code used. reused is true
	// when it had already been redeemed, which the caller treats as an attack.
	ConsumeAuthorizationCode(ctx context.Context, hash string, at time.Time) (c *domain.AuthorizationCode, reused bool, err error)

	CreateLegacyCredential(ctx context.Context, c *domain.LegacyCredential) error
	GetLegacyCredential(ctx context.Context, tenantID, username string) (*domain.LegacyCredential, error)

	// CreateMFA returns domain.ErrConflict if the user already has a record. It
	// ignores m.Version.
	CreateMFA(ctx context.Context, m *domain.MFA) error
	GetMFA(ctx context.Context, tenantID, userID string) (*domain.MFA, error)
	// UpdateMFA and DeleteMFA act only on the exact record that was read: its
	// user, tenant, ID and Version must all match. Otherwise they return
	// domain.ErrConflict and the caller must read it again. UpdateMFA changes
	// the stored version but not m, and saves LastStep, RecoveryHashes,
	// Failures, LockedUntil, TokensSpentThrough and ConfirmedAt. The other
	// fields never change. CreateMFA stores TokensSpentThrough as 0.
	UpdateMFA(ctx context.Context, m *domain.MFA) error
	DeleteMFA(ctx context.Context, m *domain.MFA) error

	// SetOPAQUERecord stores r, replacing any earlier record of the user, and
	// sets the user's PasswordHash to r.PasswordHash() and UpdatedAt, all
	// atomically. It returns domain.ErrNotFound if the user is not in
	// r.TenantID. A non-zero expect makes it a compare-and-swap on the
	// user's updated_at, like UpdateUser: ErrStale if it is not expect.
	SetOPAQUERecord(ctx context.Context, r *domain.OPAQUERecord, updatedAt, expect time.Time) error
	// GetOPAQUERecord returns domain.ErrNotFound if the user has none.
	GetOPAQUERecord(ctx context.Context, tenantID, userID string) (*domain.OPAQUERecord, error)
	// CreateOPAQUELogin returns domain.ErrConflict on a duplicate ID.
	CreateOPAQUELogin(ctx context.Context, l *domain.OPAQUELogin) error
	// ConsumeOPAQUELogin atomically sets UsedAt on an unused login that
	// expires after at and returns it. Otherwise it returns
	// domain.ErrNotFound.
	ConsumeOPAQUELogin(ctx context.Context, id string, at time.Time) (*domain.OPAQUELogin, error)

	// CreateWebAuthnCredential returns domain.ErrNotFound unless the user (in
	// c.TenantID) has a confirmed MFA record (ConfirmedAt set) whose ID is
	// c.MFAID, and domain.ErrConflict if a key with the same RPID and
	// CredentialID exists, in any tenant.
	CreateWebAuthnCredential(ctx context.Context, c *domain.WebAuthnCredential) error
	// ListWebAuthnCredentials returns the keys of the MFA record mfaID, oldest
	// first, for every RP ID.
	ListWebAuthnCredentials(ctx context.Context, tenantID, userID, mfaID string) ([]*domain.WebAuthnCredential, error)
	// GetWebAuthnCredential returns domain.ErrNotFound if there is no such key.
	GetWebAuthnCredential(ctx context.Context, tenantID, userID, mfaID, rpID string, credentialID []byte) (*domain.WebAuthnCredential, error)
	// DeleteWebAuthnCredential returns domain.ErrNotFound if there is no such key.
	DeleteWebAuthnCredential(ctx context.Context, tenantID, userID, id string) error
	// UseWebAuthnCredential sets SignCount to newCount and LastUsedAt to at,
	// only if SignCount is still oldCount. Otherwise it returns
	// domain.ErrConflict, or domain.ErrNotFound if the key is gone.
	UseWebAuthnCredential(ctx context.Context, tenantID, userID, id string, oldCount, newCount uint32, at time.Time) error
	// CreateWebAuthnChallenge returns domain.ErrConflict on a duplicate ID.
	CreateWebAuthnChallenge(ctx context.Context, c *domain.WebAuthnChallenge) error
	// ConsumeWebAuthnChallenge atomically sets UsedAt on an unused challenge
	// that expires after at and returns it. Otherwise it returns
	// domain.ErrNotFound.
	ConsumeWebAuthnChallenge(ctx context.Context, id string, at time.Time) (*domain.WebAuthnChallenge, error)
	// WebAuthnCredentialExists reports whether any tenant has a live
	// second-factor key with this RPID and CredentialID: a record whose owner
	// is gone does not count. It does not look at passkeys.
	WebAuthnCredentialExists(ctx context.Context, rpID string, credentialID []byte) (bool, error)

	// CreatePasskey returns domain.ErrNotFound unless the user exists in
	// k.TenantID and is not being deleted, and domain.ErrConflict if a passkey
	// with the same RPID and CredentialID exists, in any tenant.
	CreatePasskey(ctx context.Context, k *domain.Passkey) error
	// ListPasskeys returns the user's passkeys, oldest first, for every RP ID.
	ListPasskeys(ctx context.Context, tenantID, userID string) ([]*domain.Passkey, error)
	// GetPasskeyByCredential returns domain.ErrNotFound if the tenant has no
	// such passkey.
	GetPasskeyByCredential(ctx context.Context, tenantID, rpID string, credentialID []byte) (*domain.Passkey, error)
	// DeletePasskey returns domain.ErrNotFound if the user has no such passkey.
	DeletePasskey(ctx context.Context, tenantID, userID, id string) error
	// DeleteUserPasskeys deletes all the user's passkeys and returns how many.
	DeleteUserPasskeys(ctx context.Context, tenantID, userID string) (int, error)
	// UsePasskey sets SignCount to newCount, BackupState to backupState and
	// LastUsedAt to at, atomically and only if SignCount is still oldCount.
	// Otherwise it returns domain.ErrConflict, or domain.ErrNotFound if the
	// passkey is gone.
	UsePasskey(ctx context.Context, tenantID, userID, id string, oldCount, newCount uint32, backupState bool, at time.Time) error
	// PasskeyCredentialExists reports whether any tenant has a live passkey
	// with this RPID and CredentialID: a record whose owner is gone does not
	// count. It does not look at second-factor keys.
	PasskeyCredentialExists(ctx context.Context, rpID string, credentialID []byte) (bool, error)

	// PutIdentityProvider inserts or replaces the provider of (TenantID,
	// Provider), keeping an existing CreatedAt. It returns domain.ErrNotFound
	// if the tenant does not exist. cond makes the write conditional (see
	// PutCondition).
	//
	// Every write, insert or update, stores Issuer, Scopes (in order; nil
	// reads back as an empty list), ClaimMapping, TrustEmailVerified and
	// DisplayName, and the reads return them.
	PutIdentityProvider(ctx context.Context, p *domain.IdentityProvider, cond PutCondition) error
	// GetIdentityProvider returns domain.ErrNotFound if there is none.
	GetIdentityProvider(ctx context.Context, tenantID, provider string) (*domain.IdentityProvider, error)
	// ListIdentityProviders returns the tenant's providers ordered by name.
	ListIdentityProviders(ctx context.Context, tenantID string) ([]*domain.IdentityProvider, error)
	// DeleteIdentityProvider returns domain.ErrNotFound if there is none.
	DeleteIdentityProvider(ctx context.Context, tenantID, provider string) error

	// CreateExternalIdentity stores Issuer, which GetExternalIdentity and
	// ListExternalIdentities return and UseExternalIdentity leaves alone. It
	// returns domain.ErrNotFound unless the user is in x.TenantID, and
	// domain.ErrConflict on a duplicate ID, on a second identity for (tenant,
	// provider, subject) or on a second one of the same provider for the user.
	CreateExternalIdentity(ctx context.Context, x *domain.ExternalIdentity) error
	// GetExternalIdentity returns domain.ErrNotFound if there is none.
	GetExternalIdentity(ctx context.Context, tenantID, provider, subject string) (*domain.ExternalIdentity, error)
	// ListExternalIdentities returns the user's identities, oldest first.
	ListExternalIdentities(ctx context.Context, tenantID, userID string) ([]*domain.ExternalIdentity, error)
	// UseExternalIdentity sets Email and LastUsedAt. It returns
	// domain.ErrNotFound if there is no such identity.
	UseExternalIdentity(ctx context.Context, tenantID, id, email string, at time.Time) error
	// DeleteExternalIdentity returns domain.ErrNotFound if the user has no
	// such identity.
	DeleteExternalIdentity(ctx context.Context, tenantID, userID, id string) error
	// CreateExternalLogin returns domain.ErrConflict on a duplicate ID.
	CreateExternalLogin(ctx context.Context, l *domain.ExternalLogin) error
	// ConsumeExternalLogin atomically sets UsedAt on an unused login that
	// expires after at and returns it. Otherwise it returns
	// domain.ErrNotFound.
	ConsumeExternalLogin(ctx context.Context, id string, at time.Time) (*domain.ExternalLogin, error)

	// ReserveIdempotencyKey inserts r, atomically. If a record with r.ID
	// exists, it is replaced by r only if it is pending with a LeaseUntil
	// before now, or if its ExpiresAt is before now; the replacement is one
	// conditional write, so of several callers exactly one wins. existing is
	// nil when r was stored, and otherwise the record that is kept. If the
	// record is released again and again between the attempt to store r and
	// the read of the kept one, it gives up with domain.ErrConflict.
	ReserveIdempotencyKey(ctx context.Context, r *domain.IdempotencyRecord, now time.Time) (existing *domain.IdempotencyRecord, err error)
	// CompleteIdempotencyKey marks the record done with resourceID, only if it
	// is pending and holds token. Otherwise it returns ErrStale.
	CompleteIdempotencyKey(ctx context.Context, id, token, resourceID string) error
	// ReleaseIdempotencyKey deletes the record only if it is pending and holds
	// token. Otherwise it does nothing and returns nil.
	ReleaseIdempotencyKey(ctx context.Context, id, token string) error

	AppendAuditEvent(ctx context.Context, e *domain.AuditEvent) error
	ListAuditEvents(ctx context.Context, tenantID string, f AuditFilter, p Page) ([]*domain.AuditEvent, int, error)
	// ExportAuditEvents returns up to limit events of the tenant, oldest first
	// (created_at ascending, ties by ID descending: the reverse of ListAuditEvents),
	// starting just past after when it is set. It does not count.
	ExportAuditEvents(ctx context.Context, tenantID string, f AuditFilter, after *Cursor, limit int) ([]*domain.AuditEvent, error)

	// DeleteExpired removes expired tokens, authorization codes, sessions,
	// OPAQUE logins, WebAuthn challenges, external logins, idempotency
	// records, records of DPoP proofs, webhook outbox rows and webhook
	// deliveries. DeleteUser removes the user's
	// external identities and passkeys.
	DeleteExpired(ctx context.Context, before time.Time) (int, error)
}
