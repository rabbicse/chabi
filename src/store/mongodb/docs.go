package mongostore

import (
	"encoding/json"
	"time"
	"unicode/utf8"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// These types have the same fields as the domain types, so Go can convert one
// to the other. Adding a field to only one of them does not compile.

type tenantDoc struct {
	ID        string    `bson:"_id"`
	Slug      string    `bson:"slug"`
	Name      string    `bson:"name"`
	Status    string    `bson:"status"`
	CreatedAt time.Time `bson:"created_at"`
	UpdatedAt time.Time `bson:"updated_at"`

	SSOApplicationID string `bson:"sso_application_id"`
	MFARememberDays  int    `bson:"mfa_remember_days"`

	MFARequired       string `bson:"mfa_required"`
	PasswordMinLength int    `bson:"password_min_length"`
	MaxFailedLogins   int    `bson:"max_failed_logins"`
	LockoutSeconds    int    `bson:"lockout_seconds"`
	SignUp            string `bson:"sign_up"`
}

// applicationDoc leaves out "roles", a list of {role_id, created_at} that
// application updates never touch. Only AssignApplicationRole,
// UnassignApplicationRole, DeleteRole and ListApplicationRoles use it.
type applicationDoc struct {
	ID               string    `bson:"_id"`
	TenantID         string    `bson:"tenant_id"`
	Name             string    `bson:"name"`
	Type             string    `bson:"type"`
	ClientID         string    `bson:"client_id"`
	ClientSecretHash string    `bson:"client_secret_hash"`
	RedirectURIs     []string  `bson:"redirect_uris"`
	AllowedOrigins   []string  `bson:"allowed_origins"`
	AccessTokenTTL   int64     `bson:"access_token_ttl"`
	RefreshTokenTTL  int64     `bson:"refresh_token_ttl"`
	Status           string    `bson:"status"`
	CreatedAt        time.Time `bson:"created_at"`
	UpdatedAt        time.Time `bson:"updated_at"`
	SSOEnabled       bool      `bson:"sso_enabled"`
	WebAuthnRPID     string    `bson:"webauthn_rp_id"`
	WebAuthnOrigins  []string  `bson:"webauthn_origins"`
	TrackDevices     bool      `bson:"track_devices"`
	// RequireDPoP is missing from documents written before DPoP, which
	// reads as false.
	RequireDPoP bool `bson:"require_dpop"`
	// TokenFields is missing from documents written before user fields, which
	// toApplication reads as [].
	TokenFields []string `bson:"token_fields"`
}

// userDoc leaves out these fields, which user updates never touch:
//   - "roles", a list of {role_id, created_at}. Only AssignRole, AcceptInvitation,
//     UnassignRole, DeleteRole, ListUserRoles and ListEffectiveUserRoles use it.
//   - "groups", a list of {group_id, created_at}, the groups the user is in. A
//     missing field means none. AddGroupMember, RemoveGroupMember and
//     DeleteGroup write it with $push and $pull, and AcceptInvitation as part
//     of a new user (see invitedUserDoc).
//   - "mfa", an mfaDoc. Only the MFA methods use it. Keeping it inside the user
//     means it can never outlive them.
//   - "opaque", an opaqueRecordDoc. Only the OPAQUE methods use it, for the
//     same reason.
type userDoc struct {
	ID            string     `bson:"_id"`
	TenantID      string     `bson:"tenant_id"`
	Email         string     `bson:"email"`
	Name          string     `bson:"name"`
	PasswordHash  string     `bson:"password_hash"`
	Status        string     `bson:"status"`
	EmailVerified bool       `bson:"email_verified"`
	FailedLogins  int        `bson:"failed_logins"`
	LockedUntil   *time.Time `bson:"locked_until"`
	LastLoginAt   *time.Time `bson:"last_login_at"`
	CreatedAt     time.Time  `bson:"created_at"`
	UpdatedAt     time.Time  `bson:"updated_at"`
	// Fields is one key per value, whose JSON is kept as binary data, so that
	// it reads back byte for byte. It is missing from documents written before
	// user fields, which reads as no values.
	Fields map[string]json.RawMessage `bson:"fields"`
}

type mfaDoc struct {
	ID             string     `bson:"id"`
	Version        int64      `bson:"version"`
	TOTPSecret     string     `bson:"totp_secret"`
	LastStep       int64      `bson:"last_step"`
	RecoveryHashes []string   `bson:"recovery_hashes"`
	Failures       int        `bson:"failures"`
	LockedUntil    *time.Time `bson:"locked_until"`
	// TokensSpentThrough is missing from records written before mfa_tokens
	// were single use, which reads as 0: nothing spent.
	TokensSpentThrough int64      `bson:"tokens_spent_through"`
	CreatedAt          time.Time  `bson:"created_at"`
	ConfirmedAt        *time.Time `bson:"confirmed_at"`
}

type permissionDoc struct {
	ID          string    `bson:"_id"`
	TenantID    string    `bson:"tenant_id"`
	Name        string    `bson:"name"`
	Description string    `bson:"description"`
	CreatedAt   time.Time `bson:"created_at"`
}

// roleDoc stores the IDs of its permissions. Their names are looked up when the
// role is read, so a deleted permission is gone from every role at once, and a
// new one with the same name is not granted by mistake.
type roleDoc struct {
	ID            string    `bson:"_id"`
	TenantID      string    `bson:"tenant_id"`
	Name          string    `bson:"name"`
	Description   string    `bson:"description"`
	PermissionIDs []string  `bson:"permission_ids"`
	CreatedAt     time.Time `bson:"created_at"`
	UpdatedAt     time.Time `bson:"updated_at"`
}

type sessionDoc struct {
	ID            string     `bson:"_id"`
	TenantID      string     `bson:"tenant_id"`
	UserID        string     `bson:"user_id"`
	ApplicationID string     `bson:"application_id"`
	IP            string     `bson:"ip"`
	UserAgent     string     `bson:"user_agent"`
	CreatedAt     time.Time  `bson:"created_at"`
	LastUsedAt    time.Time  `bson:"last_used_at"`
	ExpiresAt     time.Time  `bson:"expires_at"`
	RevokedAt     *time.Time `bson:"revoked_at"`
	SSOSessionID  string     `bson:"sso_session_id"`
	AuthTime      time.Time  `bson:"auth_time"`
	DeviceID      string     `bson:"device_id"`
	AuthMethods   []string   `bson:"auth_methods"`
}

type refreshTokenDoc struct {
	ID        string     `bson:"_id"`
	SessionID string     `bson:"session_id"`
	TokenHash string     `bson:"token_hash"`
	CreatedAt time.Time  `bson:"created_at"`
	ExpiresAt time.Time  `bson:"expires_at"`
	UsedAt    *time.Time `bson:"used_at"`
	// DPoPJKT is missing from documents written before DPoP, which reads as
	// "": not bound to a key.
	DPoPJKT string `bson:"dpop_jkt"`
}

type verificationTokenDoc struct {
	ID        string     `bson:"_id"`
	TenantID  string     `bson:"tenant_id"`
	UserID    string     `bson:"user_id"`
	Purpose   string     `bson:"purpose"`
	TokenHash string     `bson:"token_hash"`
	CreatedAt time.Time  `bson:"created_at"`
	ExpiresAt time.Time  `bson:"expires_at"`
	UsedAt    *time.Time `bson:"used_at"`
}

type codeDoc struct {
	ID            string     `bson:"_id"`
	CodeHash      string     `bson:"code_hash"`
	TenantID      string     `bson:"tenant_id"`
	ApplicationID string     `bson:"application_id"`
	UserID        string     `bson:"user_id"`
	SessionID     string     `bson:"session_id"`
	RedirectURI   string     `bson:"redirect_uri"`
	CodeChallenge string     `bson:"code_challenge"`
	Scope         string     `bson:"scope"`
	Nonce         string     `bson:"nonce"`
	CreatedAt     time.Time  `bson:"created_at"`
	ExpiresAt     time.Time  `bson:"expires_at"`
	UsedAt        *time.Time `bson:"used_at"`
}

// legacyCredentialDoc is keyed by user, so each user has at most one.
type legacyCredentialDoc struct {
	UserID    string    `bson:"_id"`
	TenantID  string    `bson:"tenant_id"`
	Username  string    `bson:"username"`
	Salt      []byte    `bson:"salt"`
	Verifier  []byte    `bson:"verifier"`
	CreatedAt time.Time `bson:"created_at"`
}

type auditEventDoc struct {
	ID        string            `bson:"_id"`
	TenantID  string            `bson:"tenant_id"`
	Type      string            `bson:"type"`
	ActorType string            `bson:"actor_type"`
	ActorID   string            `bson:"actor_id"`
	TargetID  string            `bson:"target_id"`
	IP        string            `bson:"ip"`
	UserAgent string            `bson:"user_agent"`
	RequestID string            `bson:"request_id"`
	Metadata  map[string]string `bson:"metadata"`
	CreatedAt time.Time         `bson:"created_at"`
}

// encode turns v into BSON. Neither the driver nor the server refuses invalid
// UTF-8, so it returns domain.ErrUnstorable for it, as the SQL databases do.
func encode(v any) (bson.Raw, error) {
	raw, err := bson.Marshal(v)
	if err != nil {
		return nil, err
	}
	if !validText(raw) {
		return nil, domain.ErrUnstorable
	}
	return raw, nil
}

func validText(doc bson.Raw) bool {
	elems, err := doc.Elements()
	if err != nil {
		return false
	}
	for _, e := range elems {
		if !utf8.ValidString(e.Key()) {
			return false
		}
		v := e.Value()
		switch v.Type {
		case bson.TypeString:
			if !utf8.ValidString(v.StringValue()) {
				return false
			}
		case bson.TypeEmbeddedDocument, bson.TypeArray:
			if !validText(bson.Raw(v.Value)) {
				return false
			}
		}
	}
	return true
}

type ssoSessionDoc struct {
	ID            string     `bson:"_id"`
	TenantID      string     `bson:"tenant_id"`
	UserID        string     `bson:"user_id"`
	ApplicationID string     `bson:"application_id"`
	TokenHash     string     `bson:"token_hash"`
	SecurityStamp string     `bson:"security_stamp"`
	AuthTime      time.Time  `bson:"auth_time"`
	CreatedAt     time.Time  `bson:"created_at"`
	LastUsedAt    time.Time  `bson:"last_used_at"`
	ExpiresAt     time.Time  `bson:"expires_at"`
	EndedAt       *time.Time `bson:"ended_at"`
	AuthMethods   []string   `bson:"auth_methods"`
}

// opaqueRecordDoc is the "opaque" field of a user document.
type opaqueRecordDoc struct {
	ID        string    `bson:"id"`
	Suite     int       `bson:"suite"`
	Record    []byte    `bson:"record"`
	CreatedAt time.Time `bson:"created_at"`
}

type opaqueLoginDoc struct {
	ID            string     `bson:"_id"`
	TenantID      string     `bson:"tenant_id"`
	UserID        string     `bson:"user_id"`
	ApplicationID string     `bson:"application_id"`
	RecordID      string     `bson:"record_id"`
	State         string     `bson:"state"`
	ExpiresAt     time.Time  `bson:"expires_at"`
	UsedAt        *time.Time `bson:"used_at"`
}

// webAuthnCredentialDoc stores IDs, keys and AAGUIDs as BSON binary, and the
// sign count as int64 (BSON has no unsigned integer).
type webAuthnCredentialDoc struct {
	ID             string     `bson:"_id"`
	TenantID       string     `bson:"tenant_id"`
	UserID         string     `bson:"user_id"`
	MFAID          string     `bson:"mfa_id"`
	RPID           string     `bson:"rp_id"`
	CredentialID   []byte     `bson:"credential_id"`
	PublicKey      []byte     `bson:"public_key"`
	AAGUID         []byte     `bson:"aaguid"`
	SignCount      int64      `bson:"sign_count"`
	Transports     []string   `bson:"transports"`
	BackupEligible bool       `bson:"backup_eligible"`
	BackupState    bool       `bson:"backup_state"`
	Name           string     `bson:"name"`
	CreatedAt      time.Time  `bson:"created_at"`
	LastUsedAt     *time.Time `bson:"last_used_at"`
}

// passkeyDoc stores bytes as BSON binary, so that credential IDs are matched
// byte for byte, and the sign count as int64, as webAuthnCredentialDoc does.
type passkeyDoc struct {
	ID             string     `bson:"_id"`
	TenantID       string     `bson:"tenant_id"`
	UserID         string     `bson:"user_id"`
	RPID           string     `bson:"rp_id"`
	CredentialID   []byte     `bson:"credential_id"`
	PublicKey      []byte     `bson:"public_key"`
	AAGUID         []byte     `bson:"aaguid"`
	UserHandle     []byte     `bson:"user_handle"`
	SignCount      int64      `bson:"sign_count"`
	Transports     []string   `bson:"transports"`
	BackupEligible bool       `bson:"backup_eligible"`
	BackupState    bool       `bson:"backup_state"`
	Name           string     `bson:"name"`
	CreatedAt      time.Time  `bson:"created_at"`
	LastUsedAt     *time.Time `bson:"last_used_at"`
}

type webAuthnChallengeDoc struct {
	ID            string     `bson:"_id"`
	TenantID      string     `bson:"tenant_id"`
	UserID        string     `bson:"user_id"`
	ApplicationID string     `bson:"application_id"`
	MFAID         string     `bson:"mfa_id"`
	Kind          string     `bson:"kind"`
	Challenge     []byte     `bson:"challenge"`
	UserHandle    []byte     `bson:"user_handle,omitempty"`
	ExpiresAt     time.Time  `bson:"expires_at"`
	UsedAt        *time.Time `bson:"used_at"`
}

// claimMappingDoc is embedded in identityProviderDoc.
type claimMappingDoc struct {
	Email         string `bson:"email"`
	EmailVerified string `bson:"email_verified"`
	Name          string `bson:"name"`
}

// identityProviderDoc is keyed by tenant and provider. AllowedDomains and
// Scopes are always arrays, never null. Documents written before generic
// providers have none of the keys from Issuer on.
type identityProviderDoc struct {
	ID             string    `bson:"_id"`
	TenantID       string    `bson:"tenant_id"`
	Provider       string    `bson:"provider"`
	ClientID       string    `bson:"client_id"`
	ClientSecret   string    `bson:"client_secret"`
	Enabled        bool      `bson:"enabled"`
	AllowSignUp    bool      `bson:"allow_sign_up"`
	AllowedDomains []string  `bson:"allowed_domains"`
	CreatedAt      time.Time `bson:"created_at"`
	UpdatedAt      time.Time `bson:"updated_at"`

	Issuer             string          `bson:"issuer"`
	Scopes             []string        `bson:"scopes"`
	ClaimMapping       claimMappingDoc `bson:"claim_mapping"`
	TrustEmailVerified bool            `bson:"trust_email_verified"`
	DisplayName        string          `bson:"display_name"`
}

type externalIdentityDoc struct {
	ID         string     `bson:"_id"`
	TenantID   string     `bson:"tenant_id"`
	UserID     string     `bson:"user_id"`
	Provider   string     `bson:"provider"`
	Subject    string     `bson:"subject"`
	Email      string     `bson:"email"`
	CreatedAt  time.Time  `bson:"created_at"`
	LastUsedAt *time.Time `bson:"last_used_at"`
	Issuer     string     `bson:"issuer"`
}

type externalLoginDoc struct {
	ID               string     `bson:"_id"`
	TenantID         string     `bson:"tenant_id"`
	ApplicationID    string     `bson:"application_id"`
	Provider         string     `bson:"provider"`
	RedirectURI      string     `bson:"redirect_uri"`
	Verifier         string     `bson:"verifier"`
	Nonce            string     `bson:"nonce"`
	LinkUserID       string     `bson:"link_user_id"`
	AuthorizeRequest string     `bson:"authorize_request"`
	ExpiresAt        time.Time  `bson:"expires_at"`
	UsedAt           *time.Time `bson:"used_at"`
}

type deviceDoc struct {
	ID           string     `bson:"_id"`
	TenantID     string     `bson:"tenant_id"`
	UserID       string     `bson:"user_id"`
	Name         string     `bson:"name"`
	CreatedAt    time.Time  `bson:"created_at"`
	LastSeenAt   time.Time  `bson:"last_seen_at"`
	LastIP       string     `bson:"last_ip"`
	UserAgent    string     `bson:"user_agent"`
	TrustedUntil *time.Time `bson:"trusted_until"`
	TrustStamp   string     `bson:"trust_stamp"`
	TokenHash    string     `bson:"token_hash"`
}

// A server-wide endpoint and its deliveries have the tenant_id "".
type webhookEndpointDoc struct {
	ID                  string     `bson:"_id"`
	TenantID            string     `bson:"tenant_id"`
	URL                 string     `bson:"url"`
	Description         string     `bson:"description"`
	EventTypes          []string   `bson:"event_types"`
	Secret              string     `bson:"secret"`
	PreviousSecret      string     `bson:"previous_secret"`
	PreviousSecretUntil *time.Time `bson:"previous_secret_until"`
	Status              string     `bson:"status"`
	DisabledReason      string     `bson:"disabled_reason"`
	ConsecutiveFailures int        `bson:"consecutive_failures"`
	FailingSince        *time.Time `bson:"failing_since"`
	LastSuccessAt       *time.Time `bson:"last_success_at"`
	LastFailureAt       *time.Time `bson:"last_failure_at"`
	CreatedAt           time.Time  `bson:"created_at"`
	UpdatedAt           time.Time  `bson:"updated_at"`
}

type webhookEventDoc struct {
	ID         string    `bson:"_id"`
	TenantID   string    `bson:"tenant_id"`
	Type       string    `bson:"type"`
	Payload    string    `bson:"payload"`
	LeaseToken string    `bson:"lease_token"`
	LeaseUntil time.Time `bson:"lease_until"`
	CreatedAt  time.Time `bson:"created_at"`
	ExpiresAt  time.Time `bson:"expires_at"`
}

type webhookDeliveryDoc struct {
	ID            string     `bson:"_id"`
	EndpointID    string     `bson:"endpoint_id"`
	TenantID      string     `bson:"tenant_id"`
	EventID       string     `bson:"event_id"`
	EventType     string     `bson:"event_type"`
	Payload       string     `bson:"payload"`
	State         string     `bson:"state"`
	Attempts      int        `bson:"attempts"`
	NextAttemptAt time.Time  `bson:"next_attempt_at"`
	LeaseToken    string     `bson:"lease_token"`
	LeaseUntil    time.Time  `bson:"lease_until"`
	LastStatus    int        `bson:"last_status"`
	LastError     string     `bson:"last_error"`
	CreatedAt     time.Time  `bson:"created_at"`
	FinishedAt    *time.Time `bson:"finished_at"`
	ExpiresAt     time.Time  `bson:"expires_at"`
}

// groupDoc leaves out two fields that group updates never touch:
//   - "slot", which CreateGroup sets once (see newGroupDoc).
//   - "roles", a list of {role_id, created_at}. A missing field means none. It
//     is written only by $push and $pull, in AssignGroupRole, UnassignGroupRole
//     and DeleteRole.
//
// Who is in the group is in the user documents.
type groupDoc struct {
	ID          string    `bson:"_id"`
	TenantID    string    `bson:"tenant_id"`
	Name        string    `bson:"name"`
	Description string    `bson:"description"`
	CreatedAt   time.Time `bson:"created_at"`
	UpdatedAt   time.Time `bson:"updated_at"`
}

// newGroupDoc is a group as it is first written. Slot is a number from 0 to
// domain.MaxGroupsPerTenant-1 that is unique in the tenant, which holds that
// limit. It means nothing else and is never shown.
type newGroupDoc struct {
	Group groupDoc `bson:",inline"`
	Slot  int      `bson:"slot"`
}

type groupWithRolesDoc struct {
	Group groupDoc `bson:",inline"`
	Roles []struct {
		RoleID string `bson:"role_id"`
	} `bson:"roles"`
}

// namesDoc is the part of a user or a group that names other records. A group
// has no "groups".
type namesDoc struct {
	Roles []struct {
		RoleID string `bson:"role_id"`
	} `bson:"roles"`
	Groups []struct {
		GroupID string `bson:"group_id"`
	} `bson:"groups"`
}

func (d *namesDoc) roleIDs() []string {
	var ids []string
	for _, r := range d.Roles {
		ids = append(ids, r.RoleID)
	}
	return ids
}

func (d *namesDoc) groupIDs() []string {
	var ids []string
	for _, g := range d.Groups {
		ids = append(ids, g.GroupID)
	}
	return ids
}

type userFieldDoc struct {
	ID               string    `bson:"_id"`
	TenantID         string    `bson:"tenant_id"`
	Name             string    `bson:"name"`
	Label            string    `bson:"label"`
	Type             string    `bson:"type"`
	Options          []string  `bson:"options"`
	MaxLength        int       `bson:"max_length"`
	Edit             string    `bson:"edit"`
	VisibleToUser    bool      `bson:"visible_to_user"`
	RequiredAtSignUp bool      `bson:"required_at_sign_up"`
	CreatedAt        time.Time `bson:"created_at"`
	UpdatedAt        time.Time `bson:"updated_at"`
}

// invitationDoc leaves out the fields that only the store needs:
//   - "open_key" (see newInvitationDoc).
//   - The claim of an acceptance (see claimedInvitationDoc).
type invitationDoc struct {
	ID            string                     `bson:"_id"`
	TenantID      string                     `bson:"tenant_id"`
	Email         string                     `bson:"email"`
	Name          string                     `bson:"name"`
	TokenHash     string                     `bson:"token_hash"`
	RoleIDs       []string                   `bson:"role_ids"`
	GroupIDs      []string                   `bson:"group_ids"`
	Fields        map[string]json.RawMessage `bson:"fields"` // as in userDoc
	Status        string                     `bson:"status"`
	InvitedByType string                     `bson:"invited_by_type"`
	InvitedBy     string                     `bson:"invited_by"`
	Mailed        bool                       `bson:"mailed"`
	UserID        string                     `bson:"user_id"`
	ExpiresAt     time.Time                  `bson:"expires_at"`
	CreatedAt     time.Time                  `bson:"created_at"`
	UpdatedAt     time.Time                  `bson:"updated_at"`
	ClosedAt      *time.Time                 `bson:"closed_at"`
	DeleteAt      time.Time                  `bson:"delete_at"`
}

// newInvitationDoc is an invitation as it is first written. OpenKey is the
// address while it is pending and its own ID once it is closed. It is unique in
// the tenant, so an address has one pending invitation at most. An ID has no
// "@", so it never equals an address.
type newInvitationDoc struct {
	Invitation invitationDoc `bson:",inline"`
	OpenKey    string        `bson:"open_key"`
}

// claimedInvitationDoc is an invitation with its claim (see invitationClaim).
// Without one, claim_token, claim_until and claim_user_id are missing.
// ClaimedUserIDs has the user IDs of its claims. It stays when a claim ends, so
// that a user who was inserted late is still found. An ID is taken out when its
// user is about to be removed, or was not created and the claim is still there to
// say so. One that stays without a user does no harm.
type claimedInvitationDoc struct {
	Invitation     invitationDoc `bson:",inline"`
	ClaimToken     string        `bson:"claim_token"`
	ClaimUntil     time.Time     `bson:"claim_until"`
	ClaimedUserIDs []string      `bson:"claimed_user_ids"`
}

// invitedUserDoc is a user as AcceptInvitation writes it, in one document. Lists
// without entries are left out: $push cannot add to null.
type invitedUserDoc struct {
	User   userDoc          `bson:",inline"`
	Roles  []roleOfUserDoc  `bson:"roles,omitempty"`
	Groups []groupOfUserDoc `bson:"groups,omitempty"`
	OPAQUE *opaqueRecordDoc `bson:"opaque,omitempty"`
}

type roleOfUserDoc struct {
	RoleID    string    `bson:"role_id"`
	CreatedAt time.Time `bson:"created_at"`
}

type groupOfUserDoc struct {
	GroupID   string    `bson:"group_id"`
	CreatedAt time.Time `bson:"created_at"`
}
