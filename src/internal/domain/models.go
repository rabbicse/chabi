package domain

import (
	"encoding/json"
	"time"
)

const (
	StatusActive    = "active"
	StatusDisabled  = "disabled"
	StatusSuspended = "suspended"

	AppConfidential = "confidential"
	AppPublic       = "public"

	PurposeEmailVerification = "email_verification"
	PurposePasswordReset     = "password_reset"

	// PermissionAdmin grants management access to the holder's own tenant.
	PermissionAdmin = "chabi:admin"
	// RoleAdmin is seeded into every tenant and carries PermissionAdmin.
	RoleAdmin = "chabi-admin"
)

// The values of Tenant.MFARequired: who in the tenant must sign in with a
// second factor. Stores write and read "" as MFARequiredOff.
const (
	MFARequiredOff    = "off"
	MFARequiredAdmins = "admins"
	MFARequiredAll    = "all"
)

// The values of Tenant.SignUp: who can create an account by themselves. Stores
// write and read "" as SignUpOpen.
const (
	// SignUpOpen lets anyone sign up.
	SignUpOpen = "open"
	// SignUpInvited closes every self-service way to create an account.
	SignUpInvited = "invited"
)

// The sign-in methods a session records in AuthMethods. They are Chabi's own
// names for what it checked, not claim values.
const (
	AuthPassword   = "password"   // a password checked by Chabi
	AuthOPAQUE     = "opaque"     // a password proved with OPAQUE
	AuthExternal   = "external"   // an account at a social provider
	AuthTOTP       = "totp"       // a TOTP code as the second step
	AuthRecovery   = "recovery"   // a recovery code as the second step
	AuthWebAuthn   = "webauthn"   // a security key as the second step
	AuthPasskey    = "passkey"    // a passkey with user verification
	AuthRemembered = "remembered" // the second step skipped on a remembered device
)

// Tenant is the isolation boundary: users, applications, roles and sessions
// all belong to exactly one tenant.
type Tenant struct {
	ID        string    `json:"id"`
	Slug      string    `json:"slug"`
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
	// SSOApplicationID is the application that holds shared sign-ins, or "".
	// Only SetTenantSSOApplication changes it.
	SSOApplicationID string `json:"sso_application_id,omitempty"`
	// MFARememberDays is how many days a user may skip the MFA step on a
	// device they asked to remember. 0 turns remembering off.
	MFARememberDays int `json:"mfa_remember_days"`
	// MFARequired says who must sign in with a second factor: MFARequiredOff,
	// MFARequiredAdmins or MFARequiredAll. Stores read "" as MFARequiredOff.
	MFARequired string `json:"mfa_required"`
	// PasswordMinLength, MaxFailedLogins and LockoutSeconds tighten the
	// server's password and lockout settings for this tenant. 0 follows the
	// server.
	PasswordMinLength int `json:"password_min_length"`
	MaxFailedLogins   int `json:"max_failed_logins"`
	LockoutSeconds    int `json:"lockout_seconds"`
	// SignUp says who can create an account by themselves: SignUpOpen or
	// SignUpInvited. Stores read "" as SignUpOpen. The service counts any
	// other value as closed.
	SignUp string `json:"sign_up"`
}

// Application is a registered client of a tenant. Users are not owned by an
// application; any application in a tenant can sign in that tenant's users.
type Application struct {
	ID               string    `json:"id"`
	TenantID         string    `json:"tenant_id"`
	Name             string    `json:"name"`
	Type             string    `json:"type"`
	ClientID         string    `json:"client_id"`
	ClientSecretHash string    `json:"-"`
	RedirectURIs     []string  `json:"redirect_uris"`
	AllowedOrigins   []string  `json:"allowed_origins"`
	AccessTokenTTL   int64     `json:"access_token_ttl_seconds"`
	RefreshTokenTTL  int64     `json:"refresh_token_ttl_seconds"`
	Status           string    `json:"status"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
	// SSOEnabled lets users open this application from a shared sign-in. Only
	// SetApplicationSSO changes it.
	SSOEnabled bool `json:"sso_enabled,omitempty"`
	// WebAuthnRPID and WebAuthnOrigins are the relying party for security
	// keys. WebAuthn is on for the application only when both are set.
	WebAuthnRPID    string   `json:"webauthn_rp_id"`
	WebAuthnOrigins []string `json:"webauthn_origins"`
	// TrackDevices ties this application's sign-ins to known devices: device
	// tokens, the new-device email and remembering a device for MFA. Off by
	// default, so that apps written before known devices are unchanged.
	TrackDevices bool `json:"track_devices"`
	// RequireDPoP refuses every token request of this application that
	// carries no DPoP proof. Off by default, so that bearer clients are
	// unchanged.
	RequireDPoP bool `json:"require_dpop"`
	// TokenFields are the IDs of the user fields that this application's tokens
	// carry, in order. An ID whose declaration is gone means nothing. It is not
	// in the JSON, which must show names. It is never nil when read from a store.
	TokenFields []string `json:"-"`
}

type User struct {
	ID            string     `json:"id"`
	TenantID      string     `json:"tenant_id"`
	Email         string     `json:"email"`
	Name          string     `json:"name"`
	PasswordHash  string     `json:"-"`
	Status        string     `json:"status"`
	EmailVerified bool       `json:"email_verified"`
	FailedLogins  int        `json:"-"`
	LockedUntil   *time.Time `json:"locked_until,omitempty"`
	LastLoginAt   *time.Time `json:"last_login_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
	// Fields are the user's values as JSON, by the ID of the UserField. A value
	// whose declaration is gone means nothing. It is not in the JSON, so that a
	// response never shows a value which the reader may not see.
	Fields map[string]json.RawMessage `json:"-"`
}

type Permission struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenant_id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
}

type Role struct {
	ID          string    `json:"id"`
	TenantID    string    `json:"tenant_id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Permissions []string  `json:"permissions"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// RoleRef names a role without its permissions, and says where its holder has
// it from: Direct if it is assigned to the holder, and Groups, the user's
// groups that have it, sorted by name. A role can be both. Groups is never
// nil; an application's roles are always direct.
type RoleRef struct {
	ID     string     `json:"id"`
	Name   string     `json:"name"`
	Direct bool       `json:"direct"`
	Groups []GroupRef `json:"groups"`
}

// EffectivePermission is one permission a user holds and the roles that grant
// it. Reserved marks the built-in chabi: (and legacy keyora:) permissions.
type EffectivePermission struct {
	Permission string    `json:"permission"`
	Reserved   bool      `json:"reserved"`
	Roles      []RoleRef `json:"roles"`
}

// Session is one sign-in on one device. Refresh tokens rotate inside it.
type Session struct {
	ID            string     `json:"id"`
	TenantID      string     `json:"tenant_id"`
	UserID        string     `json:"user_id"`
	ApplicationID string     `json:"application_id"`
	IP            string     `json:"ip"`
	UserAgent     string     `json:"user_agent"`
	CreatedAt     time.Time  `json:"created_at"`
	LastUsedAt    time.Time  `json:"last_used_at"`
	ExpiresAt     time.Time  `json:"expires_at"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	// SSOSessionID is the shared sign-in that opened this session, or "". If
	// it is missing or has ended, so has this session. If it has only expired,
	// this session still works.
	SSOSessionID string `json:"-"`
	// AuthTime is when the user last proved who they are. A session opened
	// from a shared sign-in copies its time. If it is not set, stores return
	// CreatedAt.
	AuthTime time.Time `json:"-"`
	// DeviceID is the known device the session was opened on, or "". It may
	// name a device that has since been removed; removing a device revokes
	// its sessions.
	DeviceID string `json:"device_id,omitempty"`
	// AuthMethods is how the user signed in (AuthPassword, AuthTOTP and so
	// on), in order, written once when the session is created. A session
	// opened from a shared sign-in copies its list. Sessions opened before
	// this was recorded have none.
	AuthMethods []string `json:"-"`
}

// FromSharedSignIn reports whether the session was opened from a shared
// sign-in (single sign-on). Session lists show this, but never which one.
func (s *Session) FromSharedSignIn() bool { return s.SSOSessionID != "" }

// MarshalJSON adds from_shared_sign_in, which is always present, to the
// session's fields. SSOSessionID itself is never shown. Do not embed Session
// in another struct: the value-receiver method would be promoted to it.
func (s Session) MarshalJSON() ([]byte, error) {
	type plain Session // no methods, so no recursion
	return json.Marshal(struct {
		plain
		FromSharedSignIn bool `json:"from_shared_sign_in"`
	}{plain(s), s.FromSharedSignIn()})
}

// Active reports whether the session can still be used at the given time.
func (s *Session) Active(now time.Time) bool {
	return s.RevokedAt == nil && now.Before(s.ExpiresAt)
}

// MaxDeviceNameLength is the longest device name, in characters.
const MaxDeviceNameLength = 64

// Device is a known device of a user: the app on it holds a device token, of
// which only the SHA-256 hash is stored. The token and its hash never appear in
// any response except the sign-in that created the device, which returns the
// token once.
type Device struct {
	ID         string    `json:"id"`
	TenantID   string    `json:"tenant_id"`
	UserID     string    `json:"user_id"`
	Name       string    `json:"name"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	LastIP     string    `json:"last_ip"`
	UserAgent  string    `json:"user_agent"`
	// TrustedUntil is set while the user may skip the MFA step on this device.
	TrustedUntil *time.Time `json:"trusted_until"`
	// TrustStamp binds the trust to the password and MFA setup it was granted
	// under. See service.trustStamp.
	TrustStamp string `json:"-"`
	TokenHash  string `json:"-"`
}

// RefreshToken stores only the SHA-256 of the opaque token handed to clients.
type RefreshToken struct {
	ID        string
	SessionID string
	TokenHash string
	CreatedAt time.Time
	ExpiresAt time.Time
	UsedAt    *time.Time
	// DPoPJKT is the thumbprint of the key the token is bound to, or "" for a
	// token that any holder can use.
	DPoPJKT string
}

// VerificationToken backs email verification and password reset links.
type VerificationToken struct {
	ID        string
	TenantID  string
	UserID    string
	Purpose   string
	TokenHash string
	CreatedAt time.Time
	ExpiresAt time.Time
	UsedAt    *time.Time
}

// SSOSession is a shared sign-in: it lets a user who has signed in once open
// sessions in other applications of the tenant. ApplicationID is the sign-in
// app. Only the SHA-256 hash of its token is stored. Once EndedAt is set it
// never works again. If it has only expired, sessions it opened still work.
// It is not shown in any API response.
type SSOSession struct {
	ID, TenantID, UserID, ApplicationID        string
	TokenHash, SecurityStamp                   string
	AuthTime, CreatedAt, LastUsedAt, ExpiresAt time.Time
	EndedAt                                    *time.Time
	// AuthMethods is how the user signed in, as Session.AuthMethods. A
	// renewal replaces it together with AuthTime.
	AuthMethods []string
}

// MFA is a user's second sign-in factor. It is set up but not in use until
// ConfirmedAt is set. Stores accept a change only if both ID and Version still
// match, so two requests can never both use the same code.
type MFA struct {
	// ID changes each time the user sets up MFA again.
	ID       string
	UserID   string
	TenantID string
	// Version is set by the store and changes with every update.
	Version int64
	// TOTPSecret is encrypted. See security.Vault.
	TOTPSecret string
	// LastStep is the newest time step used. No code for that step or an
	// earlier one is accepted.
	LastStep int64
	// RecoveryHashes holds keyed hashes of the unused recovery codes.
	RecoveryHashes []string
	// Failures counts guesses since the last correct code. Each guess is
	// counted before it is checked, and a lock running out does not reset it.
	Failures    int
	LockedUntil *time.Time
	// TokensSpentThrough makes an mfa_token single use. Each mfa_token
	// carries a number, its issue time in Unix nanoseconds or more (see
	// service.requireMFA). A token whose number is at or below this one is
	// spent. A successful second step sets it to its token's number in the
	// same write that uses up the code, so it never goes down while the
	// record lives. 0 for a new record.
	TokensSpentThrough int64
	CreatedAt          time.Time
	ConfirmedAt        *time.Time
}

type AuditEvent struct {
	ID        string            `json:"id"`
	TenantID  string            `json:"tenant_id"`
	Type      string            `json:"type"`
	ActorType string            `json:"actor_type"`
	ActorID   string            `json:"actor_id"`
	TargetID  string            `json:"target_id,omitempty"`
	IP        string            `json:"ip,omitempty"`
	UserAgent string            `json:"user_agent,omitempty"`
	RequestID string            `json:"request_id,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
}

// AuthorizationCode is a pending OAuth 2.0 authorization code. Only the
// SHA-256 of the code is stored. It is bound to the application, redirect URI
// and PKCE challenge it was issued for, and to the session opened at sign-in.
type AuthorizationCode struct {
	ID            string
	CodeHash      string
	TenantID      string
	ApplicationID string
	UserID        string
	SessionID     string
	RedirectURI   string
	CodeChallenge string
	Scope         string
	Nonce         string
	CreatedAt     time.Time
	ExpiresAt     time.Time
	UsedAt        *time.Time
}

// LegacyCredential holds the salt and verifier of a user registered through
// the tutorial-compatibility API. The verifier is password-equivalent: anyone
// who reads it can log in as the user. It exists only so clients written for
// the original tutorial keep working; see docs/legacy-tutorial-api.md.
type LegacyCredential struct {
	UserID    string
	TenantID  string
	Username  string
	Salt      []byte
	Verifier  []byte
	CreatedAt time.Time
}

// OPAQUEHashPrefix starts the User.PasswordHash of a user whose password is
// held as an OPAQUE record. No password hash from the password hasher has it.
const OPAQUEHashPrefix = "opaque$"

// OPAQUERecord is the server's registration record for one user's password.
// It cannot be used to learn the password without guessing it. A user has at
// most one; setting a new one replaces the old.
type OPAQUERecord struct {
	ID, TenantID, UserID string
	Suite                int
	Record               []byte
	CreatedAt            time.Time
}

// PasswordHash is the value stored in User.PasswordHash while this record is
// the user's password.
func (r *OPAQUERecord) PasswordHash() string { return OPAQUEHashPrefix + r.ID }

// OPAQUELogin is one OPAQUE sign-in in progress, between its two steps. It can
// be used once. A fake sign-in, for an email with no OPAQUE record, has an
// empty RecordID, and an empty UserID too if the email has no account.
type OPAQUELogin struct {
	ID            string // security.HashToken of the login_id the client holds
	TenantID      string
	UserID        string // "" if the email has no account
	ApplicationID string
	RecordID      string // "" for a fake sign-in
	State         string // sealed expected client MAC
	ExpiresAt     time.Time
	UsedAt        *time.Time
}

// WebAuthnCredential is a registered security key or passkey, used as a
// second factor. It counts only while MFAID is the user's active, confirmed
// MFA record. Never log or audit its key material.
type WebAuthnCredential struct {
	ID             string
	TenantID       string
	UserID         string
	MFAID          string
	RPID           string
	CredentialID   []byte
	PublicKey      []byte
	AAGUID         []byte
	SignCount      uint32
	Transports     []string
	BackupEligible bool
	BackupState    bool
	Name           string
	CreatedAt      time.Time
	LastUsedAt     *time.Time
}

// Kinds of WebAuthnChallenge.
const (
	WebAuthnRegister = "register"
	WebAuthnLogin    = "login"
	PasskeyRegister  = "passkey_register"
	PasskeyLogin     = "passkey_login"
)

// WebAuthnChallenge is a challenge issued to a browser. It is single use.
// ID is a hash of the identifier the client holds. Never log or audit it.
type WebAuthnChallenge struct {
	ID            string
	TenantID      string
	UserID        string
	ApplicationID string
	MFAID         string
	Kind          string
	Challenge     []byte
	// UserHandle is the handle offered by a passkey registration.
	UserHandle []byte
	ExpiresAt  time.Time
	UsedAt     *time.Time
}

// Passkey is a registered passkey, used to sign in on its own. It belongs to
// the user, not to an MFA record. Never log or audit its credential ID, user
// handle or key material.
type Passkey struct {
	ID             string
	TenantID       string
	UserID         string
	RPID           string
	CredentialID   []byte
	PublicKey      []byte
	AAGUID         []byte
	UserHandle     []byte
	SignCount      uint32
	Transports     []string
	BackupEligible bool
	BackupState    bool
	Name           string
	CreatedAt      time.Time
	LastUsedAt     *time.Time
}

// Social sign-in providers.
const (
	ProviderGoogle = "google"
	ProviderGitHub = "github"
)

// ClaimMapping names the ID token members read from a generic provider. There
// is no mapping for the subject.
type ClaimMapping struct {
	Email         string `json:"email"`
	EmailVerified string `json:"email_verified"`
	Name          string `json:"name"`
}

// IdentityProvider is a tenant's configuration of one social sign-in
// provider. ClientSecret is sealed; never log, audit or return it.
type IdentityProvider struct {
	TenantID       string
	Provider       string
	ClientID       string
	ClientSecret   string
	Enabled        bool
	AllowSignUp    bool
	AllowedDomains []string
	CreatedAt      time.Time
	UpdatedAt      time.Time
	// Issuer is the issuer URL of a generic OpenID Connect provider, and
	// empty for Google and GitHub. The fields after it are a generic
	// provider's too.
	Issuer             string
	Scopes             []string
	ClaimMapping       ClaimMapping
	TrustEmailVerified bool
	// DisplayName is what people call the provider.
	DisplayName string
}

// Generic reports whether the provider is named by its issuer.
func (p *IdentityProvider) Generic() bool { return p.Issuer != "" }

// ExternalIdentity links a user to an account at a social provider. Subject
// is the provider's stable identifier, never the email.
type ExternalIdentity struct {
	ID         string
	TenantID   string
	UserID     string
	Provider   string
	Subject    string
	Email      string
	CreatedAt  time.Time
	LastUsedAt *time.Time
	// Issuer is the issuer of the provider the account was linked at, empty
	// for Google and GitHub.
	Issuer string
}

// ExternalLogin is the state of one sign-in or link in progress at a
// provider. It is single use. ID is a hash of the state the browser holds;
// Verifier, Nonce and AuthorizeRequest are sealed. Never log or audit them.
type ExternalLogin struct {
	ID               string
	TenantID         string
	ApplicationID    string
	Provider         string
	RedirectURI      string
	Verifier         string
	Nonce            string
	LinkUserID       string // "" for a sign-in
	AuthorizeRequest string
	ExpiresAt        time.Time
	UsedAt           *time.Time
}

// Idempotency record states.
const (
	IdempotencyPending = "pending"
	IdempotencyDone    = "done"
)

// IdempotencyRecord remembers one use of an idempotency key on a create. ID
// is a hash of the caller, tenant, operation and key; the raw key is never
// stored. Fingerprint is a hash of the request without any password. Token
// identifies the request that holds a pending record, so that only it can
// complete or release the record. LeaseUntil is when another request may take
// over a pending record whose holder seems to have died; ResourceID is the
// created resource once the record is done.
type IdempotencyRecord struct {
	ID          string
	Fingerprint string
	State       string // IdempotencyPending or IdempotencyDone
	Token       string
	ResourceID  string
	LeaseUntil  time.Time
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

// Webhook endpoint states, and why an endpoint is disabled.
const (
	WebhookActive   = "active"
	WebhookDisabled = "disabled"

	WebhookReasonAdmin    = "admin"
	WebhookReasonFailures = "failures"
)

// Webhook delivery states.
const (
	DeliveryPending   = "pending"
	DeliveryDelivered = "delivered"
	DeliveryFailed    = "failed"
)

// WebhookTestEvent is the type of the made-up event of a test delivery.
const WebhookTestEvent = "webhook.test"

// WebhookEndpoint is where events are posted. TenantID "" means server-wide.
// Secret and PreviousSecret are sealed; never log, audit or return them.
type WebhookEndpoint struct {
	ID, TenantID, URL, Description string
	EventTypes                     []string // "*", "user.*", "user.login.failed"
	Secret                         string   `json:"-"`
	PreviousSecret                 string   `json:"-"` // "" unless a rotation is in its overlap
	PreviousSecretUntil            *time.Time
	Status                         string // WebhookActive or WebhookDisabled
	DisabledReason                 string // "", WebhookReasonAdmin or WebhookReasonFailures
	ConsecutiveFailures            int
	FailingSince                   *time.Time
	LastSuccessAt                  *time.Time
	LastFailureAt                  *time.Time
	CreatedAt, UpdatedAt           time.Time
}

// WebhookEvent is an outbox row: one audit event waiting to be fanned out. ID
// is the audit event's ID and Payload is its version 1 export line.
type WebhookEvent struct {
	ID, TenantID, Type, Payload string
	LeaseToken                  string
	LeaseUntil                  time.Time
	CreatedAt, ExpiresAt        time.Time
}

// WebhookDelivery is one event for one endpoint. TenantID is the endpoint's.
type WebhookDelivery struct {
	ID, EndpointID, TenantID, EventID, EventType, Payload string
	State                                                 string // DeliveryPending, DeliveryDelivered or DeliveryFailed
	Attempts                                              int
	NextAttemptAt                                         time.Time
	LeaseToken                                            string
	LeaseUntil                                            time.Time
	LastStatus                                            int    // HTTP status of the last attempt, 0 if none arrived
	LastError                                             string // a fixed reason, "" after success
	CreatedAt                                             time.Time
	FinishedAt                                            *time.Time
	ExpiresAt                                             time.Time
}
