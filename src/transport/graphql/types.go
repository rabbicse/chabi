package graphqlapi

import (
	"encoding/json"
	"errors"
	"math"
	"time"

	graphql "github.com/graph-gophers/graphql-go"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/service"
)

// The structs in this file are what the schema's object types resolve from,
// field by field. Each is filled from a domain value by an explicit
// conversion, so a stored secret (a password hash, a client secret hash) has
// no way into a response: there is no field to carry it.

type tenant struct {
	ID                   graphql.ID
	Slug, Name, Status   string
	MfaRememberDays      int32
	SsoApplicationID     *graphql.ID
	MfaRequired          string
	PasswordMinLength    int32
	MaxFailedLogins      int32
	LockoutSeconds       int32
	SignUp               string
	CreatedAt, UpdatedAt graphql.Time
	Etag                 string
}

func newTenant(t *domain.Tenant) *tenant {
	return &tenant{ID: graphql.ID(t.ID), Slug: t.Slug, Name: t.Name, Status: t.Status,
		MfaRememberDays: i32(int64(t.MFARememberDays)), SsoApplicationID: optional(graphql.ID(t.SSOApplicationID)),
		MfaRequired: t.MFARequired, PasswordMinLength: i32(int64(t.PasswordMinLength)), MaxFailedLogins: i32(int64(t.MaxFailedLogins)),
		LockoutSeconds: i32(int64(t.LockoutSeconds)), SignUp: t.SignUp, CreatedAt: ts(t.CreatedAt), UpdatedAt: ts(t.UpdatedAt), Etag: service.ETag(t)}
}

// tenantPolicyValues is one set of a tenant's policy values.
type tenantPolicyValues struct {
	MfaRequired       string
	PasswordMinLength int32
	MaxFailedLogins   int32
	LockoutSeconds    int32
	SignUp            string
}

func newTenantPolicyValues(v service.PolicyValues) tenantPolicyValues {
	return tenantPolicyValues{MfaRequired: v.MFARequired, PasswordMinLength: i32(int64(v.PasswordMinLength)),
		MaxFailedLogins: i32(int64(v.MaxFailedLogins)), LockoutSeconds: i32(int64(v.LockoutSeconds)), SignUp: v.SignUp}
}

type policyRange struct{ Min, Max int32 }

func newPolicyRange(r service.PolicyRange) *policyRange {
	return &policyRange{Min: i32(int64(r.Min)), Max: i32(int64(r.Max))}
}

type tenantPolicyLimits struct {
	PasswordMinLength, MaxFailedLogins, LockoutSeconds *policyRange
}

// tenantPolicy is the stored values, the effective values and the limits.
// Its etag is the tenant's.
type tenantPolicy struct {
	MfaRequired       string
	PasswordMinLength int32
	MaxFailedLogins   int32
	LockoutSeconds    int32
	SignUp            string
	Effective         *tenantPolicyValues
	Limits            *tenantPolicyLimits
	Etag              string
}

func newTenantPolicy(p *service.TenantPolicy) *tenantPolicy {
	stored, effective := newTenantPolicyValues(p.PolicyValues), newTenantPolicyValues(p.Effective)
	return &tenantPolicy{MfaRequired: stored.MfaRequired, PasswordMinLength: stored.PasswordMinLength,
		MaxFailedLogins: stored.MaxFailedLogins, LockoutSeconds: stored.LockoutSeconds, SignUp: stored.SignUp, Effective: &effective,
		Limits: &tenantPolicyLimits{PasswordMinLength: newPolicyRange(p.Limits.PasswordMinLength),
			MaxFailedLogins: newPolicyRange(p.Limits.MaxFailedLogins), LockoutSeconds: newPolicyRange(p.Limits.LockoutSeconds)},
		Etag: p.ETag}
}

type application struct {
	ID, TenantID           graphql.ID
	Name, Type, ClientID   string
	RedirectURIs           []string
	AllowedOrigins         []string
	AccessTokenTTLSeconds  int32
	RefreshTokenTTLSeconds int32
	Status                 string
	TrackDevices           bool
	RequireDpop            bool
	SsoEnabled             bool
	CreatedAt, UpdatedAt   graphql.Time
	WebauthnRPID           string
	WebauthnOrigins        []string
	TokenFields            []string
	Etag                   string
}

func newApplication(a *service.ApplicationView) *application {
	return &application{ID: graphql.ID(a.ID), TenantID: graphql.ID(a.TenantID), Name: a.Name, Type: a.Type, ClientID: a.ClientID,
		RedirectURIs: a.RedirectURIs, AllowedOrigins: a.AllowedOrigins,
		AccessTokenTTLSeconds: i32(a.AccessTokenTTL), RefreshTokenTTLSeconds: i32(a.RefreshTokenTTL),
		Status: a.Status, TrackDevices: a.TrackDevices, RequireDpop: a.RequireDPoP, SsoEnabled: a.SSOEnabled, CreatedAt: ts(a.CreatedAt), UpdatedAt: ts(a.UpdatedAt),
		WebauthnRPID: a.WebAuthnRPID, WebauthnOrigins: orEmpty(a.WebAuthnOrigins), TokenFields: orEmpty(a.TokenFields), Etag: service.ETag(a)}
}

// applicationWithSecret is returned only by createApplication and
// rotateApplicationSecret, the two operations that generate a secret.
type applicationWithSecret struct {
	Application  *application
	ClientSecret *string
	Replayed     bool
}

type user struct {
	ID, TenantID             graphql.ID
	Email, Name, Status      string
	EmailVerified            bool
	LockedUntil, LastLoginAt *graphql.Time
	Fields                   fieldValues
	CreatedAt, UpdatedAt     graphql.Time
	Etag                     string
}

func newUser(u *service.UserView) *user { return userOf(u.User, u.Fields, service.ETag(u)) }

// newAdminUser is the user as an administrator sees them.
func newAdminUser(u *service.AdminUserView) *user { return userOf(u.User, u.Fields, service.ETag(u)) }

func userOf(u *domain.User, fields fieldValues, etag string) *user {
	return &user{ID: graphql.ID(u.ID), TenantID: graphql.ID(u.TenantID), Email: u.Email, Name: u.Name, Status: u.Status,
		EmailVerified: u.EmailVerified, LockedUntil: optionalTime(u.LockedUntil), LastLoginAt: optionalTime(u.LastLoginAt), Fields: fields,
		CreatedAt: ts(u.CreatedAt), UpdatedAt: ts(u.UpdatedAt), Etag: etag}
}

type profile struct {
	User               *user
	Roles, Permissions []string
	Fields             fieldValues
	Etag               string
}

func newProfile(p *service.Profile) *profile {
	return &profile{User: newUser(p.UserView), Roles: p.Roles, Permissions: p.Permissions, Fields: p.Fields, Etag: service.ProfileETag(p)}
}

type permission struct {
	ID, TenantID      graphql.ID
	Name, Description string
	CreatedAt         graphql.Time
}

func newPermission(p *domain.Permission) *permission {
	return &permission{ID: graphql.ID(p.ID), TenantID: graphql.ID(p.TenantID), Name: p.Name, Description: p.Description,
		CreatedAt: ts(p.CreatedAt)}
}

type role struct {
	ID, TenantID         graphql.ID
	Name, Description    string
	Permissions          []string
	CreatedAt, UpdatedAt graphql.Time
	Etag                 string
}

type group struct {
	ID, TenantID         graphql.ID
	Name, Description    string
	CreatedAt, UpdatedAt graphql.Time
	Etag                 string
}

func newGroup(g *domain.Group) *group {
	return &group{ID: graphql.ID(g.ID), TenantID: graphql.ID(g.TenantID), Name: g.Name, Description: g.Description,
		CreatedAt: ts(g.CreatedAt), UpdatedAt: ts(g.UpdatedAt), Etag: service.ETag(g)}
}

type groupRef struct {
	ID   graphql.ID
	Name string
}

// invitation is what an administrator sees. The hash of the token has no field.
type invitation struct {
	ID, TenantID             graphql.ID
	Email, Name, Status      string
	RoleIDs, GroupIDs        []graphql.ID
	Fields                   fieldValues
	InvitedByType, InvitedBy string
	Mailed                   bool
	UserID                   *graphql.ID
	ExpiresAt                graphql.Time
	CreatedAt, UpdatedAt     graphql.Time
	ClosedAt                 *graphql.Time
}

func newInvitation(i *service.InvitationView) *invitation {
	return &invitation{ID: graphql.ID(i.ID), TenantID: graphql.ID(i.TenantID), Email: i.Email, Name: i.Name, Status: i.Status,
		RoleIDs: graphqlIDs(i.RoleIDs), GroupIDs: graphqlIDs(i.GroupIDs), Fields: i.Fields, InvitedByType: i.InvitedByType, InvitedBy: i.InvitedBy,
		Mailed: i.Mailed, UserID: optional(graphql.ID(i.UserID)), ExpiresAt: ts(i.ExpiresAt), CreatedAt: ts(i.CreatedAt), UpdatedAt: ts(i.UpdatedAt),
		ClosedAt: optionalTime(i.ClosedAt)}
}

func graphqlIDs(ids []string) []graphql.ID {
	out := make([]graphql.ID, len(ids))
	for i, id := range ids {
		out[i] = graphql.ID(id)
	}
	return out
}

// invitationWithToken is returned only by createInvitation and
// resendInvitation. Token is nil if Chabi mailed it.
type invitationWithToken struct {
	Invitation *invitation
	Token      *string
}

// invitationInfo is what the invited person sees.
type invitationInfo struct {
	TenantName, Email, Name string
	ExpiresAt               graphql.Time
}

type roleRef struct {
	ID     graphql.ID
	Name   string
	Direct bool
	Groups []*groupRef
}

type effectivePermission struct {
	Permission string
	Reserved   bool
	Roles      []*roleRef
}

func newEffectivePermission(p domain.EffectivePermission) *effectivePermission {
	roles := make([]*roleRef, len(p.Roles))
	for i, r := range p.Roles {
		groups := make([]*groupRef, len(r.Groups))
		for j, g := range r.Groups {
			groups[j] = &groupRef{ID: graphql.ID(g.ID), Name: g.Name}
		}
		roles[i] = &roleRef{ID: graphql.ID(r.ID), Name: r.Name, Direct: r.Direct, Groups: groups}
	}
	return &effectivePermission{Permission: p.Permission, Reserved: p.Reserved, Roles: roles}
}

func newRole(r *domain.Role) *role {
	return &role{ID: graphql.ID(r.ID), TenantID: graphql.ID(r.TenantID), Name: r.Name, Description: r.Description,
		Permissions: r.Permissions, CreatedAt: ts(r.CreatedAt), UpdatedAt: ts(r.UpdatedAt), Etag: service.ETag(r)}
}

type session struct {
	ID, TenantID, UserID, ApplicationID graphql.ID
	DeviceID                            *graphql.ID
	IP, UserAgent                       string
	CreatedAt, LastUsedAt, ExpiresAt    graphql.Time
	RevokedAt                           *graphql.Time
	FromSharedSignIn                    bool
}

func newSession(s *domain.Session) *session {
	return &session{ID: graphql.ID(s.ID), TenantID: graphql.ID(s.TenantID), UserID: graphql.ID(s.UserID),
		ApplicationID: graphql.ID(s.ApplicationID), DeviceID: optional(graphql.ID(s.DeviceID)), IP: s.IP, UserAgent: s.UserAgent,
		CreatedAt: ts(s.CreatedAt), LastUsedAt: ts(s.LastUsedAt), ExpiresAt: ts(s.ExpiresAt), RevokedAt: optionalTime(s.RevokedAt), FromSharedSignIn: s.FromSharedSignIn()}
}

type auditEvent struct {
	ID, TenantID                       graphql.ID
	Type, ActorType, ActorID           string
	TargetID, IP, UserAgent, RequestID *string
	Metadata                           stringMap
	CreatedAt                          graphql.Time
}

func newAuditEvent(e *domain.AuditEvent) *auditEvent {
	md := stringMap{}
	for k, v := range e.Metadata {
		md[k] = v
	}
	return &auditEvent{ID: graphql.ID(e.ID), TenantID: graphql.ID(e.TenantID), Type: e.Type, ActorType: e.ActorType, ActorID: e.ActorID,
		TargetID: optional(e.TargetID), IP: optional(e.IP), UserAgent: optional(e.UserAgent), RequestID: optional(e.RequestID),
		Metadata: md, CreatedAt: ts(e.CreatedAt)}
}

type tokens struct {
	AccessToken, TokenType string
	ExpiresIn              int32
	RefreshToken           *string
	RefreshExpiresIn       *int32
	SessionID              *graphql.ID
	IDToken, Scope         *string
}

func newTokens(t *service.Tokens, scope string) *tokens {
	out := &tokens{AccessToken: t.AccessToken, TokenType: t.TokenType, ExpiresIn: i32(t.ExpiresIn),
		RefreshToken: optional(t.RefreshToken), SessionID: optional(graphql.ID(t.SessionID)),
		IDToken: optional(t.IDToken), Scope: optional(scope)}
	if t.RefreshExpiresIn != 0 {
		n := i32(t.RefreshExpiresIn)
		out.RefreshExpiresIn = &n
	}
	return out
}

type loginResult struct {
	Tokens        *tokens
	User          *user
	Device        *deviceGrant
	RecoveryCodes *[]string
}

func newLoginResult(t *service.Tokens, u *service.UserView) *loginResult {
	return &loginResult{Tokens: newTokens(t, ""), User: newUser(u), Device: newDeviceGrant(t.Device), RecoveryCodes: optionalList(t.RecoveryCodes)}
}

type deviceGrant struct {
	ID    graphql.ID
	Token *string
}

func newDeviceGrant(g *service.DeviceGrant) *deviceGrant {
	if g == nil {
		return nil
	}
	return &deviceGrant{ID: graphql.ID(g.ID), Token: optional(g.Token)}
}

// device has no field for the device's token, its hash or its trust stamp.
type device struct {
	ID, TenantID, UserID    graphql.ID
	Name, LastIP, UserAgent string
	CreatedAt, LastSeenAt   graphql.Time
	TrustedUntil            *graphql.Time
}

func newDevice(d *domain.Device) *device {
	return &device{ID: graphql.ID(d.ID), TenantID: graphql.ID(d.TenantID), UserID: graphql.ID(d.UserID),
		Name: d.Name, LastIP: d.LastIP, UserAgent: d.UserAgent, CreatedAt: ts(d.CreatedAt), LastSeenAt: ts(d.LastSeenAt),
		TrustedUntil: optionalTime(d.TrustedUntil)}
}

type mfaStatus struct {
	Enabled             bool
	EnabledAt           *graphql.Time
	RecoveryCodesLeft   int32
	WebauthnCredentials int32
}

// webauthnRegistration, webauthnLoginChallenge: PublicKey is the options as
// JSON.
type webauthnRegistration struct {
	RegistrationID, PublicKey string
	ExpiresIn                 int32
}

type webauthnLoginChallenge struct {
	ChallengeID, PublicKey string
	ExpiresIn              int32
}

type webauthnCredential struct {
	ID         graphql.ID
	Name       string
	CreatedAt  graphql.Time
	LastUsedAt *graphql.Time
	BackedUp   bool
}

func newWebauthnCredential(k service.WebAuthnKey) *webauthnCredential {
	return &webauthnCredential{ID: graphql.ID(k.ID), Name: k.Name, CreatedAt: ts(k.CreatedAt),
		LastUsedAt: optionalTime(k.LastUsedAt), BackedUp: k.BackedUp}
}

// passkeyRegistration, passkeyLoginChallenge: PublicKey is the options as JSON.
type passkeyRegistration struct {
	RegistrationID, PublicKey string
	ExpiresIn                 int32
}

type passkeyLoginChallenge struct {
	ChallengeID, PublicKey string
	ExpiresIn              int32
}

// opaqueLoginStart, opaqueRegistration: KE2 and RegistrationResponse are
// base64url without padding. OPAQUE is experimental, off by default, not
// independently reviewed.
type opaqueLoginStart struct {
	LoginID, KE2 string
	ExpiresIn    int32
}

type opaqueRegistration struct {
	RegistrationID, RegistrationResponse string
	ExpiresIn                            int32
}

func newOpaqueRegistration(reg *service.OPAQUERegistration) *opaqueRegistration {
	return &opaqueRegistration{RegistrationID: reg.RegistrationID,
		RegistrationResponse: pake.EncodeText(reg.Response), ExpiresIn: i32(int64(reg.ExpiresIn))}
}

type passkey struct {
	ID         graphql.ID
	Name       string
	CreatedAt  graphql.Time
	LastUsedAt *graphql.Time
	BackedUp   bool
}

func newPasskey(k service.PasskeyView) *passkey {
	return &passkey{ID: graphql.ID(k.ID), Name: k.Name, CreatedAt: ts(k.CreatedAt),
		LastUsedAt: optionalTime(k.LastUsedAt), BackedUp: k.BackedUp}
}

func newPasskeys(keys []service.PasskeyView) *[]*passkey {
	out := make([]*passkey, 0, len(keys))
	for _, k := range keys {
		out = append(out, newPasskey(k))
	}
	return &out
}

type totpSetup struct {
	Secret, OtpauthURI string
	ExpiresIn          int32
}

func newTotpSetup(s *service.TOTPSetup) *totpSetup {
	return &totpSetup{Secret: s.Secret, OtpauthURI: s.URI, ExpiresIn: i32(s.ExpiresIn)}
}

type tokenIntrospection struct {
	Active              bool
	Subject, TenantID   *graphql.ID
	ClientID            *string
	SessionID           *graphql.ID
	Email               *string
	Roles, Permissions  []string
	Issuer              *string
	ExpiresAt, IssuedAt *graphql.Time
	Audience            []string
	NotBefore           *graphql.Time
	TokenID, TokenType  *string
	ConfirmationJkt     *string
	Amr                 *[]string
	AuthTime            *graphql.Time
	Scope               *string
}

func newTokenIntrospection(in *service.Introspection) *tokenIntrospection {
	return &tokenIntrospection{Active: in.Active, Subject: optional(graphql.ID(in.Subject)), TenantID: optional(graphql.ID(in.TenantID)),
		ClientID: optional(in.ClientID), SessionID: optional(graphql.ID(in.SessionID)), Email: optional(in.Email),
		Roles: in.Roles, Permissions: in.Permissions, Issuer: optional(in.Issuer),
		ExpiresAt: unixTime(in.ExpiresAt), IssuedAt: unixTime(in.IssuedAt),
		Audience: orEmpty(in.Audience), NotBefore: unixTime(in.NotBefore),
		TokenID: optional(in.TokenID), TokenType: optional(in.TokenType),
		ConfirmationJkt: optional(deref(in.Confirmation).JKT),
		Amr:             optionalList(in.AMR), AuthTime: unixTime(in.AuthTime),
		Scope: optional(in.Scope)}
}

type userInfo struct {
	Sub           graphql.ID
	Email         *string
	EmailVerified *bool
	Name          *string
	Fields        *fieldValues
}

type authorization struct {
	Code          string
	State         *string
	RedirectURI   string
	RedirectTo    string
	ExpiresIn     int32
	Iss           string
	Device        *deviceGrant
	RecoveryCodes *[]string
}

type ssoAuthorization struct {
	Code          string
	State         *string
	RedirectURI   string
	RedirectTo    string
	ExpiresIn     int32
	Iss           string
	SsoToken      *string
	AuthTime      graphql.Time
	SsoExpiresAt  graphql.Time
	RecoveryCodes *[]string
}

// connection is one page of a list.
type connection[T any] struct {
	Items                []*T
	Total, Limit, Offset int32
	NextCursor           *string
}

func newConnection[D, T any](items []*D, convert func(*D) *T, info service.PageInfo, p service.PageRequest) *connection[T] {
	c := &connection[T]{Items: convertAll(items, convert), Total: i32(int64(info.Total)), Limit: i32(int64(p.Limit)), Offset: i32(int64(p.Offset))}
	if info.NextCursor != "" {
		c.NextCursor = &info.NextCursor
	}
	return c
}

func convertAll[D, T any](items []*D, convert func(*D) *T) []*T {
	out := make([]*T, len(items))
	for i, it := range items {
		out[i] = convert(it)
	}
	return out
}

// stringMap is the StringMap scalar. It is only ever sent, never received.
type stringMap map[string]string

func (stringMap) ImplementsGraphQLType(name string) bool { return name == "StringMap" }

func (*stringMap) UnmarshalGraphQL(any) error {
	return errors.New("StringMap cannot be used as input")
}

// ---- small conversions ----

func ts(t time.Time) graphql.Time { return graphql.Time{Time: t} }

func optionalTime(t *time.Time) *graphql.Time {
	if t == nil {
		return nil
	}
	return &graphql.Time{Time: *t}
}

// unixTime converts a JWT timestamp; zero means the claim is absent.
func unixTime(sec int64) *graphql.Time {
	if sec == 0 {
		return nil
	}
	return &graphql.Time{Time: time.Unix(sec, 0).UTC()}
}

// optional maps the zero value, which the service uses for "absent", to null.
func optional[T comparable](v T) *T {
	var zero T
	if v == zero {
		return nil
	}
	return &v
}

// optionalList maps an empty list, which the service uses for "absent", to
// null.
func optionalList(l []string) *[]string {
	if len(l) == 0 {
		return nil
	}
	return &l
}

// i32 converts to GraphQL's 32-bit Int, saturating instead of wrapping.
// orEmpty keeps a list that must not be null from being nil.
func orEmpty(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

func i32(n int64) int32 {
	return int32(min(max(n, math.MinInt32), math.MaxInt32))
}

func deref[T any](p *T) (v T) {
	if p != nil {
		v = *p
	}
	return v
}

// ---- social sign-in ----

type externalLoginStart struct {
	AuthorizationURL string
	State            string
	ExpiresIn        int32
}

func newExternalLoginStart(s *service.ExternalStart) *externalLoginStart {
	return &externalLoginStart{AuthorizationURL: s.AuthorizationURL, State: s.State, ExpiresIn: i32(int64(s.ExpiresIn))}
}

type externalIdentity struct {
	ID         graphql.ID
	Provider   string
	Email      string
	CreatedAt  graphql.Time
	LastUsedAt *graphql.Time
}

func newExternalIdentity(x *service.ExternalIdentityView) *externalIdentity {
	return &externalIdentity{ID: graphql.ID(x.ID), Provider: x.Provider, Email: x.Email, CreatedAt: ts(x.CreatedAt), LastUsedAt: optionalTime(x.LastUsedAt)}
}

// identityProvider has no field for the client secret, which is write-only.
type identityProvider struct {
	Provider           string
	ClientID           string
	ClientSecretSet    bool
	Enabled            bool
	AllowSignUp        bool
	AllowedDomains     []string
	Issuer             string
	Scopes             []string
	ClaimMapping       identityProviderClaims
	TrustEmailVerified bool
	DisplayName        string
	CreatedAt          graphql.Time
	UpdatedAt          graphql.Time
	Etag               string
}

type identityProviderClaims struct{ Email, EmailVerified, Name string }

func newIdentityProvider(v *service.IdentityProviderView) *identityProvider {
	d := v.AllowedDomains
	if d == nil {
		d = []string{}
	}
	return &identityProvider{Provider: v.Provider, ClientID: v.ClientID, ClientSecretSet: v.ClientSecretSet, Enabled: v.Enabled,
		AllowSignUp: v.AllowSignUp, AllowedDomains: d, Issuer: v.Issuer, Scopes: v.Scopes, ClaimMapping: identityProviderClaims(v.ClaimMapping),
		TrustEmailVerified: v.TrustEmailVerified, DisplayName: v.DisplayName,
		CreatedAt: ts(v.CreatedAt), UpdatedAt: ts(v.UpdatedAt), Etag: service.ETag(v)}
}

// ---- webhooks ----

// webhookEndpoint is the schema's Webhook. It has no secret, sealed or not.
type webhookEndpoint struct {
	ID                                 graphql.ID
	TenantID                           *graphql.ID
	URL, Description                   string
	EventTypes                         []string
	Status                             string
	DisabledReason                     *string
	ConsecutiveFailures                int32
	FailingSince, LastSuccessAt        *graphql.Time
	LastFailureAt, PreviousSecretUntil *graphql.Time
	CreatedAt, UpdatedAt               graphql.Time
	Etag                               string
}

func newWebhookEndpoint(e *domain.WebhookEndpoint) *webhookEndpoint {
	return &webhookEndpoint{ID: graphql.ID(e.ID), TenantID: optional(graphql.ID(e.TenantID)), URL: e.URL, Description: e.Description,
		EventTypes: orEmpty(e.EventTypes), Status: e.Status, DisabledReason: optional(e.DisabledReason),
		ConsecutiveFailures: i32(int64(e.ConsecutiveFailures)), FailingSince: optionalTime(e.FailingSince),
		LastSuccessAt: optionalTime(e.LastSuccessAt), LastFailureAt: optionalTime(e.LastFailureAt),
		PreviousSecretUntil: optionalTime(e.PreviousSecretUntil), CreatedAt: ts(e.CreatedAt), UpdatedAt: ts(e.UpdatedAt),
		Etag: service.WebhookETag(e)}
}

// webhookWithSecret answers a create and a rotation, the only two places that
// show the signing secret.
type webhookWithSecret struct {
	Webhook *webhookEndpoint
	Secret  string
}

// webhookDelivery is a delivery without its lease.
type webhookDelivery struct {
	ID, EndpointID, EventID graphql.ID
	EventType               string
	Event                   *auditEvent
	State                   string
	Attempts                int32
	NextAttemptAt           *graphql.Time
	LastStatus              *int32
	LastError               *string
	CreatedAt               graphql.Time
	FinishedAt              *graphql.Time
}

func newWebhookDelivery(d *domain.WebhookDelivery) (*webhookDelivery, error) {
	// The payload is an audit line, whose keys are those of the event.
	var event domain.AuditEvent
	if err := json.Unmarshal([]byte(d.Payload), &event); err != nil {
		return nil, err
	}
	v := &webhookDelivery{ID: graphql.ID(d.ID), EndpointID: graphql.ID(d.EndpointID), EventID: graphql.ID(d.EventID),
		EventType: d.EventType, Event: newAuditEvent(&event), State: d.State, Attempts: i32(int64(d.Attempts)),
		LastStatus: optional(i32(int64(d.LastStatus))), LastError: optional(d.LastError),
		CreatedAt: ts(d.CreatedAt), FinishedAt: optionalTime(d.FinishedAt)}
	if d.State == domain.DeliveryPending {
		v.NextAttemptAt = optionalTime(&d.NextAttemptAt)
	}
	return v, nil
}
