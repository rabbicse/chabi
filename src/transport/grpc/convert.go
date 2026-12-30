package grpcapi

import (
	"encoding/json"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// This file turns domain values into API messages. Messages are built field
// by field, so a stored secret (a password hash, a client secret hash) cannot
// reach a client by being added to a domain type.

func timestamp(t time.Time) *timestamppb.Timestamp { return timestamppb.New(t) }

// optionalTimestamp leaves the field unset for a nil time.
func optionalTimestamp(t *time.Time) *timestamppb.Timestamp {
	if t == nil {
		return nil
	}
	return timestamppb.New(*t)
}

// optionalString leaves the field unset for "".
func optionalString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// unixTimestamp converts a JWT NumericDate, leaving the field unset for 0.
func unixTimestamp(secs int64) *timestamppb.Timestamp {
	if secs == 0 {
		return nil
	}
	return timestamppb.New(time.Unix(secs, 0))
}

// each converts a slice of domain values.
func each[T, M any](in []T, convert func(T) M) []M {
	out := make([]M, len(in))
	for i, v := range in {
		out[i] = convert(v)
	}
	return out
}

func tenantMsg(t *domain.Tenant) *chabipb.Tenant {
	return &chabipb.Tenant{
		Id: t.ID, Slug: t.Slug, Name: t.Name, Status: t.Status, MfaRememberDays: int32(t.MFARememberDays),
		SsoApplicationId: t.SSOApplicationID,
		CreatedAt:        timestamp(t.CreatedAt), UpdatedAt: timestamp(t.UpdatedAt), Etag: service.ETag(t),
		// The policy as stored, as REST and GraphQL serve it.
		MfaRequired: t.MFARequired, PasswordMinLength: int32(t.PasswordMinLength),
		MaxFailedLogins: int32(t.MaxFailedLogins), LockoutSeconds: int32(t.LockoutSeconds), SignUp: t.SignUp,
	}
}

func tenantPolicyValuesMsg(v service.PolicyValues) *chabipb.TenantPolicyValues {
	return &chabipb.TenantPolicyValues{MfaRequired: v.MFARequired, PasswordMinLength: int32(v.PasswordMinLength),
		MaxFailedLogins: int32(v.MaxFailedLogins), LockoutSeconds: int32(v.LockoutSeconds), SignUp: v.SignUp}
}

func policyRangeMsg(r service.PolicyRange) *chabipb.PolicyRange {
	return &chabipb.PolicyRange{Min: int32(r.Min), Max: int32(r.Max)}
}

func tenantPolicyMsg(p *service.TenantPolicy) *chabipb.TenantPolicy {
	return &chabipb.TenantPolicy{
		MfaRequired: p.MFARequired, PasswordMinLength: int32(p.PasswordMinLength),
		MaxFailedLogins: int32(p.MaxFailedLogins), LockoutSeconds: int32(p.LockoutSeconds), SignUp: p.SignUp,
		Effective: tenantPolicyValuesMsg(p.Effective),
		Limits: &chabipb.TenantPolicyLimits{PasswordMinLength: policyRangeMsg(p.Limits.PasswordMinLength),
			MaxFailedLogins: policyRangeMsg(p.Limits.MaxFailedLogins), LockoutSeconds: policyRangeMsg(p.Limits.LockoutSeconds)},
		Etag: p.ETag,
	}
}

func applicationMsg(a *service.ApplicationView) *chabipb.Application {
	return &chabipb.Application{
		Id: a.ID, TenantId: a.TenantID, Name: a.Name, Type: a.Type, ClientId: a.ClientID,
		RedirectUris: a.RedirectURIs, AllowedOrigins: a.AllowedOrigins,
		AccessTokenTtlSeconds: a.AccessTokenTTL, RefreshTokenTtlSeconds: a.RefreshTokenTTL,
		Status: a.Status, TrackDevices: a.TrackDevices, RequireDpop: a.RequireDPoP, SsoEnabled: a.SSOEnabled, CreatedAt: timestamp(a.CreatedAt), UpdatedAt: timestamp(a.UpdatedAt),
		WebauthnRpId: a.WebAuthnRPID, WebauthnOrigins: a.WebAuthnOrigins, TokenFields: a.TokenFields, Etag: service.ETag(a),
	}
}

func userMsg(u *service.UserView) *chabipb.User { return userOf(u.User, u.Fields, service.ETag(u)) }

// adminUserMsg is the user as an administrator sees them.
func adminUserMsg(u *service.AdminUserView) *chabipb.User {
	return userOf(u.User, u.Fields, service.ETag(u))
}

func userOf(u *domain.User, fields map[string]json.RawMessage, etag string) *chabipb.User {
	return &chabipb.User{
		Id: u.ID, TenantId: u.TenantID, Email: u.Email, Name: u.Name, Status: u.Status,
		EmailVerified: u.EmailVerified,
		LockedUntil:   optionalTimestamp(u.LockedUntil), LastLoginAt: optionalTimestamp(u.LastLoginAt),
		CreatedAt: timestamp(u.CreatedAt), UpdatedAt: timestamp(u.UpdatedAt), Etag: etag, Fields: fieldValuesMsg(fields),
	}
}

func permissionMsg(p *domain.Permission) *chabipb.Permission {
	return &chabipb.Permission{
		Id: p.ID, TenantId: p.TenantID, Name: p.Name, Description: p.Description,
		CreatedAt: timestamp(p.CreatedAt),
	}
}

func roleMsg(r *domain.Role) *chabipb.Role {
	return &chabipb.Role{
		Id: r.ID, TenantId: r.TenantID, Name: r.Name, Description: r.Description, Permissions: r.Permissions,
		CreatedAt: timestamp(r.CreatedAt), UpdatedAt: timestamp(r.UpdatedAt), Etag: service.ETag(r),
	}
}

func groupMsg(g *domain.Group) *chabipb.Group {
	return &chabipb.Group{
		Id: g.ID, TenantId: g.TenantID, Name: g.Name, Description: g.Description,
		CreatedAt: timestamp(g.CreatedAt), UpdatedAt: timestamp(g.UpdatedAt), Etag: service.ETag(g),
	}
}

// invitationMsg has no field for the token or its hash.
func invitationMsg(i *service.InvitationView) *chabipb.Invitation {
	return &chabipb.Invitation{
		Id: i.ID, TenantId: i.TenantID, Email: i.Email, Name: i.Name, Status: i.Status, RoleIds: i.RoleIDs, GroupIds: i.GroupIDs,
		Fields: fieldValuesMsg(i.Fields), InvitedByType: i.InvitedByType, InvitedBy: i.InvitedBy, Mailed: i.Mailed,
		UserId: optionalString(i.UserID), ExpiresAt: timestamp(i.ExpiresAt), CreatedAt: timestamp(i.CreatedAt),
		UpdatedAt: timestamp(i.UpdatedAt), ClosedAt: optionalTimestamp(i.ClosedAt),
	}
}

func effectivePermissionMsg(p domain.EffectivePermission) *chabipb.EffectivePermission {
	return &chabipb.EffectivePermission{Permission: p.Permission, Reserved: p.Reserved, Roles: each(p.Roles, func(r domain.RoleRef) *chabipb.RoleRef {
		return &chabipb.RoleRef{Id: r.ID, Name: r.Name, Direct: r.Direct, Groups: each(r.Groups, groupRefMsg)}
	})}
}

func groupRefMsg(g domain.GroupRef) *chabipb.GroupRef {
	return &chabipb.GroupRef{Id: g.ID, Name: g.Name}
}

func sessionMsg(s *domain.Session) *chabipb.Session {
	return &chabipb.Session{
		Id: s.ID, TenantId: s.TenantID, UserId: s.UserID, ApplicationId: s.ApplicationID, DeviceId: s.DeviceID,
		Ip: s.IP, UserAgent: s.UserAgent,
		CreatedAt: timestamp(s.CreatedAt), LastUsedAt: timestamp(s.LastUsedAt),
		ExpiresAt: timestamp(s.ExpiresAt), RevokedAt: optionalTimestamp(s.RevokedAt),
		FromSharedSignIn: s.FromSharedSignIn(),
	}
}

// deviceMsg has no field for the device's token, its hash or its trust stamp.
func deviceMsg(d *domain.Device) *chabipb.Device {
	return &chabipb.Device{
		Id: d.ID, TenantId: d.TenantID, UserId: d.UserID, Name: d.Name,
		CreatedAt: timestamp(d.CreatedAt), LastSeenAt: timestamp(d.LastSeenAt),
		LastIp: d.LastIP, UserAgent: d.UserAgent, TrustedUntil: optionalTimestamp(d.TrustedUntil),
	}
}

func deviceGrantMsg(g *service.DeviceGrant) *chabipb.DeviceGrant {
	if g == nil {
		return nil
	}
	return &chabipb.DeviceGrant{Id: g.ID, Token: g.Token}
}

func auditEventMsg(e *domain.AuditEvent) *chabipb.AuditEvent {
	metadata := make(map[string]string, len(e.Metadata))
	for k, v := range e.Metadata {
		metadata[k] = validText(v)
	}
	return &chabipb.AuditEvent{
		Id: e.ID, TenantId: e.TenantID, Type: e.Type, ActorType: e.ActorType, ActorId: e.ActorID,
		TargetId: e.TargetID, Ip: e.IP, UserAgent: validText(e.UserAgent), RequestId: e.RequestID,
		Metadata: metadata, CreatedAt: timestamp(e.CreatedAt),
	}
}

// validText replaces what is not valid UTF-8 in text a caller chose. protobuf
// cannot encode it, so one such stored event would fail every page it is on.
func validText(s string) string { return strings.ToValidUTF8(s, "\uFFFD") }

func tokensMsg(t *service.Tokens) *chabipb.Tokens {
	return &chabipb.Tokens{
		AccessToken: t.AccessToken, TokenType: t.TokenType, ExpiresIn: t.ExpiresIn,
		RefreshToken: t.RefreshToken, RefreshExpiresIn: t.RefreshExpiresIn,
		SessionId: t.SessionID, IdToken: t.IDToken,
	}
}

// webhookMsg has no field for the signing secret, sealed or not.
func webhookMsg(e *domain.WebhookEndpoint) *chabipb.Webhook {
	return &chabipb.Webhook{
		Id: e.ID, TenantId: e.TenantID, Url: e.URL, Description: e.Description, EventTypes: e.EventTypes,
		Status: e.Status, DisabledReason: e.DisabledReason, ConsecutiveFailures: int32(e.ConsecutiveFailures),
		FailingSince: optionalTimestamp(e.FailingSince), LastSuccessAt: optionalTimestamp(e.LastSuccessAt),
		LastFailureAt: optionalTimestamp(e.LastFailureAt), PreviousSecretUntil: optionalTimestamp(e.PreviousSecretUntil),
		CreatedAt: timestamp(e.CreatedAt), UpdatedAt: timestamp(e.UpdatedAt), Etag: service.WebhookETag(e),
	}
}

// webhookDeliveryMsg leaves out the delivery's lease.
func webhookDeliveryMsg(d *domain.WebhookDelivery) (*chabipb.WebhookDelivery, error) {
	// The payload is an audit line, whose keys are those of the event.
	var event domain.AuditEvent
	if err := json.Unmarshal([]byte(d.Payload), &event); err != nil {
		return nil, err
	}
	msg := &chabipb.WebhookDelivery{
		Id: d.ID, EndpointId: d.EndpointID, EventId: d.EventID, EventType: d.EventType, Event: auditEventMsg(&event),
		State: d.State, Attempts: int32(d.Attempts), LastStatus: int32(d.LastStatus), LastError: d.LastError,
		CreatedAt: timestamp(d.CreatedAt), FinishedAt: optionalTimestamp(d.FinishedAt),
	}
	if d.State == domain.DeliveryPending {
		msg.NextAttemptAt = timestamp(d.NextAttemptAt)
	}
	return msg, nil
}
