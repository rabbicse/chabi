package service

// An invitation lets one person create an account in a tenant, with the rights
// and the field values that an administrator chose. Its token is stored as a
// hash only. No audit event or error has the token, or the address, the name or a
// field value of the person. Nor does the log, with one exception: the error of a
// mail server, which deliver logs, can repeat the address.

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/mailer"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// How long an invitation works, in seconds.
const (
	invitationTTLDefault int64 = 7 * 24 * 3600
	invitationTTLMin     int64 = 3600
	invitationTTLMax     int64 = 30 * 24 * 3600
)

const maxRolesPerInvitation = 50

type InvitationInput struct {
	Email string
	Name  *string
	// RoleIDs and GroupIDs are at most 50 each, not counting duplicates.
	RoleIDs, GroupIDs []string
	// Fields are the values of the tenant's fields, as JSON by name.
	Fields map[string]json.RawMessage
	// ExpiresIn is the lifetime in seconds; nil means 7 days.
	ExpiresIn *int64
	// SendEmail is nil or true to have Chabi mail the token. With false the
	// caller gets it instead.
	SendEmail *bool
}

type ResendInput struct {
	ExpiresIn *int64
	SendEmail *bool
}

// CreateInvitation invites the address into the tenant. It replaces an open
// invitation for the same address. The string is the token, and is empty if
// Chabi mailed it. There is no idempotency key: repeating a create replaces the
// invitation.
func (s *Service) CreateInvitation(ctx context.Context, tenantID string, in InvitationInput, m Meta) (*InvitationView, string, error) {
	if err := checkInvitationSender(m); err != nil {
		return nil, "", err
	}
	t, err := s.store.GetTenant(ctx, tenantID)
	if err != nil {
		return nil, "", err
	}
	email, name, err := checkEmailAndName(in.Email, deref(in.Name))
	if err != nil {
		return nil, "", err
	}
	ttl, err := invitationTTL(in.ExpiresIn)
	if err != nil {
		return nil, "", err
	}
	roleIDs, err := distinctIDs("role_ids", in.RoleIDs, maxRolesPerInvitation)
	if err != nil {
		return nil, "", err
	}
	groupIDs, err := distinctIDs("group_ids", in.GroupIDs, domain.MaxGroupsPerUser)
	if err != nil {
		return nil, "", err
	}
	if err := s.checkNoAccount(ctx, tenantID, email); err != nil {
		return nil, "", err
	}
	rights, err := s.invitedRights(ctx, tenantID, roleIDs, groupIDs)
	if err != nil {
		return nil, "", err
	}
	// The same answer for one that does not exist and one of another tenant.
	if rights.unknownRole {
		return nil, "", domain.Invalid("role_ids", "every role must already exist in this tenant")
	}
	if rights.unknownGroup {
		return nil, "", domain.Invalid("group_ids", "every group must already exist in this tenant")
	}
	fields, values, err := s.checkFields(ctx, tenantID, in.Fields, editorAdmin, false)
	if err != nil {
		return nil, "", err
	}

	now, token, mailed := s.now(), security.NewToken("chi_"), in.SendEmail == nil || *in.SendEmail
	inv := &domain.Invitation{ID: security.NewID(), TenantID: tenantID, Email: email, Name: name,
		TokenHash: security.HashToken(token), RoleIDs: roleIDs, GroupIDs: groupIDs, Fields: values,
		Status: domain.InvitationPending, InvitedByType: m.ActorType, InvitedBy: m.ActorID, Mailed: mailed,
		ExpiresAt: now.Add(ttl), CreatedAt: now, UpdatedAt: now, DeleteAt: now.Add(ttl + domain.InvitationRetention)}
	replaced, err := s.store.CreateInvitation(ctx, inv)
	if errors.Is(err, domain.ErrConflict) {
		return nil, "", errKeptChanging // others invite the same address
	}
	if err != nil {
		return nil, "", invitationBusy(err)
	}
	md := invitationAudit(inv, rights.admin, fields)
	if replaced != "" {
		md["replaced"] = replaced
	}
	s.audit(ctx, tenantID, "invitation.created", m, inv.ID, md)
	return s.invitationViewFrom(inv, fields.declared, now), s.handOver(ctx, t, inv, token), nil
}

func (s *Service) GetInvitation(ctx context.Context, tenantID, id string) (*InvitationView, error) {
	now := s.now()
	inv, err := s.store.GetInvitation(ctx, tenantID, id, now)
	if err != nil {
		return nil, err
	}
	vs, err := s.invitationViews(ctx, tenantID, []*domain.Invitation{inv}, now)
	if err != nil {
		return nil, err
	}
	return vs[0], nil
}

// ListInvitations lists the tenant's invitations, newest first. An empty status
// lists them all.
func (s *Service) ListInvitations(ctx context.Context, tenantID, status string, req PageRequest) ([]*InvitationView, PageInfo, error) {
	switch status {
	case "", domain.InvitationPending, domain.InvitationAccepted, domain.InvitationExpired, domain.InvitationRevoked:
	default:
		return nil, PageInfo{}, domain.Invalid("status", "must be pending, accepted, expired or revoked")
	}
	now := s.now()
	list, info, err := listPage(req, listScope("invitations", tenantID, status),
		func(i *domain.Invitation) store.Cursor { return store.Cursor{CreatedAt: i.CreatedAt, ID: i.ID} },
		func(p store.Page) ([]*domain.Invitation, int, error) {
			return s.store.ListInvitations(ctx, tenantID, store.InvitationFilter{Status: status, Now: now}, p)
		})
	if err != nil {
		return nil, PageInfo{}, err
	}
	views, err := s.invitationViews(ctx, tenantID, list, now)
	if err != nil {
		return nil, PageInfo{}, err
	}
	return views, info, nil
}

// ResendInvitation gives a pending or expired invitation a new token and a new
// lifetime, and makes the caller its sender. The old token stops working. The
// field values of an expired invitation are gone and do not come back. The
// string is as in CreateInvitation.
func (s *Service) ResendInvitation(ctx context.Context, tenantID, id string, in ResendInput, m Meta) (*InvitationView, string, error) {
	if err := checkInvitationSender(m); err != nil {
		return nil, "", err
	}
	ttl, err := invitationTTL(in.ExpiresIn)
	if err != nil {
		return nil, "", err
	}
	now := s.now()
	inv, err := s.store.GetInvitation(ctx, tenantID, id, now)
	if err != nil {
		return nil, "", err
	}
	if inv.Status != domain.InvitationPending {
		return nil, "", domain.ErrInvitationClosed
	}
	if err := s.checkNoAccount(ctx, tenantID, inv.Email); err != nil {
		return nil, "", err
	}
	// Before the write: what the mail, the answer and the audit event need.
	t, err := s.store.GetTenant(ctx, tenantID)
	if err != nil {
		return nil, "", err
	}
	admin, err := s.invitationGrantsAdmin(ctx, inv)
	if err != nil {
		return nil, "", err
	}
	fields := &fieldSet{}
	if len(inv.Fields) > 0 {
		if fields, err = s.declaredFields(ctx, tenantID); err != nil {
			return nil, "", err
		}
	}

	token, oldHash := security.NewToken("chi_"), inv.TokenHash
	inv.TokenHash, inv.Mailed = security.HashToken(token), in.SendEmail == nil || *in.SendEmail
	inv.InvitedByType, inv.InvitedBy = m.ActorType, m.ActorID
	inv.ExpiresAt, inv.UpdatedAt, inv.DeleteAt = now.Add(ttl), now, now.Add(ttl+domain.InvitationRetention)
	if err := s.store.ResendInvitation(ctx, inv, oldHash); err != nil {
		return nil, "", s.notPending(ctx, tenantID, id, err)
	}
	s.audit(ctx, tenantID, "invitation.resent", m, id, invitationAudit(inv, admin, fields))
	return s.invitationViewFrom(inv, fields.declared, now), s.handOver(ctx, t, inv, token), nil
}

// RevokeInvitation closes a pending or expired invitation. The record stays
// until it is purged.
func (s *Service) RevokeInvitation(ctx context.Context, tenantID, id string, m Meta) error {
	if err := s.store.RevokeInvitation(ctx, tenantID, id, s.now()); err != nil {
		return s.notPending(ctx, tenantID, id, err)
	}
	s.audit(ctx, tenantID, "invitation.revoked", m, id, nil)
	return nil
}

// notPending turns the error of a resend or a revoke into the answer. The store
// says ErrNotFound also of an invitation that is closed, and of one that
// another resend has just changed.
func (s *Service) notPending(ctx context.Context, tenantID, id string, err error) error {
	if !errors.Is(err, domain.ErrNotFound) {
		return invitationBusy(err)
	}
	inv, err := s.store.GetInvitation(ctx, tenantID, id, s.now())
	if err != nil {
		return err
	}
	if inv.Status != domain.InvitationPending {
		return domain.ErrInvitationClosed
	}
	return errKeptChanging
}

func invitationBusy(err error) error {
	if errors.Is(err, store.ErrInvitationBusy) {
		return domain.ErrInvitationInProgress
	}
	return err
}

// checkInvitationSender refuses whoever senderIsAdmin could not judge later.
func checkInvitationSender(m Meta) error {
	if (m.ActorType == "root" || m.ActorType == "user") && m.ActorID != "" {
		return nil
	}
	return domain.ErrForbidden
}

// senderIsAdmin reports whether the one who sent the invitation last is an
// administrator of its tenant now, directly or through a group. The root key
// always is.
func (s *Service) senderIsAdmin(ctx context.Context, inv *domain.Invitation) (bool, error) {
	switch inv.InvitedByType {
	case "root":
		return true, nil
	case "user":
	default:
		return false, nil
	}
	u, err := s.store.GetUser(ctx, inv.TenantID, inv.InvitedBy)
	if errors.Is(err, domain.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if u.Status != domain.StatusActive {
		return false, nil
	}
	_, perms, err := s.rolesOf(ctx, inv.TenantID, u.ID)
	if err != nil {
		return false, err
	}
	return slices.Contains(perms, domain.PermissionAdmin), nil
}

// invitationGrantsAdmin reports whether the roles and the groups of the
// invitation give chabi:admin now. Deleted ones give nothing.
func (s *Service) invitationGrantsAdmin(ctx context.Context, inv *domain.Invitation) (bool, error) {
	r, err := s.invitedRights(ctx, inv.TenantID, inv.RoleIDs, inv.GroupIDs)
	return r.admin, err
}

// invitedRights says what roles and groups give in the tenant now.
type invitedRights struct {
	admin                     bool // one gives chabi:admin
	unknownRole, unknownGroup bool // one is not in the tenant
}

func (s *Service) invitedRights(ctx context.Context, tenantID string, roleIDs, groupIDs []string) (invitedRights, error) {
	var out invitedRights
	give := func(roles ...*domain.Role) {
		for _, r := range roles {
			out.admin = out.admin || slices.Contains(r.Permissions, domain.PermissionAdmin)
		}
	}
	for _, id := range roleIDs {
		r, err := s.store.GetRole(ctx, tenantID, id)
		if errors.Is(err, domain.ErrNotFound) {
			out.unknownRole = true
			continue
		}
		if err != nil {
			return invitedRights{}, err
		}
		give(r)
	}
	for _, id := range groupIDs {
		if _, err := s.store.GetGroup(ctx, tenantID, id); errors.Is(err, domain.ErrNotFound) {
			out.unknownGroup = true
			continue
		} else if err != nil {
			return invitedRights{}, err
		}
		roles, err := s.store.ListGroupRoles(ctx, tenantID, id)
		if err != nil {
			return invitedRights{}, err
		}
		give(roles...)
	}
	return out, nil
}

// checkNoAccount returns domain.ErrEmailTaken if the address has an account in
// the tenant.
func (s *Service) checkNoAccount(ctx context.Context, tenantID, email string) error {
	_, err := s.store.GetUserByEmail(ctx, tenantID, email)
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return domain.ErrEmailTaken
}

// invitationTTL is the lifetime for a number of seconds, nil for the default.
func invitationTTL(seconds *int64) (time.Duration, error) {
	n := invitationTTLDefault
	if seconds != nil {
		n = *seconds
	}
	if n < invitationTTLMin || n > invitationTTLMax {
		return 0, domain.Invalid("expires_in_seconds", "must be between "+strconv.FormatInt(invitationTTLMin, 10)+
			" and "+strconv.FormatInt(invitationTTLMax, 10))
	}
	return time.Duration(n) * time.Second, nil
}

// distinctIDs returns ids without duplicates, in their order and never nil, or
// an error on field if there are more than limit.
func distinctIDs(field string, ids []string, limit int) ([]string, error) {
	out := []string{}
	for _, id := range ids {
		if slices.Contains(out, id) {
			continue
		}
		if len(out) == limit {
			return nil, domain.Invalid(field, "must be at most "+itoa(limit))
		}
		out = append(out, id)
	}
	return out, nil
}

// invitationAudit is the metadata of an event that sends the invitation: no
// address, no name of a person and no field value. fields declare its values.
func invitationAudit(inv *domain.Invitation, admin bool, fields *fieldSet) map[string]string {
	md := map[string]string{"mailed": strconv.FormatBool(inv.Mailed)}
	if admin {
		md["grants_admin"] = "true"
	}
	for key, ids := range map[string][]string{"roles": inv.RoleIDs, "groups": inv.GroupIDs} {
		if len(ids) > 0 {
			md[key], _ = auditNames(ids)
		}
	}
	return auditFields(md, fields.names(inv.Fields))
}

// handOver mails the token, or returns it for the caller if it is not to be
// mailed. It never does both: a mailed token proves the address.
func (s *Service) handOver(ctx context.Context, t *domain.Tenant, inv *domain.Invitation, token string) string {
	if !inv.Mailed {
		return token
	}
	how := "Accept the invitation with this token:\n\n" + token
	if l := link(strings.ReplaceAll(s.opt.InvitationURL, "{tenant}", t.Slug), token); l != "" {
		how = "Accept the invitation by opening this link:\n\n" + l
	}
	s.deliver(ctx, mailer.Message{To: inv.Email, Subject: "You are invited to create an account",
		Body: "You are invited to create an account at " + t.Name + ".\n\n" + how + "\n\n" +
			"The invitation expires on " + inv.ExpiresAt.Format(time.RFC1123) + ".\n" +
			"If you did not expect it, you can ignore this email.\n"})
	return ""
}
