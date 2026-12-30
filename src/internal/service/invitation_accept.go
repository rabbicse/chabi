package service

// Accepting an invitation makes the user. Until the store call nothing is used
// up, and everything that can fail comes before it.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// InvitationInfo is what the invited person sees before accepting.
type InvitationInfo struct {
	TenantName, Email, Name string
	ExpiresAt               time.Time
}

type AcceptInput struct {
	Token, Password string
	// Name replaces the name in the invitation; nil keeps it.
	Name *string
	// Fields are the person's values, as JSON by name: null clears one that the
	// administrator filled in, and one that is not there stays as it is.
	Fields map[string]json.RawMessage
}

// openInvitation finds the invitation that a token opens for the application's
// tenant, and whether it gives chabi:admin. Every token that does not get the
// same answer, domain.ErrInvalidVerification: one that is unknown, used, expired,
// revoked or replaced, one of another tenant, and one that would give chabi:admin
// in the name of somebody who is no administrator any more. Only the last is
// audited, as only it says something about the administrators.
func (s *Service) openInvitation(ctx context.Context, app *domain.Application, token string, m Meta) (inv *domain.Invitation, admin bool, err error) {
	inv, err = s.store.GetInvitationByTokenHash(ctx, security.HashToken(token), s.now())
	if errors.Is(err, domain.ErrNotFound) {
		return nil, false, domain.ErrInvalidVerification
	}
	if err != nil {
		return nil, false, err
	}
	if inv.TenantID != app.TenantID {
		return nil, false, domain.ErrInvalidVerification
	}
	if admin, err = s.invitationGrantsAdmin(ctx, inv); err != nil {
		return nil, false, err
	}
	if admin {
		ok, err := s.senderIsAdmin(ctx, inv)
		if err != nil {
			return nil, false, err
		}
		if !ok {
			s.audit(ctx, inv.TenantID, "invitation.refused", m, inv.ID, map[string]string{"reason": "sender_not_admin"})
			return nil, false, domain.ErrInvalidVerification
		}
	}
	return inv, admin, nil
}

// InspectInvitation says what the token invites to. It does not use it up.
func (s *Service) InspectInvitation(ctx context.Context, app *domain.Application, token string, m Meta) (*InvitationInfo, error) {
	inv, _, err := s.openInvitation(ctx, app, token, m)
	if err != nil {
		return nil, err
	}
	t, err := s.store.GetTenant(ctx, inv.TenantID)
	if err != nil {
		return nil, err
	}
	return &InvitationInfo{TenantName: t.Name, Email: inv.Email, Name: inv.Name, ExpiresAt: inv.ExpiresAt}, nil
}

// AcceptInvitation creates the user that the token invites, with the roles, the
// groups and the field values of the invitation, and uses the token up. It works
// also when sign-up is closed, and does not sign the user in. If the address has
// got an account meanwhile, that account is left alone, the answer is
// domain.ErrEmailTaken, and the invitation stays open.
//
// The token is judged before anything about the password is said. A refused
// password, name or value does not use it up.
func (s *Service) AcceptInvitation(ctx context.Context, app *domain.Application, in AcceptInput, m Meta) (*UserView, error) {
	inv, admin, err := s.openInvitation(ctx, app, in.Token, m)
	if err != nil {
		return nil, err
	}
	p, err := s.tenantPolicy(ctx, inv.TenantID)
	if err != nil {
		return nil, err
	}
	if err := s.validatePassword(in.Password, inv.Email, p.PasswordMinLength); err != nil {
		return nil, err
	}
	name := inv.Name
	if in.Name != nil {
		if name, err = validateDisplayName("name", *in.Name, false); err != nil {
			return nil, err
		}
	}
	// One read of the declarations for all of it. The person cannot touch what only
	// administrators edit, but what the administrator filled in counts for the
	// fields that are required.
	fields, err := s.declaredFields(ctx, inv.TenantID)
	if err != nil {
		return nil, err
	}
	set, clear, err := fields.check(in.Fields, editorUser)
	if err != nil {
		return nil, err
	}
	values, _, err := fields.merge(inv.Fields, set, clear)
	if err != nil {
		return nil, err
	}
	if err := fields.requireSignUp(values); err != nil {
		return nil, err
	}
	if _, err := valuesByName(values, fields.declared, everyField, func(f *domain.UserField) error {
		return fmt.Errorf("service: invitation %s has a damaged value for field %s", inv.ID, f.ID)
	}); err != nil {
		return nil, err
	}
	hash, err := s.hasher.Hash(in.Password)
	if err != nil {
		return nil, err
	}
	now := s.now()
	u := &domain.User{ID: security.NewID(), TenantID: inv.TenantID, Email: inv.Email, Name: name, PasswordHash: hash,
		Status: domain.StatusActive, EmailVerified: inv.Mailed, CreatedAt: now, UpdatedAt: now, Fields: values}
	view, err := userViewFrom(u, fields.declared)
	if err != nil {
		return nil, err
	}
	out, err := s.store.AcceptInvitation(ctx, store.InvitationAcceptance{InvitationID: inv.ID, TokenHash: inv.TokenHash,
		User: u, RoleIDs: inv.RoleIDs, GroupIDs: inv.GroupIDs, At: now})
	switch {
	case errors.Is(err, domain.ErrNotFound):
		return nil, domain.ErrInvalidVerification // used up meanwhile
	case errors.Is(err, domain.ErrConflict):
		if out.RecoveredUserID != "" {
			s.auditRecovered(ctx, app, inv, admin, fields, out, m)
		}
		return nil, domain.ErrEmailTaken
	case err != nil:
		return nil, invitationBusy(err)
	}
	s.auditAccepted(ctx, app, inv, u, admin, fields, out, m)
	if !u.EmailVerified {
		s.sendVerification(ctx, u)
	}
	return view, nil
}

// auditAccepted records that u accepted the invitation, and is a new user by it.
func (s *Service) auditAccepted(ctx context.Context, app *domain.Application, inv *domain.Invitation, u *domain.User, admin bool,
	fields *fieldSet, out store.InvitationOutcome, m Meta) {
	accepted := map[string]string{"user_id": u.ID, "email_verified": strconv.FormatBool(u.EmailVerified)}
	if admin {
		accepted["grants_admin"] = "true"
	}
	// By ID: what was deleted has no name any more.
	for key, ids := range map[string][]string{"skipped_roles": out.SkippedRoles, "skipped_groups": out.SkippedGroups} {
		if len(ids) > 0 {
			accepted[key], _ = auditNames(ids)
		}
	}
	registered := auditFields(map[string]string{"client_id": app.ClientID, "flow": "invitation"}, fields.names(u.Fields))
	if out.RecoveredUserID != "" {
		accepted["recovered"], registered["recovered"] = "true", "true"
	}
	m.ActorType, m.ActorID = "user", u.ID
	s.audit(ctx, inv.TenantID, "invitation.accepted", m, inv.ID, accepted)
	s.audit(ctx, inv.TenantID, "user.registered", m, u.ID, registered)
}

// auditRecovered is auditAccepted for an earlier attempt that made the user and
// stopped before it closed the invitation. The user is read, as that attempt may
// have sent other values than this one.
func (s *Service) auditRecovered(ctx context.Context, app *domain.Application, inv *domain.Invitation, admin bool,
	fields *fieldSet, out store.InvitationOutcome, m Meta) {
	u, err := s.store.GetUser(ctx, inv.TenantID, out.RecoveredUserID)
	if err != nil {
		s.log.Error("user of a recovered invitation not read; its audit events lack the fields", "user_id", out.RecoveredUserID, "error", err)
		// The attempt had this token, so mailed is what it wrote.
		u = &domain.User{ID: out.RecoveredUserID, TenantID: inv.TenantID, EmailVerified: inv.Mailed}
	}
	s.auditAccepted(ctx, app, inv, u, admin, fields, out, m)
}
