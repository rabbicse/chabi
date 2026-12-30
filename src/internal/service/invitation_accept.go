package service

// Accepting an invitation makes the user. Until the store call nothing is used
// up, and everything that can fail comes before it.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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
	name, err := invitedName(in.Name)
	if err != nil {
		return nil, err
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
	values, err := invitedValues(inv, fields, set, clear)
	if err != nil {
		return nil, err
	}
	hash, err := s.hasher.Hash(in.Password)
	if err != nil {
		return nil, err
	}
	u := &domain.User{ID: security.NewID(), PasswordHash: hash, Fields: values}
	return s.createInvited(ctx, app, inv, admin, u, name, fields, nil, m)
}

// invitedName checks the name that the person sent; nil keeps the invitation's.
func invitedName(sent *string) (*string, error) {
	if sent == nil {
		return nil, nil
	}
	name, err := validateDisplayName("name", *sent, false)
	if err != nil {
		return nil, err
	}
	return &name, nil
}

// invitedValues are the values, by ID, that the new user gets: the invitation's
// with what the person set and cleared. It refuses them if they lack a required
// one, and if one is damaged, as the user could not be read with it.
//
// The limit counts only what the person sent. The administrator's values can be in
// fields that the person may set too, and the person has not seen them: they must
// neither make the person's own fail nor be told by that. So the user can start over
// the limit (see checkSize).
func invitedValues(inv *domain.Invitation, fields *fieldSet, set map[string]json.RawMessage, clear []string) (map[string]json.RawMessage, error) {
	if err := fields.checkSize(set, nil); err != nil {
		return nil, err
	}
	_, values := fields.apply(inv.Fields, set, clear)
	if err := fields.requireSignUp(values); err != nil {
		return nil, err
	}
	if _, err := valuesByName(values, fields.declared, everyField, func(f *domain.UserField) error {
		return fmt.Errorf("service: invitation %s has a damaged value for field %s", inv.ID, f.ID)
	}); err != nil {
		return nil, err
	}
	return values, nil
}

// createInvited is the last step of every acceptance. u has its ID, its password
// hash and its values; the rest comes from the invitation, but for a name that
// the person sent. rec is the user's record with OPAQUE, nil with a password.
func (s *Service) createInvited(ctx context.Context, app *domain.Application, inv *domain.Invitation, admin bool, u *domain.User,
	name *string, fields *fieldSet, rec *domain.OPAQUERecord, m Meta) (*UserView, error) {
	now := s.now() // after the slow hash: a store may count from it
	u.TenantID, u.Email, u.Name, u.EmailVerified = inv.TenantID, inv.Email, inv.Name, inv.Mailed
	u.Status, u.CreatedAt, u.UpdatedAt = domain.StatusActive, now, now
	if name != nil {
		u.Name = *name
	}
	view, err := userViewFrom(u, fields.declared)
	if err != nil {
		return nil, err
	}
	out, err := s.store.AcceptInvitation(ctx, store.InvitationAcceptance{InvitationID: inv.ID, TokenHash: inv.TokenHash,
		User: u, RoleIDs: inv.RoleIDs, GroupIDs: inv.GroupIDs, OPAQUE: rec, At: now})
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
	s.auditAccepted(ctx, app, inv, u.ID, u, admin, fields, out, m)
	if !u.EmailVerified {
		s.sendVerification(ctx, u)
	}
	return view, nil
}

// OPAQUEInvitationInput is what the person sends with the first step, as in
// AcceptInput.
type OPAQUEInvitationInput struct {
	Token  string
	Name   *string
	Fields map[string]json.RawMessage
}

// inviteOwner is the owner of an invitation's registration_id: the token it was
// started with, so that it finishes with no other.
func inviteOwner(token string) string { return "invite:" + security.HashToken(token) }

// OPAQUEInvitationStart is the first step of accepting an invitation with OPAQUE.
// It checks what AcceptInvitation checks before it stores anything, in the same
// order, but for the password, which never reaches the server: its policy is
// the application's to apply. An address that has an account is
// domain.ErrEmailTaken here already, which AcceptInvitation finds only when it
// stores the account. Nothing is used up or stored here.
//
// Every start has a new user ID, so what a client learns about the OPRF key from
// one start says nothing about the account that another one makes.
func (s *Service) OPAQUEInvitationStart(ctx context.Context, app *domain.Application, in OPAQUEInvitationInput, request []byte, m Meta) (*OPAQUERegistration, error) {
	if s.opaque == nil {
		return nil, domain.ErrNotFound
	}
	inv, _, err := s.openInvitation(ctx, app, in.Token, m)
	if err != nil {
		return nil, err
	}
	name, err := invitedName(in.Name)
	if err != nil {
		return nil, err
	}
	fields, err := s.declaredFields(ctx, inv.TenantID)
	if err != nil {
		return nil, err
	}
	set, clear, err := fields.check(in.Fields, editorUser)
	if err != nil {
		return nil, err
	}
	if _, err := invitedValues(inv, fields, set, clear); err != nil {
		return nil, err
	}
	// Only what the person sent: the rest is the invitation's at the finish.
	r, err := s.startRegistration(opaqueRegistration{Kind: registerInvite, TenantID: inv.TenantID, UserID: security.NewID(),
		InvitedName: name, Fields: set, Cleared: clear}, inviteOwner(in.Token), request)
	if err != nil {
		return nil, err
	}
	if err := s.checkNoAccount(ctx, inv.TenantID, inv.Email); err != nil {
		return nil, err
	}
	return r, nil
}

// OPAQUEInvitationFinish is AcceptInvitation with the uploaded record as the
// password. The token is judged again in full, before anything about the
// registration is said. It is also what makes a registration_id work once: the use
// is not stored as that of a sign-up is (spendRegistration), so a finish that
// failed before the user was made can be sent again. The record is stored together
// with the user, so updated_at is created_at, as with a password. What the person
// set or cleared at the start is dropped where the field was deleted since, or is
// now for administrators only.
func (s *Service) OPAQUEInvitationFinish(ctx context.Context, app *domain.Application, token, registrationID string, upload []byte, m Meta) (*UserView, error) {
	if s.opaque == nil {
		return nil, domain.ErrNotFound
	}
	inv, admin, err := s.openInvitation(ctx, app, token, m)
	if err != nil {
		return nil, err
	}
	reg, rec, err := s.finishRegistration(registerInvite, inviteOwner(token), registrationID, upload)
	if err != nil {
		return nil, err
	}
	if reg.TenantID != inv.TenantID {
		return nil, errBadRegistrationID
	}
	fields, err := s.declaredFields(ctx, inv.TenantID)
	if err != nil {
		return nil, err
	}
	clear := slices.DeleteFunc(reg.Cleared, func(id string) bool {
		f := fields.byID[id]
		return f == nil || f.Edit != domain.UserFieldEditUser
	})
	values, err := invitedValues(inv, fields, fields.userEditable(reg.Fields), clear)
	if err != nil {
		return nil, err
	}
	u := &domain.User{ID: reg.UserID, PasswordHash: rec.PasswordHash(), Fields: values}
	return s.createInvited(ctx, app, inv, admin, u, reg.InvitedName, fields, rec, m)
}

// auditAccepted records that the user accepted the invitation, and is a new user
// by it. u is nil if the user could not be read: the events then lack whether the
// address is verified, and the fields.
func (s *Service) auditAccepted(ctx context.Context, app *domain.Application, inv *domain.Invitation, userID string, u *domain.User, admin bool,
	fields *fieldSet, out store.InvitationOutcome, m Meta) {
	accepted := map[string]string{"user_id": userID}
	registered := map[string]string{"client_id": app.ClientID, "flow": "invitation"}
	if u != nil {
		accepted["email_verified"] = strconv.FormatBool(u.EmailVerified)
		registered = auditFields(registered, fields.names(u.Fields))
	}
	if admin {
		accepted["grants_admin"] = "true"
	}
	// By ID: what was deleted has no name any more.
	for key, ids := range map[string][]string{"skipped_roles": out.SkippedRoles, "skipped_groups": out.SkippedGroups} {
		if len(ids) > 0 {
			accepted[key], _ = auditNames(ids)
		}
	}
	if out.RecoveredUserID != "" {
		accepted["recovered"], registered["recovered"] = "true", "true"
	}
	m.ActorType, m.ActorID = "user", userID
	s.audit(ctx, inv.TenantID, "invitation.accepted", m, inv.ID, accepted)
	s.audit(ctx, inv.TenantID, "user.registered", m, userID, registered)
}

// auditRecovered is auditAccepted for an earlier attempt that made the user and
// stopped before it closed the invitation. The user is read, as that attempt may
// have sent other values than this one, and may have had an earlier token, mailed
// or not. The rights are judged now, at the recovery: grants_admin says what the
// roles and groups give today, not what they gave when the user was made, and the
// roles and groups that the attempt skipped are not known any more.
func (s *Service) auditRecovered(ctx context.Context, app *domain.Application, inv *domain.Invitation, admin bool,
	fields *fieldSet, out store.InvitationOutcome, m Meta) {
	u, err := s.store.GetUser(ctx, inv.TenantID, out.RecoveredUserID)
	if err != nil {
		s.log.Error("user of a recovered invitation not read; its audit events lack email_verified and the fields", "user_id", out.RecoveredUserID, "error", err)
		u = nil
	}
	s.auditAccepted(ctx, app, inv, out.RecoveredUserID, u, admin, fields, out, m)
}
