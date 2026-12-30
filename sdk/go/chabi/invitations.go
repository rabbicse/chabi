package chabi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// This file has the operations on invitations (new, not independently reviewed). InspectInvitation
// and AcceptInvitation are for the person who was invited, and both clients have them. The others
// are a tenant administrator's: what groups.go says about the bearer token holds for them.
//
// The token of an invitation is a secret, because whoever has it can create the account. The SDK
// sends it in a body only, and no error and no printed form of an SDK value shows it.

// The values of Invitation.Status.
const (
	InvitationPending  = "pending"
	InvitationAccepted = "accepted"
	InvitationRevoked  = "revoked"
	InvitationExpired  = "expired"
)

// Invitation is an invitation as an administrator sees it. It never has the token.
//
// Neither fmt nor log/slog shows Fields and Raw when it prints an Invitation, with the limits that
// [User] states.
type Invitation struct {
	// Name is empty when none was given.
	ID, TenantID, Email, Name string
	// Status is InvitationPending, InvitationAccepted, InvitationRevoked or InvitationExpired.
	Status string
	// RoleIDs and GroupIDs are what the user gets. They can name some that were deleted since.
	RoleIDs, GroupIDs []string
	// Fields are the values of user fields that the user gets, as in User.Fields. Chabi gives them
	// only while the invitation is pending.
	Fields map[string]any
	// InvitedByType is "root" or "user", and InvitedBy says who sent the invitation last: the ID of
	// the user when it was one.
	InvitedByType, InvitedBy string
	// Mailed says that Chabi mailed the current token, and so gave it to nobody else.
	Mailed bool
	// UserID is the user that the invitation created. It is empty until it is accepted.
	UserID                          string
	ExpiresAt, CreatedAt, UpdatedAt time.Time
	// ClosedAt is when it was accepted or revoked, and the zero time before.
	ClosedAt time.Time
	Raw      json.RawMessage
}

func (i Invitation) shown() []shown {
	return []shown{
		{"ID", i.ID}, {"TenantID", i.TenantID}, {"Email", i.Email}, {"Name", i.Name}, {"Status", i.Status}, {"RoleIDs", i.RoleIDs}, {"GroupIDs", i.GroupIDs},
		{"InvitedByType", i.InvitedByType}, {"InvitedBy", i.InvitedBy}, {"Mailed", i.Mailed}, {"UserID", i.UserID}, {"ExpiresAt", i.ExpiresAt},
	}
}

// Format implements fmt.Formatter without the values of the fields.
func (i Invitation) Format(s fmt.State, verb rune) { formatShown(s, verb, "Invitation", i.shown()) }

// LogValue implements slog.LogValuer without the values of the fields.
func (i Invitation) LogValue() slog.Value { return logShown(i.shown()) }

// SentInvitation is what a create and a resend give. What [Tokens] says about printing and about
// JSON holds for its token.
type SentInvitation struct {
	Invitation Invitation
	// Token is there only when Chabi did not mail it, and is empty otherwise. Chabi shows it this
	// once. Hand it to the person, and keep it out of logs.
	Token Secret
	Raw   Secret
}

func (i SentInvitation) shown() []shown { return i.Invitation.shown() }

// Format implements fmt.Formatter without the token and the values of the fields.
func (i SentInvitation) Format(s fmt.State, verb rune) {
	formatShown(s, verb, "SentInvitation", i.shown())
}

// LogValue implements slog.LogValuer without the token and the values of the fields.
func (i SentInvitation) LogValue() slog.Value { return logShown(i.shown()) }

// InvitationInput is a new invitation. Only Email is required, and a member that is nil is not
// sent. What [Registration] says about its Fields and about printing holds here too.
type InvitationInput struct {
	Email string
	// Name is the name of the user, who can choose another one.
	Name *string
	// RoleIDs and GroupIDs are roles and groups of the tenant, at most 50 of each.
	RoleIDs, GroupIDs []string
	// Fields can have values of every user field of the tenant, also of those that only
	// administrators see.
	Fields map[string]any
	// ExpiresIn is how long the token works, in whole seconds: from an hour to 30 days, and 7 days
	// when it is nil.
	ExpiresIn *time.Duration
	// SendEmail is true when it is nil. With new(false) Chabi mails nothing, and
	// SentInvitation.Token has the token.
	SendEmail *bool
}

func (i InvitationInput) shown() []shown {
	return append([]shown{{"Email", i.Email}, {"RoleIDs", i.RoleIDs}, {"GroupIDs", i.GroupIDs}}, shownName(i.Name)...)
}

// Format implements fmt.Formatter without the values of the fields.
func (i InvitationInput) Format(s fmt.State, verb rune) {
	formatShown(s, verb, "InvitationInput", i.shown())
}

// LogValue implements slog.LogValuer without the values of the fields.
func (i InvitationInput) LogValue() slog.Value { return logShown(i.shown()) }

// InvitationSending is how an invitation is sent again. Its members are as in [InvitationInput].
type InvitationSending struct {
	ExpiresIn *time.Duration
	SendEmail *bool
}

// InvitationInfo is what the person sees of an invitation. Name is empty when none was given.
type InvitationInfo struct {
	TenantName, Email, Name string
	ExpiresAt               time.Time
	Raw                     json.RawMessage
}

// InvitationAcceptance is what the person sends to accept an invitation. What [Registration] says
// about its Fields and about printing holds here too.
type InvitationAcceptance struct {
	Token, Password Secret
	// Name replaces the name in the invitation, unless it is nil.
	Name *string
	// Fields are values of the fields that SignUpFields lists. One that is left out keeps the value
	// in the invitation, and nil clears it.
	Fields map[string]any
}

func (a InvitationAcceptance) shown() []shown { return shownName(a.Name) }

// Format implements fmt.Formatter without the token, the password and the values of the fields.
func (a InvitationAcceptance) Format(s fmt.State, verb rune) {
	formatShown(s, verb, "InvitationAcceptance", a.shown())
}

// LogValue implements slog.LogValuer without the token, the password and the values of the fields.
func (a InvitationAcceptance) LogValue() slog.Value { return logShown(a.shown()) }

func shownName(name *string) []shown {
	if name == nil {
		return nil
	}
	return []shown{{"Name", *name}}
}

// ---- for the person who was invited ----

// InspectInvitation says what an invitation is for, so that a page can greet the person. It does
// not use the token up. A token that does not work, for whatever reason, fails with
// CodeInvalidVerificationToken. The application must be one of the tenant that invited.
func (a *authAPI) InspectInvitation(ctx context.Context, token Secret) (*InvitationInfo, error) {
	if err := needed(argument{"the token of the invitation", token.Reveal()}); err != nil {
		return nil, err
	}
	answer, err := a.post(ctx, routeInspectInvitation, members{"token": token})
	if err != nil {
		return nil, err
	}
	return invitationInfoOf(answer)
}

// AcceptInvitation makes the user, with the roles, the groups and the values of the invitation,
// and uses the token up. It does not sign them in. It works also while the tenant has closed
// sign-up. The token stays good when the password, the name or a value is refused
// (CodeValidationFailed). CodeEmailTaken says that the address has an account by now, and
// CodeInvitationInProgress that another request is accepting the invitation. When the answer is lost,
// the account may exist: try a sign-in.
func (a *authAPI) AcceptInvitation(ctx context.Context, given InvitationAcceptance) (*User, error) {
	err := needed(argument{"InvitationAcceptance.Token", given.Token.Reveal()}, argument{"InvitationAcceptance.Password", given.Password.Reveal()})
	if err != nil {
		return nil, err
	}
	body := members{"token": given.Token, "password": given.Password}
	if err := body.name("InvitationAcceptance.Name", given.Name); err != nil {
		return nil, err
	}
	if err := body.fields("InvitationAcceptance.Fields", given.Fields); err != nil {
		return nil, err
	}
	answer, err := a.post(ctx, routeAcceptInvitation, body)
	if err != nil {
		return nil, err
	}
	return userOf(answer)
}

// ---- for administrators ----

// CreateInvitation invites a person by email. It replaces an open invitation for the same address,
// whose token stops working, so a second call after a lost answer makes a new token.
//
// It fails with CodeEmailTaken when the address has an account in the tenant, with
// CodeInvitationInProgress while the open invitation is being accepted, and with CodeConflict when
// others invited the same address at the same time.
//
// An invitation that makes the user an administrator (chabi:admin) works only as long as the
// administrator who sent it last is one; one that was sent with the root key always does.
func (c *ConfidentialClient) CreateInvitation(ctx context.Context, bearer Secret, tenantID string, invitation InvitationInput) (*SentInvitation, error) {
	if err := needed(argument{"InvitationInput.Email", invitation.Email}); err != nil {
		return nil, err
	}
	body := members{"email": invitation.Email}
	if err := body.name("InvitationInput.Name", invitation.Name); err != nil {
		return nil, err
	}
	if invitation.RoleIDs != nil {
		body["role_ids"] = invitation.RoleIDs
	}
	if invitation.GroupIDs != nil {
		body["group_ids"] = invitation.GroupIDs
	}
	if err := body.fields("InvitationInput.Fields", invitation.Fields); err != nil {
		return nil, err
	}
	if err := body.sending("InvitationInput.ExpiresIn", invitation.ExpiresIn, invitation.SendEmail); err != nil {
		return nil, err
	}
	answer, err := c.manage(ctx, routeCreateInvitation, bearer, body, "", argument{"the tenant ID", tenantID})
	if err != nil {
		return nil, err
	}
	return sentInvitationOf(answer)
}

// ListInvitations gives one page of the tenant's invitations, the newest first. status is one of
// the four of Invitation.Status, or empty for all. limit and offset are as for ListGroups.
func (c *ConfidentialClient) ListInvitations(ctx context.Context, bearer Secret, tenantID, status string, limit, offset int) ([]Invitation, error) {
	answer, err := c.manage(ctx, routeListInvitations, bearer, nil, listQuery(status, limit, offset), argument{"the tenant ID", tenantID})
	if err != nil {
		return nil, err
	}
	return listOf(answer, "the list of invitations", invitationOf)
}

// GetInvitation gives an invitation. Chabi deletes it 30 days after it was accepted or revoked, or
// has expired.
func (c *ConfidentialClient) GetInvitation(ctx context.Context, bearer Secret, tenantID, invitationID string) (*Invitation, error) {
	answer, err := c.manage(ctx, routeGetInvitation, bearer, nil, "", argument{"the tenant ID", tenantID}, argument{"the invitation ID", invitationID})
	if err != nil {
		return nil, err
	}
	return invitationOf(answer)
}

// ResendInvitation gives a pending or expired invitation a new token and a new lifetime, and makes
// the caller its sender. The old token stops working. An invitation that had expired has lost its
// values of user fields.
//
// It fails with CodeInvitationClosed when the invitation was accepted or revoked, with CodeEmailTaken
// when the address has an account by now, with CodeInvitationInProgress while it is being accepted, and
// with CodeConflict when somebody else sent it again at the same time: their token is the one that works.
func (c *ConfidentialClient) ResendInvitation(ctx context.Context, bearer Secret, tenantID, invitationID string, sending InvitationSending) (*SentInvitation, error) {
	body := members{}
	if err := body.sending("InvitationSending.ExpiresIn", sending.ExpiresIn, sending.SendEmail); err != nil {
		return nil, err
	}
	answer, err := c.manage(ctx, routeResendInvitation, bearer, body, "", argument{"the tenant ID", tenantID}, argument{"the invitation ID", invitationID})
	if err != nil {
		return nil, err
	}
	return sentInvitationOf(answer)
}

// RevokeInvitation stops the token of a pending or expired invitation. One that was accepted or
// revoked before fails with CodeInvitationClosed, and one that is being accepted at this moment
// with CodeInvitationInProgress. Seldom, CodeConflict says that it changed at the same moment: try again.
func (c *ConfidentialClient) RevokeInvitation(ctx context.Context, bearer Secret, tenantID, invitationID string) error {
	_, err := c.manage(ctx, routeRevokeInvitation, bearer, nil, "", argument{"the tenant ID", tenantID}, argument{"the invitation ID", invitationID})
	return err
}

// name puts a name into a body when there is one, also an empty one.
func (m members) name(what string, name *string) error {
	if name == nil {
		return nil
	}
	if err := checkText(what, *name); err != nil {
		return err
	}
	m["name"] = *name
	return nil
}

// sending puts in how an invitation is sent, as far as the caller says it.
func (m members) sending(what string, expiresIn *time.Duration, sendEmail *bool) error {
	if expiresIn != nil {
		if *expiresIn%time.Second != 0 {
			return errors.New("chabi: " + what + " must be whole seconds, such as 24*time.Hour")
		}
		m["expires_in_seconds"] = int64(*expiresIn / time.Second)
	}
	if sendEmail != nil {
		m["send_email"] = *sendEmail
	}
	return nil
}

// ---- the answers ----

func invitationOf(raw json.RawMessage) (*Invitation, error) {
	return invitationIn(raw, "the invitation", "")
}

// invitationIn is invitationOf for an object with a name of its own in the errors.
func invitationIn(raw json.RawMessage, what, inside string) (*Invitation, error) {
	from := answerOf(raw, what)
	from.inside = inside
	invitation := &Invitation{
		ID: from.text("id"), TenantID: from.text("tenant_id"), Email: from.text("email"), Name: from.optional("name"), Status: from.text("status"),
		RoleIDs: from.texts("role_ids"), GroupIDs: from.texts("group_ids"), Fields: from.fields(),
		InvitedByType: from.text("invited_by_type"), InvitedBy: from.optional("invited_by"), UserID: from.optional("user_id"),
		ExpiresAt: from.date("expires_at"), CreatedAt: from.date("created_at"), UpdatedAt: from.date("updated_at"), Raw: raw,
	}
	if invitation.RoleIDs == nil {
		from.fail("role_ids")
	}
	if invitation.GroupIDs == nil {
		from.fail("group_ids")
	}
	if !from.read("mailed", &invitation.Mailed) {
		from.fail("mailed")
	}
	from.read("closed_at", &invitation.ClosedAt)
	if from.err != nil {
		return nil, from.err
	}
	return invitation, nil
}

func sentInvitationOf(raw json.RawMessage) (*SentInvitation, error) {
	from := answerOf(raw, "the invitation that was sent")
	sent := &SentInvitation{Token: from.secret("token"), Raw: NewSecret(string(raw))}
	if from.err != nil {
		return nil, from.err
	}
	invitation, err := invitationIn(from.members["invitation"], "invitation", "invitation.")
	if err != nil {
		return nil, err
	}
	sent.Invitation = *invitation
	return sent, nil
}

func invitationInfoOf(raw json.RawMessage) (*InvitationInfo, error) {
	from := answerOf(raw, "the invitation")
	info := &InvitationInfo{
		TenantName: from.text("tenant_name"), Email: from.text("email"), Name: from.optional("name"), ExpiresAt: from.date("expires_at"), Raw: raw,
	}
	if from.err != nil {
		return nil, from.err
	}
	return info, nil
}
