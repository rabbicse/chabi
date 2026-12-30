//go:build live

package live

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/sdk/go/chabi"
)

// An invitation goes through a real Chabi while sign-up is closed, and its token works once.
func TestLiveInvitations(t *testing.T) {
	e := settings(t)
	do := func(method, path string, body, into any) {
		t.Helper()
		answer := must(e.app.Request(t.Context(), method, "/api/v1/tenants"+path, chabi.RequestOptions{Bearer: e.adminKey, Body: body}))(t)
		if err := json.Unmarshal(answer, into); err != nil {
			t.Fatal(err)
		}
	}
	var tenant, role struct{ ID string }
	var web struct {
		ID     string       `json:"client_id"`
		Secret chabi.Secret `json:"client_secret"`
	}
	do("POST", "", map[string]any{"slug": "go-sdk-invite-" + strings.ToLower(rand.Text()), "name": "Invitations"}, &tenant)
	do("POST", "/"+tenant.ID+"/roles", map[string]any{"name": "writer"}, &role)
	do("POST", "/"+tenant.ID+"/user-fields", map[string]any{"name": "team", "label": "Team", "type": "string", "edit": "user"}, &struct{}{})
	do("POST", "/"+tenant.ID+"/applications", map[string]any{"name": "web", "type": "confidential"}, &web)
	do("PATCH", "/"+tenant.ID+"/policy", map[string]any{"sign_up": "invited"}, &struct{}{})
	var native struct {
		ID string `json:"client_id"`
	}
	do("POST", "/"+tenant.ID+"/applications", map[string]any{"name": "native", "type": "public"}, &native)
	server := e.confidential(t, web.ID, web.Secret)
	program := must(chabi.NewPublicClient(e.config(native.ID)))(t)
	group := must(server.CreateGroup(t.Context(), e.adminKey, tenant.ID, chabi.GroupInput{Name: "crew"}))(t)

	given := newUser()
	_, err := server.Register(t.Context(), chabi.Registration{Email: given.Email, Password: given.Password})
	refused(t, "a registration", err, 403, chabi.CodeSignUpClosed)
	sent := must(server.CreateInvitation(t.Context(), e.adminKey, tenant.ID, chabi.InvitationInput{
		Email: given.Email, Name: new("Grace"), RoleIDs: []string{role.ID}, GroupIDs: []string{group.ID},
		Fields: map[string]any{"team": "Sales"}, ExpiresIn: new(time.Hour), SendEmail: new(false),
	}))(t)
	if sent.Token.Reveal() == "" || sent.Invitation.Mailed || sent.Invitation.Status != chabi.InvitationPending || sent.Invitation.Fields["team"] != "Sales" || sent.Invitation.InvitedByType != "root" {
		t.Errorf("sent %+v", sent)
	}
	id := sent.Invitation.ID
	old := sent.Token
	mailed := must(server.ResendInvitation(t.Context(), e.adminKey, tenant.ID, id, chabi.InvitationSending{}))(t)
	if mailed.Token.Reveal() != "" || !mailed.Invitation.Mailed {
		t.Errorf("a mailed invitation has a token, or is not mailed: %+v", mailed)
	}
	_, err = server.InspectInvitation(t.Context(), old)
	refused(t, "the old token", err, 400, chabi.CodeInvalidVerificationToken)
	token := must(server.ResendInvitation(t.Context(), e.adminKey, tenant.ID, id, chabi.InvitationSending{SendEmail: new(false)}))(t).Token
	info := must(server.InspectInvitation(t.Context(), token))(t)
	if info.TenantName != "Invitations" || info.Email != given.Email || info.Name != "Grace" {
		t.Errorf("the invitation is %+v", info)
	}
	if seen := must(program.InspectInvitation(t.Context(), token))(t); seen.TenantName != info.TenantName || seen.Email != info.Email {
		t.Errorf("a public application sees %+v", seen)
	}
	_, err = server.AcceptInvitation(t.Context(), chabi.InvitationAcceptance{Token: token, Password: chabi.NewSecret("short")})
	refused(t, "a short password", err, 400, chabi.CodeValidationFailed)
	user := must(join(t.Context(), server, token, func(_, _ string) chabi.Secret { return given.Password }))(t)
	if user.Fields["team"] != "Sales" || user.EmailVerified {
		t.Errorf("the user is %+v", user)
	}
	_, err = server.AcceptInvitation(t.Context(), chabi.InvitationAcceptance{Token: token, Password: given.Password})
	refused(t, "a second acceptance", err, 400, chabi.CodeInvalidVerificationToken)
	tokens := must(server.Login(t.Context(), given))(t)
	if claims := accepted(t, "the token", e.verifier(t, web.ID), tokens.AccessToken, user.ID); !slices.Contains(claims.Roles, "writer") {
		t.Errorf("the roles are %v", claims.Roles)
	}
	one := must(server.GetInvitation(t.Context(), e.adminKey, tenant.ID, id))(t)
	if one.Status != chabi.InvitationAccepted || one.UserID != user.ID || one.ClosedAt.IsZero() || len(one.Fields) != 0 {
		t.Errorf("the accepted invitation is %+v", one)
	}
	refused(t, "a late revocation", server.RevokeInvitation(t.Context(), e.adminKey, tenant.ID, id), 409, chabi.CodeInvitationClosed)
	other := must(invite(t.Context(), server, e.adminKey, tenant.ID, newUser().Email, role.ID))(t)
	if err := server.RevokeInvitation(t.Context(), e.adminKey, tenant.ID, other.ID); err != nil {
		t.Fatal(err)
	}
	if list := must(server.ListInvitations(t.Context(), e.adminKey, tenant.ID, chabi.InvitationRevoked, 10, 0))(t); len(list) != 1 || list[0].ID != other.ID {
		t.Errorf("the revoked ones are %+v", list)
	}
	if list := must(server.ListInvitations(t.Context(), e.adminKey, tenant.ID, "", 0, 0))(t); len(list) != 2 {
		t.Errorf("all are %+v", list)
	}
}

// invite and join are what sdk/go/README.md shows ("Invite people"): keep them the same.
//
// invite has Chabi mail the token to the address.
func invite(ctx context.Context, client *chabi.ConfidentialClient, admin chabi.Secret, tenantID, email, roleID string) (*chabi.Invitation, error) {
	sent, err := client.CreateInvitation(ctx, admin, tenantID, chabi.InvitationInput{
		Email: email, RoleIDs: []string{roleID}, ExpiresIn: new(72 * time.Hour),
	})
	if err != nil {
		return nil, err // CodeEmailTaken: the address has an account in the tenant
	}
	return &sent.Invitation, nil
}

// join is what your page does for the person, with the token from the link.
func join(ctx context.Context, client *chabi.ConfidentialClient, token chabi.Secret, askForPassword func(tenant, email string) chabi.Secret) (*chabi.User, error) {
	invitation, err := client.InspectInvitation(ctx, token)
	if err != nil {
		return nil, err // CodeInvalidVerificationToken: unknown, used, expired or revoked; Chabi does not say which
	}
	password := askForPassword(invitation.TenantName, invitation.Email)
	return client.AcceptInvitation(ctx, chabi.InvitationAcceptance{Token: token, Password: password}) // then Login
}
