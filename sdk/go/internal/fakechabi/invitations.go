package fakechabi

import "net/http"

// The routes of the person who was invited, and the only token that they take. It works once.
const (
	InspectInvitation = "/api/v1/auth/invitations/inspect"
	AcceptInvitation  = "/api/v1/auth/invitations/accept"
	InvitationToken   = "chi_INVITATION-TOKEN-MARKER"
)

// invitedEmail is the address of every invitation, unless a create names another one.
const invitedEmail = "grace@example.com"

// invitationMembers are what the routes of an administrator read from a body.
var invitationMembers = map[string][]string{
	"POST tenants/*/invitations":          {"email", "name", "role_ids", "group_ids", "fields", "expires_in_seconds", "send_email"},
	"POST tenants/*/invitations/*/resend": {"expires_in_seconds", "send_email"},
}

func invitation(tenant, id string, body map[string]any) map[string]any {
	data := map[string]any{
		"id": id, "tenant_id": tenant, "email": invitedEmail, "name": "", "status": "pending", "role_ids": []any{}, "group_ids": []any{},
		"fields": map[string]any{}, "invited_by_type": "user", "invited_by": "admin-1", "mailed": body["send_email"] != false, "color": "green",
		"expires_at": "2027-01-06T10:00:00Z", "created_at": "2026-12-30T10:00:00.5Z", "updated_at": "2026-12-30T11:00:00Z",
	}
	for _, name := range []string{"email", "name", "role_ids", "group_ids", "fields"} {
		if value, found := body[name]; found {
			data[name] = value
		}
	}
	return data
}

// sentInvitation has the token only when it was not mailed.
func sentInvitation(tenant, id string, body map[string]any) map[string]any {
	data := map[string]any{"invitation": invitation(tenant, id, body)}
	if body["send_email"] == false {
		data["token"] = InvitationToken
	}
	return data
}

func (c *Chabi) invited(r *http.Request, body map[string]any) *answer {
	if refused := c.client(r, body, false); refused != nil {
		return refused
	}
	if str(body, "token") != InvitationToken || c.invitationUsed {
		return refuse(400, "invalid_verification_token", "the token is invalid or expired")
	}
	return nil
}

func (c *Chabi) inspectInvitation(r *http.Request, body map[string]any) *answer {
	if refused := c.invited(r, body); refused != nil {
		return refused
	}
	return &answer{status: 200, data: map[string]any{"tenant_name": "Example", "email": invitedEmail, "name": "Grace", "expires_at": "2027-01-06T10:00:00Z"}}
}

func (c *Chabi) acceptInvitation(r *http.Request, body map[string]any) *answer {
	if refused := c.invited(r, body); refused != nil {
		return refused
	}
	values, refused := c.setFields(nil, body, true)
	if refused != nil {
		return refused
	}
	u := &User{ID: random("user_"), Email: invitedEmail, Password: str(body, "password"), Name: "Grace", Roles: []string{}, Permissions: []string{}, Fields: values}
	if name, given := body["name"].(string); given {
		u.Name = name
	}
	c.users[u.Email], c.invitationUsed = u, true
	return &answer{status: 201, data: publicUser(u)}
}
