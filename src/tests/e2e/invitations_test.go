package e2e

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Invitations and closed sign-up (new, not independently reviewed) against real
// server processes, through REST. A failure names the step, a status and an error
// code; it never shows a token, a password or a response body.

const (
	acceptPath       = "/api/v1/auth/invitations/accept"
	inspectPath      = "/api/v1/auth/invitations/inspect"
	opaqueAcceptPath = "/api/v1/auth/opaque/invitation"
)

// invitationStory is a tenant with one application. Its invitations give the role
// reader (orders:read) directly, the role writer (orders:write) through the group
// sales, and 3 as the value of the field grade.
type invitationStory struct {
	t             *testing.T
	ctx           context.Context
	c             *apiClient
	adminKey      string
	tenant        string // path of the tenant
	app           appCreds
	reader, sales string // IDs
}

// invitedUser is the answer of an acceptance.
type invitedUser struct {
	ID            string
	Email         string
	EmailVerified bool `json:"email_verified"`
	Fields        map[string]json.RawMessage
}

func newInvitationStory(ctx context.Context, t *testing.T, c *apiClient, on instance, adminKey string) *invitationStory {
	t.Helper()
	s := &invitationStory{t: t, ctx: ctx, c: c, adminKey: adminKey}
	create := func(what, path string, body map[string]any) string {
		t.Helper()
		var v struct{ ID string }
		c.want(ctx, "create "+what, on, "POST", path, adminKey, body, http.StatusCreated, &v)
		if v.ID == "" {
			t.Fatalf("create %s: no ID", what)
		}
		return v.ID
	}
	s.tenant = "/api/v1/tenants/" + create("the tenant", "/api/v1/tenants",
		map[string]any{"slug": "invite-" + randomHex(t, 6), "name": "Invitations"})
	var app struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	s.admin("create the application", on, "POST", "/applications", map[string]any{"name": "app", "type": "confidential"}, http.StatusCreated, &app)
	s.app = appCreds{app.ClientID, app.ClientSecret}
	create("orders:read", s.tenant+"/permissions", map[string]any{"name": "orders:read"})
	create("orders:write", s.tenant+"/permissions", map[string]any{"name": "orders:write"})
	s.reader = create("the role reader", s.tenant+"/roles", map[string]any{"name": "reader", "permissions": []string{"orders:read"}})
	writer := create("the role writer", s.tenant+"/roles", map[string]any{"name": "writer", "permissions": []string{"orders:write"}})
	s.sales = create("the group sales", s.tenant+"/groups", map[string]any{"name": "sales"})
	s.admin("give sales the role writer", on, "PUT", "/groups/"+s.sales+"/roles/"+writer, nil, http.StatusNoContent, nil)
	create("the field grade", s.tenant+"/user-fields", map[string]any{"name": "grade", "label": "Grade", "type": "integer", "visible_to_user": true})
	return s
}

// admin sends a request with the root key to a path below the tenant.
func (s *invitationStory) admin(step string, on instance, method, path string, body any, want int, out any) {
	s.t.Helper()
	s.c.want(s.ctx, step, on, method, s.tenant+path, s.adminKey, body, want, out)
}

// creds are the application's credentials and pairs of names and values.
func (s *invitationStory) creds(more ...string) map[string]string {
	m := map[string]string{"client_id": s.app.ClientID, "client_secret": s.app.ClientSecret}
	for i := 0; i < len(more); i += 2 {
		m[more[i]] = more[i+1]
	}
	return m
}

func (s *invitationStory) refused(step string, on instance, path string, body map[string]string, status int, code string) {
	s.t.Helper()
	got, raw, ok := s.c.send(s.ctx, on, "POST", path, "", body)
	if !ok {
		s.t.Fatalf("%s: no answer from %s", step, on.name)
	}
	if c := errorCode(raw); got != status || c != code {
		s.t.Fatalf("%s: %s returned %d %q, want %d %q", step, on.name, got, c, status, code)
	}
}

func (s *invitationStory) address() string { return "u-" + randomHex(s.t, 6) + "@e2e.test" }

// closeSignUp signs a person up on every server, so that each has used the open
// policy, closes sign-up on the first one, and wants the next request of each to
// be refused.
func (s *invitationStory) closeSignUp(servers ...instance) {
	s.t.Helper()
	register := func() map[string]string { return s.creds("email", s.address(), "password", randomHex(s.t, 16)) }
	for _, on := range servers {
		s.c.want(s.ctx, "sign up while it is open", on, "POST", "/api/v1/auth/register", "", register(), http.StatusCreated, nil)
	}
	s.admin("close sign-up", servers[0], "PATCH", "/policy", map[string]any{"sign_up": "invited"}, http.StatusOK, nil)
	for _, on := range servers {
		s.refused("sign up after it was closed", on, "/api/v1/auth/register", register(), http.StatusForbidden, "sign_up_closed")
	}
}

// invite creates an invitation. token is "" if the answer has none.
func (s *invitationStory) invite(step string, on instance, email string, more map[string]any) (id, token string) {
	s.t.Helper()
	body := map[string]any{"email": email, "name": "Ada", "role_ids": []string{s.reader}, "group_ids": []string{s.sales},
		"fields": map[string]any{"grade": 3}}
	for k, v := range more {
		body[k] = v
	}
	var out struct {
		Invitation struct{ ID, Status string }
		Token      string
	}
	s.admin(step, on, "POST", "/invitations", body, http.StatusCreated, &out)
	if out.Invitation.ID == "" || out.Invitation.Status != "pending" {
		s.t.Fatalf("%s: the answer is not a pending invitation", step)
	}
	return out.Invitation.ID, out.Token
}

// inviteByHand creates an invitation that Chabi does not mail.
func (s *invitationStory) inviteByHand(step string, on instance, email string) (id, token string) {
	s.t.Helper()
	id, token = s.invite(step, on, email, map[string]any{"send_email": false})
	if !strings.HasPrefix(token, "chi_") {
		s.t.Fatalf("%s: no token in the answer", step)
	}
	return id, token
}

// joined checks the answer of an acceptance.
func (s *invitationStory) joined(step string, u invitedUser, email string, verified bool) {
	s.t.Helper()
	if u.ID == "" || u.Email != email || u.EmailVerified != verified || string(u.Fields["grade"]) != "3" {
		s.t.Fatalf("%s: a user with ID: %t, the invited address: %t, verified: %t (want %t), the value of grade: %t", step,
			u.ID != "", u.Email == email, u.EmailVerified, verified, string(u.Fields["grade"]) == "3")
	}
}

// usedUp checks that the invitation is closed by this user, that its token opens
// nothing on any server, and that there is still one user with the address.
func (s *invitationStory) usedUp(step, id, token string, u invitedUser, servers ...instance) {
	s.t.Helper()
	for _, on := range servers {
		s.refused(step+": accept again", on, acceptPath, s.creds("token", token, "password", randomHex(s.t, 16)),
			http.StatusBadRequest, "invalid_verification_token")
		s.refused(step+": inspect afterwards", on, inspectPath, s.creds("token", token), http.StatusBadRequest, "invalid_verification_token")
		var inv struct {
			Status string
			UserID string `json:"user_id"`
		}
		s.admin(step+": read the invitation", on, "GET", "/invitations/"+id, nil, http.StatusOK, &inv)
		if inv.Status != "accepted" || inv.UserID != u.ID {
			s.t.Fatalf("%s: on %s the invitation is accepted: %t, by the new user: %t", step, on.name, inv.Status == "accepted", inv.UserID == u.ID)
		}
		var users []struct{ ID string }
		s.admin(step+": find the user", on, "GET", "/users?email="+u.Email, nil, http.StatusOK, &users)
		if len(users) != 1 || users[0].ID != u.ID {
			s.t.Fatalf("%s: %s has %d users with the address, want the new one only", step, on.name, len(users))
		}
	}
}

// carries checks that an access token has the role given directly and the one
// from the group, with their permissions.
func (s *invitationStory) carries(step, access string) {
	s.t.Helper()
	parts := strings.Split(access, ".")
	if len(parts) != 3 {
		s.t.Fatalf("%s: the access token has %d parts", step, len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct{ Roles, Permissions []string }
	if err != nil || json.Unmarshal(raw, &claims) != nil {
		s.t.Fatalf("%s: the access token is not readable", step)
	}
	slices.Sort(claims.Roles)
	slices.Sort(claims.Permissions)
	if !slices.Equal(claims.Roles, []string{"reader", "writer"}) || !slices.Equal(claims.Permissions, []string{"orders:read", "orders:write"}) {
		s.t.Fatalf("%s: the token has the roles %v and the permissions %v, want reader and writer with one each", step, claims.Roles, claims.Permissions)
	}
}

func (s *invitationStory) inspect(step string, on instance, token, email string) {
	s.t.Helper()
	var info struct {
		TenantName string `json:"tenant_name"`
		Email      string
		Name       string
		ExpiresAt  time.Time `json:"expires_at"`
	}
	s.c.want(s.ctx, step, on, "POST", inspectPath, "", s.creds("token", token), http.StatusOK, &info)
	if info.TenantName != "Invitations" || info.Email != email || info.Name != "Ada" || !info.ExpiresAt.After(time.Now()) {
		s.t.Fatalf("%s: %s does not describe the invitation", step, on.name)
	}
}

func (s *invitationStory) signIn(step string, on instance, email, password string) {
	s.t.Helper()
	var tokens tokenPair
	s.c.want(s.ctx, step, on, "POST", "/api/v1/auth/login", "", s.creds("email", email, "password", password), http.StatusOK, &tokens)
	s.carries(step, tokens.Access)
}

// withOPAQUE invites a person who accepts with a real OPAQUE registration that
// starts on one server and finishes on the other, and who then signs in the same
// way.
func (s *invitationStory) withOPAQUE(startOn, finishOn instance) {
	s.t.Helper()
	o := &opaqueUser{t: s.t, c: s.c}
	email, password := s.address(), randomHex(s.t, 16)
	id, token := s.inviteByHand("OPAQUE: invite", startOn, email)
	var u invitedUser
	finish := s.creds("token", token)
	o.register(s.ctx, "OPAQUE: accept", startOn, finishOn, opaqueAcceptPath, "", s.creds("token", token), finish, password, http.StatusCreated, &u)
	s.joined("OPAQUE: accept", u, email, false)
	// register has put the registration_id and the record into finish.
	s.refused("OPAQUE: the same finish again", startOn, opaqueAcceptPath+"/finish", finish, http.StatusBadRequest, "invalid_verification_token")
	s.usedUp("OPAQUE", id, token, u, startOn, finishOn)

	l := o.start(s.ctx, "OPAQUE: sign in", startOn, s.creds("email", email), password)
	var tokens tokenPair
	s.c.want(s.ctx, "OPAQUE: finish the sign-in", finishOn, "POST", "/api/v1/auth/opaque/login/finish", "",
		s.creds("login_id", l.ID, "ke3", l.KE3), http.StatusOK, &tokens)
	s.carries("OPAQUE: sign in", tokens.Access)
	s.refused("OPAQUE: sign in with the password route", startOn, "/api/v1/auth/login", s.creds("email", email, "password", password),
		http.StatusUnauthorized, "invalid_credentials")
}

// newInvitationClient has time for Argon2id under the race detector.
func newInvitationClient(t *testing.T) (context.Context, *apiClient) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	c := &apiClient{t: t, http: &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	t.Cleanup(func() { c.http.CloseIdleConnections(); cancel() })
	return ctx, c
}

// TestInvitationEndToEnd follows an invitation through a real server on SQLite:
// sign-up is closed, an administrator invites, Chabi mails the link, and the
// person accepts and signs in with the rights of the invitation.
func TestInvitationEndToEnd(t *testing.T) {
	const page = "https://app.e2e.test/invite#token="
	p := startProcess(t, map[string]string{"CHABI_INVITATION_URL": page + "{token}"})
	ctx, c := newInvitationClient(t)
	S := instance{"the server", p}
	s := newInvitationStory(ctx, t, c, S, p.AdminKey)
	s.closeSignUp(S)

	email, password := s.address(), randomHex(t, 16)
	p.hide(password)
	id, shown := s.invite("invite", S, email, nil)
	if shown != "" {
		t.Fatal("the answer has a token although Chabi mailed it")
	}
	token := waitForToken(ctx, t, p, "chi_")
	if !strings.Contains(p.logs.String(), page+token) {
		t.Error("the mail does not have the link of CHABI_INVITATION_URL")
	}
	s.inspect("inspect", S, token, email)
	var u invitedUser
	c.want(ctx, "accept", S, "POST", acceptPath, "", s.creds("token", token, "password", password), http.StatusCreated, &u)
	s.joined("accept", u, email, true) // the token left Chabi only by mail
	s.usedUp("after the acceptance", id, token, u, S)
	s.signIn("sign in", S, email, password)
	s.refused("sign up with sign-up still closed", S, "/api/v1/auth/register", s.creds("email", s.address(), "password", password),
		http.StatusForbidden, "sign_up_closed")
}

// TestInvitationOPAQUEEndToEnd accepts an invitation with the real OPAQUE
// protocol on one server.
func TestInvitationOPAQUEEndToEnd(t *testing.T) {
	p := startProcess(t, map[string]string{"CHABI_OPAQUE_KEY": opaqueKey(t)})
	ctx, c := newInvitationClient(t)
	S := instance{"the server", p}
	s := newInvitationStory(ctx, t, c, S, p.AdminKey)
	s.closeSignUp(S)
	s.withOPAQUE(S, S)
}

// TestInvitationsAcrossInstances runs two servers on one SQLite database, so that
// the checks also run where there is no database server.
func TestInvitationsAcrossInstances(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{
		"CHABI_DB_DSN":     "file:" + filepath.Join(dir, "chabi.db"),
		"CHABI_KEYS_DIR":   filepath.Join(dir, "keys"),
		"CHABI_ISSUER":     sharedIssuer,
		"CHABI_ADMIN_KEY":  randomHex(t, 24),
		"CHABI_OPAQUE_KEY": opaqueKey(t),
	}
	a := startProcess(t, env) // A migrates the database and creates the keys first
	b := startProcess(t, env)
	checkInstancesShareInvitations(t, a, b, env["CHABI_ADMIN_KEY"])
}

// checkInstancesShareInvitations closes sign-up on A, which B must follow at once,
// and has an invitation made on A accepted on B, where it then works on neither.
// The same follows with OPAQUE. The servers must share a database, issuer, admin
// key and CHABI_OPAQUE_KEY.
func checkInstancesShareInvitations(t *testing.T, pa, pb *process, adminKey string) {
	t.Helper()
	ctx, c := newInvitationClient(t)
	A, B := instance{"A", pa}, instance{"B", pb}
	s := newInvitationStory(ctx, t, c, A, adminKey)
	s.closeSignUp(A, B)

	email, password := s.address(), randomHex(t, 16)
	pa.hide(password)
	pb.hide(password)
	id, token := s.inviteByHand("invite on A", A, email)
	s.inspect("inspect on B", B, token, email)
	var u invitedUser
	c.want(ctx, "accept on B", B, "POST", acceptPath, "", s.creds("token", token, "password", password), http.StatusCreated, &u)
	s.joined("accept on B", u, email, false) // the administrator had the token
	s.usedUp("after the acceptance on B", id, token, u, A, B)
	s.signIn("sign in on A", A, email, password)

	s.withOPAQUE(A, B)
}
