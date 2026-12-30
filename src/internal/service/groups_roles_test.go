package service_test

import (
	"encoding/base64"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

// groupWith makes a group that has the roles.
func (w *world) groupWith(name string, roles ...*domain.Role) *domain.Group {
	w.t.Helper()
	g := w.group(w.tenant.ID, name)
	for _, r := range roles {
		must(w.t, w.Svc.AssignGroupRole(ctx, g.TenantID, g.ID, r.ID, meta))
	}
	return g
}

func (w *world) join(u *domain.User, groups ...*domain.Group) {
	w.t.Helper()
	for _, g := range groups {
		must(w.t, w.Svc.AddGroupMember(ctx, g.TenantID, g.ID, u.ID, meta))
	}
}

func (w *world) leave(u *domain.User, g *domain.Group) {
	w.t.Helper()
	must(w.t, w.Svc.RemoveGroupMember(ctx, g.TenantID, g.ID, u.ID, meta))
}

// wantGrants compares what one answer says a user may do with exactly these.
func wantGrants(t *testing.T, what string, roles, perms, wantRoles, wantPerms []string) {
	t.Helper()
	if !slices.Equal(roles, wantRoles) || !slices.Equal(perms, wantPerms) {
		t.Errorf("%s: roles %v, permissions %v; want %v, %v", what, roles, perms, wantRoles, wantPerms)
	}
}

// wantTokenGrants checks the claims of an access token.
func (w *world) wantTokenGrants(what string, tok *service.Tokens, roles, perms []string) {
	w.t.Helper()
	c := w.claims(tok.AccessToken)
	wantGrants(w.t, what, c.Roles, c.Permissions, roles, perms)
}

// wantLiveGrants checks what is read now for the holder of an access token,
// whatever the token itself says: introspection, Chabi's API and the profile.
func (w *world) wantLiveGrants(tok *service.Tokens, roles, perms []string) {
	w.t.Helper()
	in := w.introspect(w.app, tok.AccessToken)
	if !in.Active {
		w.t.Fatal("introspection: not active")
	}
	wantGrants(w.t, "introspection", in.Roles, in.Permissions, roles, perms)
	p := w.principal(tok)
	wantGrants(w.t, "principal", p.Roles, p.Permissions, roles, perms)
	me, err := w.Svc.GetProfile(ctx, p)
	must(w.t, err)
	wantGrants(w.t, "profile", me.Roles, me.Permissions, roles, perms)
}

func TestGroupRolesAreInTheToken(t *testing.T) {
	w := newWorld(t, nil)
	w.allowRedirects(w.app)
	u := w.register("ada@example.com")
	reader := w.role(w.tenant.ID, "reader", "notes:read")
	writer := w.role(w.tenant.ID, "writer", "notes:read", "notes:write")
	own := w.role(w.tenant.ID, "own", "notes:own")
	// writer comes from two groups and directly.
	w.join(u, w.groupWith("staff", reader, writer), w.groupWith("editors", writer))
	must(t, w.Svc.AssignRole(ctx, u.TenantID, u.ID, writer.ID, meta))
	must(t, w.Svc.AssignRole(ctx, u.TenantID, u.ID, own.ID, meta))
	roles, perms := []string{"own", "reader", "writer"}, []string{"notes:own", "notes:read", "notes:write"}

	tok := w.login(u.Email)
	w.wantTokenGrants("sign-in", tok, roles, perms)
	w.wantLiveGrants(tok, roles, perms)

	next, err := w.Svc.Refresh(ctx, w.app, tok.RefreshToken, meta)
	must(t, err)
	w.wantTokenGrants("refresh", next, roles, perms)

	code, verifier := w.authCode(w.app, u.Email)
	exchanged, _, err := w.Svc.ExchangeCode(ctx, w.app, code, oauthCallback, verifier, meta)
	must(t, err)
	w.wantTokenGrants("code exchange", exchanged, roles, perms)
}

// Every way to end a group's grant ends it for the next token, and at once for
// a token that is already out. A role that the user also has directly stays.
func TestRemovedMemberLosesTheGroupRoles(t *testing.T) {
	for name, end := range map[string]func(*world, *domain.User, *domain.Group, []*domain.Role){
		"member removed": func(w *world, u *domain.User, g *domain.Group, _ []*domain.Role) { w.leave(u, g) },
		"role unassigned": func(w *world, _ *domain.User, g *domain.Group, roles []*domain.Role) {
			for _, r := range roles {
				must(w.t, w.Svc.UnassignGroupRole(ctx, g.TenantID, g.ID, r.ID, meta))
			}
		},
		"group deleted": func(w *world, _ *domain.User, g *domain.Group, _ []*domain.Role) {
			must(w.t, w.Svc.DeleteGroup(ctx, g.TenantID, g.ID, meta))
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, nil)
			u := w.register("ada@example.com")
			both := w.role(w.tenant.ID, "both", "notes:read")
			lent := w.role(w.tenant.ID, "lent", "notes:write")
			g := w.groupWith("staff", both, lent)
			w.join(u, g)
			must(t, w.Svc.AssignRole(ctx, u.TenantID, u.ID, both.ID, meta))
			tok := w.login(u.Email)
			w.wantTokenGrants("before", tok, []string{"both", "lent"}, []string{"notes:read", "notes:write"})

			end(w, u, g, []*domain.Role{both, lent})
			w.wantLiveGrants(tok, []string{"both"}, []string{"notes:read"})
			next, err := w.Svc.Refresh(ctx, w.app, tok.RefreshToken, meta)
			must(t, err)
			w.wantTokenGrants("refresh", next, []string{"both"}, []string{"notes:read"})
		})
	}
}

func TestAdministratorThroughAGroup(t *testing.T) {
	w := newWorld(t, nil)
	other, _, _ := w.newTenant("globex")
	u := w.register("ada@example.com")
	g := w.groupWith("staff", w.role(w.tenant.ID, "boss", domain.PermissionAdmin))
	tok := w.login(u.Email)
	if w.principal(tok).CanManage(w.tenant.ID) {
		t.Fatal("an administrator before joining the group")
	}
	w.join(u, g)
	if p := w.principal(tok); !p.CanManage(w.tenant.ID) || p.CanManage(other.ID) {
		t.Fatalf("own tenant %v, another %v; want true, false", p.CanManage(w.tenant.ID), p.CanManage(other.ID))
	}
	w.leave(u, g)
	if w.principal(tok).CanManage(w.tenant.ID) {
		t.Fatal("still an administrator after leaving the group")
	}
}

// The MFA rule "admins" follows the user's roles as they are now, wherever
// they come from: a session opened with a password only stops at its next
// check once its user is an administrator through a group.
func TestAdminThroughAGroupIsCoveredByTheMFARule(t *testing.T) {
	for name, joinsLast := range map[string]bool{"user joins the group": true, "group gets the role": false} {
		t.Run(name, func(t *testing.T) {
			w, _ := newPolicyWorld(t)
			u := w.register("ada@example.com")
			boss := w.role(w.tenant.ID, "boss", domain.PermissionAdmin)
			g := w.group(w.tenant.ID, "staff")
			w.setPolicy(w.tenant.ID, mfaRule("admins"))
			s := w.openOld(u.Email)
			if joinsLast {
				must(t, w.Svc.AssignGroupRole(ctx, g.TenantID, g.ID, boss.ID, meta))
			} else {
				w.join(u, g)
			}
			w.wantLive(s, true)
			w.wantRefresh(s, true)

			if joinsLast {
				w.join(u, g)
			} else {
				must(t, w.Svc.AssignGroupRole(ctx, g.TenantID, g.ID, boss.ID, meta))
			}
			w.wantChecks(s, false)
			w.enrollment(u) // the next sign-in must set a second step up
			w.wantNotRevoked(s)

			// The refused refresh did not spend the token.
			w.leave(u, g)
			w.wantLive(s, true)
			w.wantRefresh(s, true)
		})
	}

	t.Run("cannot turn MFA off", func(t *testing.T) {
		w := newRuleMFAWorld(t, "admins", false)
		g := w.groupWith("staff", w.role(w.tenant.ID, "boss", domain.PermissionAdmin))
		w.join(w.user, g)
		wantErr(t, w.Svc.DisableMFA(ctx, w.p, password, w.code(), meta), domain.ErrMFARequiredByPolicy)
		if w.mfaRecordOf(w.user) == nil {
			t.Fatal("MFA was turned off")
		}
		w.leave(w.user, g)
		must(t, w.Svc.DisableMFA(ctx, w.p, password, w.code(), meta))
	})
}

func TestOversizeTokenThroughAGroupLoginOpensNothing(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	tok := w.login(u.Email)
	sessions, devices, signIns := w.sessionsOf(u.ID), w.deviceCount(u), w.events("user.login.succeeded")
	g := w.groupWith("staff", w.hugeRole())
	w.join(u, g)

	got, _, err := w.Svc.Login(ctx, w.app, u.Email, password, meta)
	wantErr(t, err, domain.ErrTokenTooLarge)
	req, _ := authRequest(w.codeApp())
	_, err = w.Svc.AuthorizeWithPassword(ctx, req, u.Email, password, "", meta)
	wantErr(t, err, domain.ErrTokenTooLarge)
	if got != nil || w.sessionsOf(u.ID) != sessions || w.deviceCount(u) != devices || w.events("user.login.succeeded") != signIns {
		t.Fatalf("tokens %v, %d sessions, %d devices, %d sign-ins", got != nil, w.sessionsOf(u.ID), w.deviceCount(u), w.events("user.login.succeeded"))
	}

	for range 2 {
		_, err = w.Svc.Refresh(ctx, w.app, tok.RefreshToken, meta)
		wantErr(t, err, domain.ErrTokenTooLarge)
	}
	if w.events("token.reuse_detected") != 0 {
		t.Fatal("the refused refresh spent the token")
	}
	w.leave(u, g)
	next, err := w.Svc.Refresh(ctx, w.app, tok.RefreshToken, meta)
	must(t, err)
	w.claims(next.AccessToken)
}

func TestGroupNamesAreInNoToken(t *testing.T) {
	const marker = "marker-group"
	w := newWorld(t, nil)
	w.allowRedirects(w.app)
	u := w.register("ada@example.com")
	g := w.groupWith(marker, w.role(w.tenant.ID, "reader", "notes:read"))
	w.join(u, g)

	code, verifier := w.authCode(w.app, u.Email)
	tok, _, err := w.Svc.ExchangeCode(ctx, w.app, code, oauthCallback, verifier, meta)
	must(t, err)
	// The group counts, so its name had every reason to be there.
	w.wantTokenGrants("access token", tok, []string{"reader"}, []string{"notes:read"})

	in, err := json.Marshal(w.introspect(w.app, tok.AccessToken))
	must(t, err)
	said := map[string]string{"introspection": string(in)}
	for name, token := range map[string]string{"access token": tok.AccessToken, "ID token": tok.IDToken} {
		parts := strings.Split(token, ".")
		if len(parts) != 3 {
			t.Fatalf("%s has %d parts", name, len(parts))
		}
		for _, part := range parts[:2] {
			raw, err := base64.RawURLEncoding.DecodeString(part)
			must(t, err)
			said[name] += string(raw)
		}
	}
	for name, text := range said {
		if !strings.Contains(text, u.ID) {
			t.Fatalf("%s was not read: %s", name, text)
		}
		if strings.Contains(text, marker) || strings.Contains(text, g.ID) {
			t.Errorf("%s names the group: %s", name, text)
		}
	}
}

func TestEffectivePermissionsNameTheirSource(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	u := w.register("ada@example.com")
	both := w.role(tid, "both", "notes:read", "notes:write")
	direct := w.role(tid, "direct", "notes:read")
	lent := w.role(tid, "lent", "notes:read")
	// Joined in the other order than that of their names.
	b := w.groupWith("b-team", both)
	a := w.groupWith("a-team", both, lent)
	w.join(u, b, a)
	must(t, w.Svc.AssignRole(ctx, tid, u.ID, both.ID, meta))
	must(t, w.Svc.AssignRole(ctx, tid, u.ID, direct.ID, meta))

	got, err := w.Svc.EffectivePermissions(ctx, tid, u.ID)
	must(t, err)
	refA, refB := domain.GroupRef{ID: a.ID, Name: "a-team"}, domain.GroupRef{ID: b.ID, Name: "b-team"}
	fromBoth := domain.RoleRef{ID: both.ID, Name: "both", Direct: true, Groups: []domain.GroupRef{refA, refB}}
	want := []domain.EffectivePermission{
		{Permission: "notes:read", Roles: []domain.RoleRef{
			fromBoth,
			{ID: direct.ID, Name: "direct", Direct: true, Groups: []domain.GroupRef{}},
			{ID: lent.ID, Name: "lent", Groups: []domain.GroupRef{refA}},
		}},
		{Permission: "notes:write", Roles: []domain.RoleRef{fromBoth}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}

	must(t, w.Svc.AssignApplicationRole(ctx, tid, w.app.ID, direct.ID, meta))
	app, err := w.Svc.ApplicationEffectivePermissions(ctx, tid, w.app.ID)
	must(t, err)
	if len(app) != 1 {
		t.Fatalf("application: %+v", app)
	}
	ref := `{"id":"` + direct.ID + `","name":"direct","direct":true,"groups":[]}`
	for what, r := range map[string]domain.RoleRef{"user": got[0].Roles[1], "application": app[0].Roles[0]} {
		raw, err := json.Marshal(r)
		must(t, err)
		if string(raw) != ref {
			t.Errorf("%s: %s, want %s", what, raw, ref)
		}
	}
}

// An ID token names no group, also when the application asks for every scope
// Chabi knows and for one called "groups", which other servers use for this.
func TestIDTokenWithEveryScopeNamesNoGroup(t *testing.T) {
	const marker = "marker-group"
	w := newWorld(t, nil)
	w.allowRedirects(w.app)
	u := w.register("ada@example.com")
	g := w.groupWith(marker, w.role(w.tenant.ID, "reader", "notes:read"))
	w.join(u, g)

	req, verifier := authRequest(w.app)
	req.Scope = "openid email profile groups"
	res, err := w.Svc.AuthorizeWithPassword(ctx, req, u.Email, password, "", meta)
	must(t, err)
	tok, _, err := w.Svc.ExchangeCode(ctx, w.app, res.Code, oauthCallback, verifier, meta)
	must(t, err)
	w.wantTokenGrants("access token", tok, []string{"reader"}, []string{"notes:read"}) // the group counts

	claims := wirePayload(t, tok.IDToken)
	if claims["sub"] != u.ID || claims["email"] != u.Email || claims["name"] != u.Name || u.Name == "" {
		t.Fatalf("the scopes had no effect: %v", claims)
	}
	raw, err := json.Marshal(claims)
	must(t, err)
	if strings.Contains(string(raw), marker) || strings.Contains(string(raw), g.ID) {
		t.Errorf("the ID token names the group: %s", raw)
	}
	if _, ok := claims["groups"]; ok {
		t.Errorf("the ID token has a groups claim: %s", raw)
	}
}
