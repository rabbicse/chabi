package grpcapi_test

import (
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

const staleTag = `"0000000000000000000000000000000000000000000000000000000000000000"`

func isTag(t *testing.T, what, s string) string {
	t.Helper()
	if len(s) < 4 || s[0] != '"' || s[len(s)-1] != '"' {
		t.Fatalf("%s = %q, want a strong entity tag", what, s)
	}
	return s
}

func TestGRPCETags(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	uid, tokens := h.user(client, "ada@acme.test")
	access := tokens.GetAccessToken()

	tn := must(h.tenants.GetTenant(h.root(), &chabipb.GetTenantRequest{TenantId: tid}))(t).GetTenant()
	tt := isTag(t, "tenant.etag", tn.GetEtag())
	if l := must(h.tenants.ListTenants(h.root(), &chabipb.ListTenantsRequest{}))(t); l.GetTenants()[0].GetEtag() != tt {
		t.Fatalf("tenant list etag differs: %v", l)
	}
	u := must(h.users.GetUser(h.root(), &chabipb.GetUserRequest{TenantId: tid, Id: uid}))(t).GetUser()
	ut := isTag(t, "user.etag", u.GetEtag())
	if l := must(h.users.ListUsers(h.root(), &chabipb.ListUsersRequest{TenantId: tid}))(t); l.GetUsers()[0].GetEtag() != ut {
		t.Fatalf("user list etag differs")
	}
	rl := must(h.roles.ListRoles(h.root(), &chabipb.ListRolesRequest{TenantId: tid}))(t).GetRoles()
	rt := isTag(t, "role.etag", rl[0].GetEtag())
	if g := must(h.roles.GetRole(h.root(), &chabipb.GetRoleRequest{TenantId: tid, Id: rl[0].GetId()}))(t).GetRole(); g.GetEtag() != rt {
		t.Fatalf("role etag differs between list and read")
	}
	as := must(h.apps.ListApplications(h.root(), &chabipb.ListApplicationsRequest{TenantId: tid}))(t).GetApplications()
	at := isTag(t, "application.etag", as[0].GetEtag())
	if g := must(h.apps.GetApplication(h.root(), &chabipb.GetApplicationRequest{TenantId: tid, Id: as[0].GetId()}))(t).GetApplication(); g.GetEtag() != at {
		t.Fatalf("application etag differs between list and read")
	}

	name := "Acme 2"
	if upd := must(h.tenants.UpdateTenant(h.root(), &chabipb.UpdateTenantRequest{TenantId: tid, Name: &name}))(t).GetTenant(); upd.GetEtag() == tt {
		t.Fatal("tenant etag did not change with the tenant")
	}

	// me carries the profile tag, which covers roles and permissions.
	me1 := must(h.account.GetMe(h.bearer(access), &chabipb.GetMeRequest{}))(t)
	pt := isTag(t, "me.etag", me1.GetEtag())
	if pt == me1.GetUser().GetEtag() {
		t.Fatal("profile etag equals the user etag; it must cover roles and permissions")
	}
	h.makeAdmin(tid, uid)
	if me2 := must(h.account.GetMe(h.bearer(access), &chabipb.GetMeRequest{}))(t); me2.GetEtag() == pt {
		t.Fatal("profile etag did not change when a role was assigned")
	}
}

func TestGRPCIfMatch(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	uid, tokens := h.user(client, "ada@acme.test")
	access := h.bearer(tokens.GetAccessToken())

	// tenant
	tag := must(h.tenants.GetTenant(h.root(), &chabipb.GetTenantRequest{TenantId: tid}))(t).GetTenant().GetEtag()
	x := "x"
	_, err := h.tenants.UpdateTenant(h.root(), &chabipb.UpdateTenantRequest{TenantId: tid, Name: &x, IfMatch: proto.String(staleTag)})
	expect(t, err, codes.FailedPrecondition, "precondition_failed")
	got := must(h.tenants.UpdateTenant(h.root(), &chabipb.UpdateTenantRequest{TenantId: tid, Name: &x, IfMatch: &tag}))(t).GetTenant()
	if got.GetEtag() == tag {
		t.Fatal("tag unchanged by update")
	}
	_, err = h.tenants.UpdateTenant(h.root(), &chabipb.UpdateTenantRequest{TenantId: tid, Name: &x, IfMatch: &tag})
	expect(t, err, codes.FailedPrecondition, "precondition_failed")
	must(h.tenants.UpdateTenant(h.root(), &chabipb.UpdateTenantRequest{TenantId: tid, Name: &x, IfMatch: proto.String("*")}))(t)
	_, err = h.tenants.UpdateTenant(h.root(), &chabipb.UpdateTenantRequest{TenantId: tid, Name: &x, IfMatch: proto.String("garbage")})
	if md := expect(t, err, codes.InvalidArgument, "validation_failed"); md["if_match"] == "" {
		t.Fatalf("no if_match detail: %v", md)
	}

	// user
	ut := must(h.users.GetUser(h.root(), &chabipb.GetUserRequest{TenantId: tid, Id: uid}))(t).GetUser().GetEtag()
	n := "n"
	_, err = h.users.UpdateUser(h.root(), &chabipb.UpdateUserRequest{TenantId: tid, Id: uid, Name: &n, IfMatch: proto.String(staleTag)})
	expect(t, err, codes.FailedPrecondition, "precondition_failed")
	must(h.users.UpdateUser(h.root(), &chabipb.UpdateUserRequest{TenantId: tid, Id: uid, Name: &n, IfMatch: &ut}))(t)

	// role and role permissions
	r := must(h.roles.CreateRole(h.root(), &chabipb.CreateRoleRequest{TenantId: tid, Name: "ops"}))(t).GetRole()
	rt := isTag(t, "created role etag", r.GetEtag())
	d := "d"
	_, err = h.roles.UpdateRole(h.root(), &chabipb.UpdateRoleRequest{TenantId: tid, Id: r.GetId(), Description: &d, IfMatch: proto.String(staleTag)})
	expect(t, err, codes.FailedPrecondition, "precondition_failed")
	_, err = h.roles.SetRolePermissions(h.root(), &chabipb.SetRolePermissionsRequest{TenantId: tid, Id: r.GetId(), IfMatch: proto.String(staleTag)})
	expect(t, err, codes.FailedPrecondition, "precondition_failed")
	must(h.roles.SetRolePermissions(h.root(), &chabipb.SetRolePermissionsRequest{TenantId: tid, Id: r.GetId(), IfMatch: &rt}))(t)

	// group
	g := must(h.groups.CreateGroup(h.root(), &chabipb.CreateGroupRequest{TenantId: tid, Name: "ops"}))(t).GetGroup()
	gt := isTag(t, "created group etag", g.GetEtag())
	_, err = h.groups.UpdateGroup(h.root(), &chabipb.UpdateGroupRequest{TenantId: tid, Id: g.GetId(), Description: &d, IfMatch: proto.String(staleTag)})
	expect(t, err, codes.FailedPrecondition, "precondition_failed")
	_, err = h.groups.UpdateGroup(h.root(), &chabipb.UpdateGroupRequest{TenantId: tid, Id: g.GetId(), Description: &d, IfMatch: proto.String("")})
	if md := expect(t, err, codes.InvalidArgument, "validation_failed"); md["if_match"] == "" {
		t.Fatalf("no if_match detail: %v", md)
	}
	if now := must(h.groups.UpdateGroup(h.root(), &chabipb.UpdateGroupRequest{TenantId: tid, Id: g.GetId(), Description: &d, IfMatch: &gt}))(t).GetGroup(); now.GetEtag() == gt || now.GetDescription() != d {
		t.Fatalf("updated group: %v", now)
	}
	_, err = h.groups.UpdateGroup(h.root(), &chabipb.UpdateGroupRequest{TenantId: tid, Id: g.GetId(), Description: &d, IfMatch: &gt})
	expect(t, err, codes.FailedPrecondition, "precondition_failed")

	// application
	a := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: "x"}))(t).GetApplication()
	_, err = h.apps.UpdateApplication(h.root(), &chabipb.UpdateApplicationRequest{TenantId: tid, Id: a.GetId(), Name: &x, IfMatch: proto.String(staleTag)})
	expect(t, err, codes.FailedPrecondition, "precondition_failed")
	must(h.apps.UpdateApplication(h.root(), &chabipb.UpdateApplicationRequest{TenantId: tid, Id: a.GetId(), Name: &x, IfMatch: &a.Etag}))(t)

	// UpdateMe compares against the profile tag.
	pt := must(h.account.GetMe(access, &chabipb.GetMeRequest{}))(t).GetEtag()
	z := "Z"
	_, err = h.account.UpdateMe(access, &chabipb.UpdateMeRequest{Name: &z, IfMatch: proto.String(staleTag)})
	expect(t, err, codes.FailedPrecondition, "precondition_failed")
	// the plain user tag is not the profile tag
	_, err = h.account.UpdateMe(access, &chabipb.UpdateMeRequest{Name: &z, IfMatch: &ut})
	expect(t, err, codes.FailedPrecondition, "precondition_failed")
	up := must(h.account.UpdateMe(access, &chabipb.UpdateMeRequest{Name: &z, IfMatch: &pt}))(t)
	if now := must(h.account.GetMe(access, &chabipb.GetMeRequest{}))(t).GetEtag(); up.GetEtag() != now || now == pt {
		t.Fatalf("UpdateMe etag %q is not the new profile tag %q", up.GetEtag(), now)
	}
}

func TestGRPCIdentityProviderConditions(t *testing.T) {
	h := newSocialHarness(t, true, nil)
	set := func(m, n *string) (*chabipb.IdentityProvider, error) {
		id, sec, on := "id", "s", true
		r, err := h.idp.SetIdentityProvider(h.root(), &chabipb.SetIdentityProviderRequest{TenantId: h.tenantID, Provider: "github",
			ClientId: &id, ClientSecret: &sec, Enabled: &on, IfMatch: m, IfNoneMatch: n})
		return r.GetIdentityProvider(), err
	}
	_, err := set(proto.String(staleTag), nil)
	expect(t, err, codes.FailedPrecondition, "precondition_failed")
	first := must(set(nil, proto.String("*")))(t)
	_, err = set(nil, proto.String("*"))
	expect(t, err, codes.FailedPrecondition, "precondition_failed")
	tag := isTag(t, "idp etag", first.GetEtag())
	l := must(h.idp.ListIdentityProviders(h.root(), &chabipb.ListIdentityProvidersRequest{TenantId: h.tenantID}))(t)
	found := false
	for _, p := range l.GetIdentityProviders() {
		if p.GetProvider() == "github" {
			found = true
			if p.GetEtag() != tag {
				t.Fatalf("listed etag %q differs from %q", p.GetEtag(), tag)
			}
		}
	}
	if !found {
		t.Fatal("provider not listed")
	}
	_, err = set(proto.String(staleTag), nil)
	expect(t, err, codes.FailedPrecondition, "precondition_failed")
	must(set(&tag, nil))(t)
}

func TestGRPCIdempotencyKey(t *testing.T) {
	h := newHarness(t, nil)
	tid, _ := h.tenant("acme")
	key := func(k string) *string { return &k }

	create := func(name, k string) (*chabipb.CreateApplicationResponse, error) {
		return h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: name, IdempotencyKey: key(k)})
	}
	first := must(create("idem", "key-1"))(t)
	if first.GetReplayed() || first.GetClientSecret() == "" {
		t.Fatalf("first: %v", first)
	}
	again := must(create("idem", "key-1"))(t)
	if !again.GetReplayed() || again.GetClientSecret() != "" || again.GetApplication().GetId() != first.GetApplication().GetId() {
		t.Fatalf("replay: %v", again)
	}
	_, err := create("other", "key-1")
	expect(t, err, codes.InvalidArgument, "idempotency_key_reused")
	// without a key nothing is replayed
	_, err = h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: "idem"})
	expect(t, err, codes.AlreadyExists, "name_taken")

	// the other creates
	t1 := &chabipb.CreateTenantRequest{Slug: "idem", Name: "I", IdempotencyKey: key("k-t")}
	a, b := must(h.tenants.CreateTenant(h.root(), t1))(t), must(h.tenants.CreateTenant(h.root(), t1))(t)
	if a.GetReplayed() || !b.GetReplayed() || a.GetTenant().GetId() != b.GetTenant().GetId() {
		t.Fatalf("tenant: %v %v", a, b)
	}
	u1 := &chabipb.CreateUserRequest{TenantId: tid, Email: "i@x.test", Password: password, IdempotencyKey: key("k-u")}
	ua, ub := must(h.users.CreateUser(h.root(), u1))(t), must(h.users.CreateUser(h.root(), u1))(t)
	if ua.GetReplayed() || !ub.GetReplayed() || ua.GetUser().GetId() != ub.GetUser().GetId() {
		t.Fatalf("user: %v %v", ua, ub)
	}
	p1 := &chabipb.CreatePermissionRequest{TenantId: tid, Name: "p:read", IdempotencyKey: key("k-p")}
	pa, pb := must(h.roles.CreatePermission(h.root(), p1))(t), must(h.roles.CreatePermission(h.root(), p1))(t)
	if pa.GetReplayed() || !pb.GetReplayed() || pa.GetPermission().GetId() != pb.GetPermission().GetId() {
		t.Fatalf("permission: %v %v", pa, pb)
	}
	r1 := &chabipb.CreateRoleRequest{TenantId: tid, Name: "idem", IdempotencyKey: key("k-r")}
	ra, rb := must(h.roles.CreateRole(h.root(), r1))(t), must(h.roles.CreateRole(h.root(), r1))(t)
	if ra.GetReplayed() || !rb.GetReplayed() || ra.GetRole().GetId() != rb.GetRole().GetId() {
		t.Fatalf("role: %v %v", ra, rb)
	}
}

func TestGRPCEmptyPreconditionFields(t *testing.T) {
	h := newSocialHarness(t, true, nil)
	tid := h.tenantID
	for _, v := range []string{"", "  "} {
		v := v
		_, err := h.tenants.UpdateTenant(h.root(), &chabipb.UpdateTenantRequest{TenantId: tid, IfMatch: &v})
		if md := expect(t, err, codes.InvalidArgument, "validation_failed"); md["if_match"] == "" {
			t.Fatalf("if_match %q: %v", v, md)
		}
	}
	e := ""
	_, err := h.idp.SetIdentityProvider(h.root(), &chabipb.SetIdentityProviderRequest{TenantId: tid, Provider: "github", IfNoneMatch: &e})
	if md := expect(t, err, codes.InvalidArgument, "validation_failed"); md["if_none_match"] == "" {
		t.Fatalf("if_none_match: %v", md)
	}
	_, err = h.roles.CreateRole(h.root(), &chabipb.CreateRoleRequest{TenantId: tid, Name: "r", IdempotencyKey: &e})
	if md := expect(t, err, codes.InvalidArgument, "validation_failed"); md["idempotency_key"] == "" {
		t.Fatalf("idempotency_key: %v", md)
	}
	// unset is absent
	must(h.tenants.UpdateTenant(h.root(), &chabipb.UpdateTenantRequest{TenantId: tid}))(t)
}
