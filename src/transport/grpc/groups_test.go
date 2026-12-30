package grpcapi_test

import (
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

func TestGroupsOverGRPC(t *testing.T) {
	h := newHarness(t, nil)
	tid, c := h.tenant("acme")
	uid, tok := h.user(c, "ada@example.com")
	me := h.bearer(tok.GetAccessToken())
	must(h.roles.CreatePermission(h.root(), &chabipb.CreatePermissionRequest{TenantId: tid, Name: "orders:read"}))(t)
	role := must(h.roles.CreateRole(h.root(), &chabipb.CreateRoleRequest{TenantId: tid, Name: "reader", Permissions: []string{"orders:read"}}))(t).GetRole()

	// Create, read, list, update.
	made := must(h.groups.CreateGroup(h.root(), &chabipb.CreateGroupRequest{TenantId: tid, Name: "sales", Description: "Sells"}))(t).GetGroup()
	gid := made.GetId()
	if gid == "" || made.GetTenantId() != tid || made.GetName() != "sales" || made.GetDescription() != "Sells" ||
		made.GetCreatedAt().AsTime().IsZero() || !proto.Equal(made.GetCreatedAt(), made.GetUpdatedAt()) {
		t.Fatalf("created group: %v", made)
	}
	tag := isTag(t, "group.etag", made.GetEtag())
	if got := must(h.groups.GetGroup(h.root(), &chabipb.GetGroupRequest{TenantId: tid, Id: gid}))(t).GetGroup(); !proto.Equal(got, made) {
		t.Fatalf("read group: %v, want %v", got, made)
	}
	if l := must(h.groups.ListGroups(h.root(), &chabipb.ListGroupsRequest{TenantId: tid}))(t); l.GetTotal() != 1 || len(l.GetGroups()) != 1 || !proto.Equal(l.GetGroups()[0], made) || l.GetNextCursor() != "" {
		t.Fatalf("groups: %v", l)
	}
	_, err := h.groups.CreateGroup(h.root(), &chabipb.CreateGroupRequest{TenantId: tid, Name: "sales"})
	expect(t, err, codes.AlreadyExists, "name_taken")
	_, err = h.groups.CreateGroup(h.root(), &chabipb.CreateGroupRequest{TenantId: tid, Name: "has spaces"})
	if md := expect(t, err, codes.InvalidArgument, "validation_failed"); md["name"] == "" {
		t.Fatalf("validation error does not name the field: %v", md)
	}
	name := "crew"
	_, err = h.groups.UpdateGroup(h.root(), &chabipb.UpdateGroupRequest{TenantId: tid, Id: gid, Name: &name, IfMatch: proto.String(staleTag)})
	expect(t, err, codes.FailedPrecondition, "precondition_failed")
	renamed := must(h.groups.UpdateGroup(h.root(), &chabipb.UpdateGroupRequest{TenantId: tid, Id: gid, Name: &name, IfMatch: &tag}))(t).GetGroup()
	if renamed.GetName() != "crew" || renamed.GetDescription() != "Sells" || renamed.GetEtag() == tag {
		t.Fatalf("renamed group: %v", renamed)
	}
	empty := ""
	if g := must(h.groups.UpdateGroup(h.root(), &chabipb.UpdateGroupRequest{TenantId: tid, Id: gid, Description: &empty}))(t).GetGroup(); g.GetName() != "crew" || g.GetDescription() != "" {
		t.Fatalf("cleared description: %v", g)
	}

	// Roles and members. Repeating either is not an error.
	for range 2 {
		must(h.groups.AssignGroupRole(h.root(), &chabipb.AssignGroupRoleRequest{TenantId: tid, GroupId: gid, RoleId: role.GetId()}))(t)
		must(h.groups.AddGroupMember(h.root(), &chabipb.AddGroupMemberRequest{TenantId: tid, GroupId: gid, UserId: uid}))(t)
	}
	if r := must(h.groups.ListGroupRoles(h.root(), &chabipb.ListGroupRolesRequest{TenantId: tid, GroupId: gid}))(t).GetRoles(); len(r) != 1 || !proto.Equal(r[0], role) {
		t.Fatalf("group roles: %v, want %v", r, role)
	}
	ada := must(h.users.GetUser(h.root(), &chabipb.GetUserRequest{TenantId: tid, Id: uid}))(t).GetUser()
	if m := must(h.groups.ListGroupMembers(h.root(), &chabipb.ListGroupMembersRequest{TenantId: tid, GroupId: gid}))(t); m.GetTotal() != 1 || len(m.GetUsers()) != 1 || !proto.Equal(m.GetUsers()[0], ada) {
		t.Fatalf("members: %v, want %v", m, ada)
	}
	if g := must(h.groups.ListUserGroups(h.root(), &chabipb.ListUserGroupsRequest{TenantId: tid, UserId: uid}))(t).GetGroups(); len(g) != 1 || g[0].GetId() != gid || g[0].GetName() != "crew" || g[0].GetEtag() == "" {
		t.Fatalf("the user's groups: %v", g)
	}

	// The role reaches the member, and the source of it is told apart: only
	// through the group, then also direct, then only direct.
	source := func(direct bool, groups ...*chabipb.GroupRef) {
		t.Helper()
		eff := must(h.users.ListEffectivePermissions(h.root(), &chabipb.ListEffectivePermissionsRequest{TenantId: tid, UserId: uid}))(t)
		want := &chabipb.ListEffectivePermissionsResponse{Permissions: []*chabipb.EffectivePermission{{Permission: "orders:read",
			Roles: []*chabipb.RoleRef{{Id: role.GetId(), Name: "reader", Direct: direct, Groups: groups}}}}}
		if !proto.Equal(eff, want) {
			t.Fatalf("effective permissions: %v, want %v", eff, want)
		}
		if p := must(h.account.GetMe(me, &chabipb.GetMeRequest{}))(t); !slices.Equal(p.GetRoles(), []string{"reader"}) || !slices.Equal(p.GetPermissions(), []string{"orders:read"}) {
			t.Fatalf("profile: %v", p)
		}
	}
	directRoles := func(want int) {
		t.Helper()
		if r := must(h.users.ListUserRoles(h.root(), &chabipb.ListUserRolesRequest{TenantId: tid, UserId: uid}))(t).GetRoles(); len(r) != want {
			t.Fatalf("direct roles: %v, want %d", r, want)
		}
	}
	crew := &chabipb.GroupRef{Id: gid, Name: "crew"}
	source(false, crew)
	directRoles(0)
	must(h.users.AssignUserRole(h.root(), &chabipb.AssignUserRoleRequest{TenantId: tid, UserId: uid, RoleId: role.GetId()}))(t)
	source(true, crew)
	directRoles(1)
	must(h.groups.RemoveGroupMember(h.root(), &chabipb.RemoveGroupMemberRequest{TenantId: tid, GroupId: gid, UserId: uid}))(t)
	source(true)
	_, err = h.groups.RemoveGroupMember(h.root(), &chabipb.RemoveGroupMemberRequest{TenantId: tid, GroupId: gid, UserId: uid})
	expect(t, err, codes.NotFound, "not_found")

	// An application has its roles directly.
	app := appID(t, h, tid, c.id)
	must(h.apps.AssignApplicationRole(h.root(), &chabipb.AssignApplicationRoleRequest{TenantId: tid, ApplicationId: app, RoleId: role.GetId()}))(t)
	if eff := must(h.apps.ListApplicationEffectivePermissions(h.root(), &chabipb.ListApplicationEffectivePermissionsRequest{TenantId: tid, ApplicationId: app}))(t).GetPermissions(); len(eff) != 1 ||
		len(eff[0].GetRoles()) != 1 || !eff[0].GetRoles()[0].GetDirect() || len(eff[0].GetRoles()[0].GetGroups()) != 0 {
		t.Fatalf("the application's effective permissions: %v", eff)
	}

	must(h.groups.UnassignGroupRole(h.root(), &chabipb.UnassignGroupRoleRequest{TenantId: tid, GroupId: gid, RoleId: role.GetId()}))(t)
	if r := must(h.groups.ListGroupRoles(h.root(), &chabipb.ListGroupRolesRequest{TenantId: tid, GroupId: gid}))(t).GetRoles(); len(r) != 0 {
		t.Fatalf("group roles after unassigning: %v", r)
	}
	_, err = h.groups.UnassignGroupRole(h.root(), &chabipb.UnassignGroupRoleRequest{TenantId: tid, GroupId: gid, RoleId: role.GetId()})
	expect(t, err, codes.NotFound, "not_found")

	must(h.groups.DeleteGroup(h.root(), &chabipb.DeleteGroupRequest{TenantId: tid, Id: gid}))(t)
	_, err = h.groups.GetGroup(h.root(), &chabipb.GetGroupRequest{TenantId: tid, Id: gid})
	expect(t, err, codes.NotFound, "not_found")
	_, err = h.groups.DeleteGroup(h.root(), &chabipb.DeleteGroupRequest{TenantId: tid, Id: gid})
	expect(t, err, codes.NotFound, "not_found")

	// The caller is in the audit trail.
	events := must(h.audit.ListAuditEvents(h.root(), &chabipb.ListAuditEventsRequest{TenantId: tid, Type: "group.role.assigned"}))(t).GetEvents()
	if len(events) != 2 || events[0].GetTargetId() != gid || events[0].GetActorType() != "root" || events[0].GetRequestId() == "" || events[0].GetMetadata()["role_id"] != role.GetId() {
		t.Fatalf("audit events: %v", events)
	}
}

// Each limit is ALREADY_EXISTS with its own reason.
func TestGroupLimitsOverGRPC(t *testing.T) {
	h := newHarness(t, nil)
	tid, c := h.tenant("acme")
	uid, _ := h.user(c, "ada@example.com")
	group := func(i int) (string, error) {
		r, err := h.groups.CreateGroup(h.root(), &chabipb.CreateGroupRequest{TenantId: tid, Name: fmt.Sprintf("g%d", i)})
		return r.GetGroup().GetId(), err
	}
	var ids []string
	for i := range domain.MaxGroupsPerTenant {
		ids = append(ids, must(group(i))(t))
	}
	_, err := group(domain.MaxGroupsPerTenant)
	expect(t, err, codes.AlreadyExists, "group_limit_reached")

	join := func(id string) error {
		_, err := h.groups.AddGroupMember(h.root(), &chabipb.AddGroupMemberRequest{TenantId: tid, GroupId: id, UserId: uid})
		return err
	}
	for _, id := range ids[:domain.MaxGroupsPerUser] {
		if err := join(id); err != nil {
			t.Fatal(err)
		}
	}
	expect(t, join(ids[domain.MaxGroupsPerUser]), codes.AlreadyExists, "user_group_limit_reached")

	assign := func(i int) error {
		role := must(h.roles.CreateRole(h.root(), &chabipb.CreateRoleRequest{TenantId: tid, Name: fmt.Sprintf("r%d", i)}))(t).GetRole()
		_, err := h.groups.AssignGroupRole(h.root(), &chabipb.AssignGroupRoleRequest{TenantId: tid, GroupId: ids[0], RoleId: role.GetId()})
		return err
	}
	for i := range domain.MaxRolesPerGroup {
		if err := assign(i); err != nil {
			t.Fatal(err)
		}
	}
	expect(t, assign(domain.MaxRolesPerGroup), codes.AlreadyExists, "group_role_limit_reached")
}

// A tenant administrator manages the tenant's groups, and every change is
// recorded with that administrator's ID and address.
func TestGroupWritesNameTheTenantAdministrator(t *testing.T) {
	h := newHarness(t, nil)
	tid, c := h.tenant("acme")
	adminID, tok := h.user(c, "admin@example.com")
	h.makeAdmin(tid, adminID)
	admin := h.bearer(tok.GetAccessToken())
	bob, bobTok := h.user(c, "bob@example.com")
	adminRole := h.adminRole(tid)

	gid := must(h.groups.CreateGroup(admin, &chabipb.CreateGroupRequest{TenantId: tid, Name: "staff"}))(t).GetGroup().GetId()
	desc := "Runs the place"
	must(h.groups.UpdateGroup(admin, &chabipb.UpdateGroupRequest{TenantId: tid, Id: gid, Description: &desc}))(t)
	must(h.groups.AssignGroupRole(admin, &chabipb.AssignGroupRoleRequest{TenantId: tid, GroupId: gid, RoleId: adminRole}))(t)
	must(h.groups.AddGroupMember(admin, &chabipb.AddGroupMemberRequest{TenantId: tid, GroupId: gid, UserId: bob}))(t)
	// The grant is real: bob is an administrator now.
	must(h.groups.ListGroups(h.bearer(bobTok.GetAccessToken()), &chabipb.ListGroupsRequest{TenantId: tid}))(t)
	must(h.groups.RemoveGroupMember(admin, &chabipb.RemoveGroupMemberRequest{TenantId: tid, GroupId: gid, UserId: bob}))(t)
	must(h.groups.UnassignGroupRole(admin, &chabipb.UnassignGroupRoleRequest{TenantId: tid, GroupId: gid, RoleId: adminRole}))(t)
	must(h.groups.DeleteGroup(admin, &chabipb.DeleteGroupRequest{TenantId: tid, Id: gid}))(t)

	for typ, metadata := range map[string]map[string]string{
		"group.created":         {"name": "staff"},
		"group.updated":         {"name": "staff"},
		"group.role.assigned":   {"role_id": adminRole, "member_count": "0", "grants_admin": "true"},
		"group.member.added":    {"user_id": bob, "grants_admin": "true"},
		"group.member.removed":  {"user_id": bob},
		"group.role.unassigned": {"role_id": adminRole},
		"group.deleted":         {"name": "staff"},
	} {
		t.Run(typ, func(t *testing.T) {
			events := must(h.audit.ListAuditEvents(h.root(), &chabipb.ListAuditEventsRequest{TenantId: tid, Type: typ}))(t).GetEvents()
			if len(events) != 1 {
				t.Fatalf("%d events, want 1: %v", len(events), events)
			}
			// The peer address of the in-memory test connection is "bufconn".
			e := events[0]
			if e.GetActorType() != "user" || e.GetActorId() != adminID || e.GetIp() != "bufconn" || e.GetTargetId() != gid || !maps.Equal(e.GetMetadata(), metadata) {
				t.Fatalf("event: %v, want actor user %s, target %s, metadata %v", e, adminID, gid, metadata)
			}
		})
	}
}

func TestUpdateGroupFields(t *testing.T) {
	h := newHarness(t, nil)
	tid, _ := h.tenant("acme")
	made := must(h.groups.CreateGroup(h.root(), &chabipb.CreateGroupRequest{TenantId: tid, Name: "crew", Description: "Sails"}))(t).GetGroup()

	// A name that is set but empty is refused, not read as unset.
	empty := ""
	_, err := h.groups.UpdateGroup(h.root(), &chabipb.UpdateGroupRequest{TenantId: tid, Id: made.GetId(), Name: &empty})
	if md := expect(t, err, codes.InvalidArgument, "validation_failed"); md["name"] == "" {
		t.Fatalf("validation error does not name the field: %v", md)
	}
	if got := must(h.groups.GetGroup(h.root(), &chabipb.GetGroupRequest{TenantId: tid, Id: made.GetId()}))(t).GetGroup(); !proto.Equal(got, made) {
		t.Fatalf("a refused update changed %v to %v", made, got)
	}

	// An update moves updated_at only.
	h.env.Clock.Advance(time.Minute)
	name := "crew-2"
	upd := must(h.groups.UpdateGroup(h.root(), &chabipb.UpdateGroupRequest{TenantId: tid, Id: made.GetId(), Name: &name}))(t).GetGroup()
	if !proto.Equal(upd.GetCreatedAt(), made.GetCreatedAt()) || upd.GetUpdatedAt().AsTime().Sub(made.GetUpdatedAt().AsTime()) != time.Minute {
		t.Fatalf("created_at %v and updated_at %v; before the update %v and %v",
			upd.GetCreatedAt().AsTime(), upd.GetUpdatedAt().AsTime(), made.GetCreatedAt().AsTime(), made.GetUpdatedAt().AsTime())
	}
}
