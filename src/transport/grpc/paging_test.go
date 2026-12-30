package grpcapi_test

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

func TestCursorPaging(t *testing.T) {
	h := newHarness(t, nil)
	var tid string
	for i := 0; i < 3; i++ {
		tid, _ = h.tenant(fmt.Sprintf("page-%d", i))
	}
	all := must(h.tenants.ListTenants(h.root(), &chabipb.ListTenantsRequest{Limit: 100}))(t)
	if all.GetNextCursor() != "" {
		t.Fatalf("one full page has a next cursor")
	}
	req := &chabipb.ListTenantsRequest{Limit: 1}
	for i := range all.GetTenants() {
		page := must(h.tenants.ListTenants(h.root(), req))(t)
		if page.GetTenants()[0].GetId() != all.GetTenants()[i].GetId() || page.GetTotal() != all.GetTotal() {
			t.Fatalf("page %d: %v", i, page)
		}
		if (page.GetNextCursor() == "") != (i == len(all.GetTenants())-1) {
			t.Fatalf("page %d next cursor %q", i, page.GetNextCursor())
		}
		req.Cursor = proto.String(page.GetNextCursor())
	}

	first := must(h.tenants.ListTenants(h.root(), &chabipb.ListTenantsRequest{Limit: 1}))(t).GetNextCursor()
	_, err := h.tenants.ListTenants(h.root(), &chabipb.ListTenantsRequest{Cursor: proto.String("")})
	expect(t, err, codes.InvalidArgument, "validation_failed")
	_, err = h.tenants.ListTenants(h.root(), &chabipb.ListTenantsRequest{Offset: 1, Cursor: proto.String(first)})
	expect(t, err, codes.InvalidArgument, "validation_failed")
	_, err = h.users.ListUsers(h.root(), &chabipb.ListUsersRequest{TenantId: tid, Cursor: proto.String(first)})
	expect(t, err, codes.InvalidArgument, "validation_failed")
}

func TestGroupCursorPaging(t *testing.T) {
	h := newHarness(t, nil)
	tid, _ := h.tenant("acme")
	var groups, users []string // oldest first
	for i := range 3 {
		h.env.Clock.Advance(time.Second)
		groups = append(groups, must(h.groups.CreateGroup(h.root(), &chabipb.CreateGroupRequest{TenantId: tid, Name: fmt.Sprintf("g%d", i)}))(t).GetGroup().GetId())
		users = append(users, must(h.users.CreateUser(h.root(), &chabipb.CreateUserRequest{TenantId: tid, Email: fmt.Sprintf("u%d@example.com", i), Password: password}))(t).GetUser().GetId())
	}
	for _, g := range groups[:2] {
		for _, u := range users {
			must(h.groups.AddGroupMember(h.root(), &chabipb.AddGroupMemberRequest{TenantId: tid, GroupId: g, UserId: u}))(t)
		}
	}
	slices.Reverse(groups)
	slices.Reverse(users)
	first, second := groups[2], groups[1]

	// Each list is read one record at a time, newest first.
	type page struct {
		id, next string
		n        int
		total    int64
	}
	list := func(cursor *string, offset int32) (page, error) {
		r, err := h.groups.ListGroups(h.root(), &chabipb.ListGroupsRequest{TenantId: tid, Limit: 1, Offset: offset, Cursor: cursor})
		if err != nil {
			return page{}, err
		}
		return page{r.GetGroups()[0].GetId(), r.GetNextCursor(), len(r.GetGroups()), r.GetTotal()}, nil
	}
	members := func(cursor *string, offset int32) (page, error) {
		r, err := h.groups.ListGroupMembers(h.root(), &chabipb.ListGroupMembersRequest{TenantId: tid, GroupId: first, Limit: 1, Offset: offset, Cursor: cursor})
		if err != nil {
			return page{}, err
		}
		return page{r.GetUsers()[0].GetId(), r.GetNextCursor(), len(r.GetUsers()), r.GetTotal()}, nil
	}
	for _, c := range []struct {
		name string
		read func(*string, int32) (page, error)
		want []string
	}{{"groups", list, groups}, {"members", members, users}} {
		t.Run(c.name, func(t *testing.T) {
			var cursor *string
			for i, id := range c.want {
				p := must(c.read(cursor, 0))(t)
				if p.id != id || p.n != 1 || p.total != 3 || (p.next == "") != (i == 2) {
					t.Fatalf("page %d: %+v, want %s", i, p, id)
				}
				if byOffset := must(c.read(nil, int32(i)))(t); byOffset.id != id {
					t.Fatalf("offset %d: %+v, want %s", i, byOffset, id)
				}
				cursor = &p.next
			}
			next := must(c.read(nil, 0))(t).next
			_, err := c.read(proto.String(""), 0)
			expect(t, err, codes.InvalidArgument, "validation_failed")
			_, err = c.read(&next, 1)
			expect(t, err, codes.InvalidArgument, "validation_failed")
		})
	}
	// A cursor belongs to its list: the groups' is not the members', and a
	// group's members' is not another group's.
	next := must(list(nil, 0))(t).next
	_, err := members(&next, 0)
	expect(t, err, codes.InvalidArgument, "validation_failed")
	next = must(members(nil, 0))(t).next
	_, err = h.groups.ListGroupMembers(h.root(), &chabipb.ListGroupMembersRequest{TenantId: tid, GroupId: second, Cursor: &next})
	expect(t, err, codes.InvalidArgument, "validation_failed")
	for _, limit := range []int32{-1, 101} {
		_, err = h.groups.ListGroups(h.root(), &chabipb.ListGroupsRequest{TenantId: tid, Limit: limit})
		expect(t, err, codes.InvalidArgument, "validation_failed")
		_, err = h.groups.ListGroupMembers(h.root(), &chabipb.ListGroupMembersRequest{TenantId: tid, GroupId: first, Limit: limit})
		expect(t, err, codes.InvalidArgument, "validation_failed")
	}
}
