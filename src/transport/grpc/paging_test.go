package grpcapi_test

import (
	"fmt"
	"testing"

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
