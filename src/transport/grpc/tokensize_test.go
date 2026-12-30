package grpcapi_test

import (
	"fmt"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"

	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

func TestTokenTooLarge(t *testing.T) {
	h := newHarness(t, nil)
	tid, c := h.tenant("acme")
	uid, tokens := h.user(c, "ada@example.com")

	names := make([]string, 200)
	for i := range names {
		names[i] = fmt.Sprintf("huge%03d:%s", i, strings.Repeat("x", 90))
		must(h.roles.CreatePermission(h.root(), &chabipb.CreatePermissionRequest{TenantId: tid, Name: names[i]}))(t)
	}
	role := must(h.roles.CreateRole(h.root(), &chabipb.CreateRoleRequest{TenantId: tid, Name: "huge", Permissions: names}))(t).GetRole().GetId()
	if _, err := h.users.AssignUserRole(h.root(), &chabipb.AssignUserRoleRequest{TenantId: tid, UserId: uid, RoleId: role}); err != nil {
		t.Fatal(err)
	}

	_, err := h.auth.Refresh(h.basic(c), &chabipb.RefreshRequest{RefreshToken: tokens.GetRefreshToken()})
	expect(t, err, codes.InvalidArgument, "token_too_large")
	// The token grant hides why a grant is unusable, but not this.
	_, err = h.oauth.Token(h.basic(c), &chabipb.TokenRequest{GrantType: "refresh_token", RefreshToken: tokens.GetRefreshToken()})
	expect(t, err, codes.InvalidArgument, "token_too_large")
	_, err = h.auth.Login(h.basic(c), &chabipb.LoginRequest{Email: "ada@example.com", Password: password})
	expect(t, err, codes.InvalidArgument, "token_too_large")
}
