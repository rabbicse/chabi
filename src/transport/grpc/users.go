package grpcapi

import (
	"context"

	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// UserService: a tenant's users and their role assignments.

func (a *api) CreateUser(ctx context.Context, req *chabipb.CreateUserRequest) (*chabipb.CreateUserResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := refuseMember("fields", len(req.GetFields()) > 0); err != nil {
		return nil, err
	}
	rep, err := idempotent(req.IdempotencyKey).apply(&m)
	if err != nil {
		return nil, err
	}
	// name and email_verified are plain proto3 fields: "" and false are what
	// a request that leaves them out carries. They go to the service as
	// absent (nil), as REST and GraphQL pass a field left out, so the same
	// request has the same idempotency fingerprint in every transport.
	email, pw := req.GetEmail(), req.GetPassword()
	in := service.UserInput{Email: &email, Password: &pw}
	if name := req.GetName(); name != "" {
		in.Name = &name
	}
	if req.GetEmailVerified() {
		in.EmailVerified = new(true)
	}
	u, err := a.svc.AdminCreateUser(ctx, req.GetTenantId(), in, m)
	if err != nil {
		return nil, err
	}
	return &chabipb.CreateUserResponse{User: adminUserMsg(u), Replayed: *rep}, nil
}

func (a *api) ListUsers(ctx context.Context, req *chabipb.ListUsersRequest) (*chabipb.ListUsersResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	pg, err := pageOf(req)
	if err != nil {
		return nil, err
	}
	filter := store.UserFilter{Email: req.GetEmail(), Status: req.GetStatus()}
	list, info, err := a.svc.ListUsers(ctx, req.GetTenantId(), filter, pg)
	if err != nil {
		return nil, err
	}
	return &chabipb.ListUsersResponse{Users: each(list, adminUserMsg), Total: int64(info.Total), NextCursor: info.NextCursor}, nil
}

func (a *api) GetUser(ctx context.Context, req *chabipb.GetUserRequest) (*chabipb.GetUserResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	u, err := a.svc.GetUser(ctx, req.GetTenantId(), req.GetId())
	if err != nil {
		return nil, err
	}
	return &chabipb.GetUserResponse{User: adminUserMsg(u)}, nil
}

func (a *api) UpdateUser(ctx context.Context, req *chabipb.UpdateUserRequest) (*chabipb.UpdateUserResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := refuseMember("fields", len(req.GetFields()) > 0); err != nil {
		return nil, err
	}
	if _, err := ifMatch(req.IfMatch).apply(&m); err != nil {
		return nil, err
	}
	u, err := a.svc.UpdateUser(ctx, req.GetTenantId(), req.GetId(),
		service.UserInput{Name: req.Name, Status: req.Status, EmailVerified: req.EmailVerified}, m)
	if err != nil {
		return nil, err
	}
	return &chabipb.UpdateUserResponse{User: adminUserMsg(u)}, nil
}

func (a *api) DeleteUser(ctx context.Context, req *chabipb.DeleteUserRequest) (*chabipb.DeleteUserResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.DeleteUser(ctx, req.GetTenantId(), req.GetId(), m); err != nil {
		return nil, err
	}
	return &chabipb.DeleteUserResponse{}, nil
}

func (a *api) UnlockUser(ctx context.Context, req *chabipb.UnlockUserRequest) (*chabipb.UnlockUserResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	u, err := a.svc.UnlockUser(ctx, req.GetTenantId(), req.GetId(), m)
	if err != nil {
		return nil, err
	}
	return &chabipb.UnlockUserResponse{User: adminUserMsg(u)}, nil
}

func (a *api) ListUserRoles(ctx context.Context, req *chabipb.ListUserRolesRequest) (*chabipb.ListUserRolesResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	roles, err := a.svc.ListUserRoles(ctx, req.GetTenantId(), req.GetUserId())
	if err != nil {
		return nil, err
	}
	return &chabipb.ListUserRolesResponse{Roles: each(roles, roleMsg)}, nil
}

func (a *api) ListEffectivePermissions(ctx context.Context, req *chabipb.ListEffectivePermissionsRequest) (*chabipb.ListEffectivePermissionsResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	perms, err := a.svc.EffectivePermissions(ctx, req.GetTenantId(), req.GetUserId())
	if err != nil {
		return nil, err
	}
	return &chabipb.ListEffectivePermissionsResponse{Permissions: each(perms, effectivePermissionMsg)}, nil
}

func (a *api) AssignUserRole(ctx context.Context, req *chabipb.AssignUserRoleRequest) (*chabipb.AssignUserRoleResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.AssignRole(ctx, req.GetTenantId(), req.GetUserId(), req.GetRoleId(), m); err != nil {
		return nil, err
	}
	return &chabipb.AssignUserRoleResponse{}, nil
}

func (a *api) UnassignUserRole(ctx context.Context, req *chabipb.UnassignUserRoleRequest) (*chabipb.UnassignUserRoleResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.UnassignRole(ctx, req.GetTenantId(), req.GetUserId(), req.GetRoleId(), m); err != nil {
		return nil, err
	}
	return &chabipb.UnassignUserRoleResponse{}, nil
}
