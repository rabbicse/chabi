package grpcapi

import (
	"context"

	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// RoleService: a tenant's permissions and roles.

func (a *api) CreatePermission(ctx context.Context, req *chabipb.CreatePermissionRequest) (*chabipb.CreatePermissionResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	rep, err := idempotent(req.IdempotencyKey).apply(&m)
	if err != nil {
		return nil, err
	}
	p, err := a.svc.CreatePermission(ctx, req.GetTenantId(), req.GetName(), req.GetDescription(), m)
	if err != nil {
		return nil, err
	}
	return &chabipb.CreatePermissionResponse{Permission: permissionMsg(p), Replayed: *rep}, nil
}

func (a *api) ListPermissions(ctx context.Context, req *chabipb.ListPermissionsRequest) (*chabipb.ListPermissionsResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	pg, err := pageOf(req)
	if err != nil {
		return nil, err
	}
	list, info, err := a.svc.ListPermissions(ctx, req.GetTenantId(), pg)
	if err != nil {
		return nil, err
	}
	return &chabipb.ListPermissionsResponse{Permissions: each(list, permissionMsg), Total: int64(info.Total), NextCursor: info.NextCursor}, nil
}

func (a *api) DeletePermission(ctx context.Context, req *chabipb.DeletePermissionRequest) (*chabipb.DeletePermissionResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.DeletePermission(ctx, req.GetTenantId(), req.GetId(), m); err != nil {
		return nil, err
	}
	return &chabipb.DeletePermissionResponse{}, nil
}

func (a *api) CreateRole(ctx context.Context, req *chabipb.CreateRoleRequest) (*chabipb.CreateRoleResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	rep, err := idempotent(req.IdempotencyKey).apply(&m)
	if err != nil {
		return nil, err
	}
	r, err := a.svc.CreateRole(ctx, req.GetTenantId(), req.GetName(), req.GetDescription(), req.GetPermissions(), m)
	if err != nil {
		return nil, err
	}
	return &chabipb.CreateRoleResponse{Role: roleMsg(r), Replayed: *rep}, nil
}

func (a *api) ListRoles(ctx context.Context, req *chabipb.ListRolesRequest) (*chabipb.ListRolesResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	pg, err := pageOf(req)
	if err != nil {
		return nil, err
	}
	list, info, err := a.svc.ListRoles(ctx, req.GetTenantId(), pg)
	if err != nil {
		return nil, err
	}
	return &chabipb.ListRolesResponse{Roles: each(list, roleMsg), Total: int64(info.Total), NextCursor: info.NextCursor}, nil
}

func (a *api) GetRole(ctx context.Context, req *chabipb.GetRoleRequest) (*chabipb.GetRoleResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	r, err := a.svc.GetRole(ctx, req.GetTenantId(), req.GetId())
	if err != nil {
		return nil, err
	}
	return &chabipb.GetRoleResponse{Role: roleMsg(r)}, nil
}

func (a *api) UpdateRole(ctx context.Context, req *chabipb.UpdateRoleRequest) (*chabipb.UpdateRoleResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if _, err := ifMatch(req.IfMatch).apply(&m); err != nil {
		return nil, err
	}
	r, err := a.svc.UpdateRole(ctx, req.GetTenantId(), req.GetId(), req.Name, req.Description, m)
	if err != nil {
		return nil, err
	}
	return &chabipb.UpdateRoleResponse{Role: roleMsg(r)}, nil
}

func (a *api) DeleteRole(ctx context.Context, req *chabipb.DeleteRoleRequest) (*chabipb.DeleteRoleResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.DeleteRole(ctx, req.GetTenantId(), req.GetId(), m); err != nil {
		return nil, err
	}
	return &chabipb.DeleteRoleResponse{}, nil
}

func (a *api) SetRolePermissions(ctx context.Context, req *chabipb.SetRolePermissionsRequest) (*chabipb.SetRolePermissionsResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if _, err := ifMatch(req.IfMatch).apply(&m); err != nil {
		return nil, err
	}
	r, err := a.svc.SetRolePermissions(ctx, req.GetTenantId(), req.GetId(), req.GetPermissions(), m)
	if err != nil {
		return nil, err
	}
	return &chabipb.SetRolePermissionsResponse{Role: roleMsg(r)}, nil
}
