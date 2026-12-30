package grpcapi

import (
	"context"

	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// GroupService (new, not independently reviewed): a tenant's groups, their
// roles and their members.

func (a *api) CreateGroup(ctx context.Context, req *chabipb.CreateGroupRequest) (*chabipb.CreateGroupResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	g, err := a.svc.CreateGroup(ctx, req.GetTenantId(), req.GetName(), req.GetDescription(), m)
	if err != nil {
		return nil, err
	}
	return &chabipb.CreateGroupResponse{Group: groupMsg(g)}, nil
}

func (a *api) GetGroup(ctx context.Context, req *chabipb.GetGroupRequest) (*chabipb.GetGroupResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	g, err := a.svc.GetGroup(ctx, req.GetTenantId(), req.GetId())
	if err != nil {
		return nil, err
	}
	return &chabipb.GetGroupResponse{Group: groupMsg(g)}, nil
}

func (a *api) ListGroups(ctx context.Context, req *chabipb.ListGroupsRequest) (*chabipb.ListGroupsResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	pg, err := pageOf(req)
	if err != nil {
		return nil, err
	}
	list, info, err := a.svc.ListGroups(ctx, req.GetTenantId(), pg)
	if err != nil {
		return nil, err
	}
	return &chabipb.ListGroupsResponse{Groups: each(list, groupMsg), Total: int64(info.Total), NextCursor: info.NextCursor}, nil
}

func (a *api) UpdateGroup(ctx context.Context, req *chabipb.UpdateGroupRequest) (*chabipb.UpdateGroupResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if _, err := ifMatch(req.IfMatch).apply(&m); err != nil {
		return nil, err
	}
	g, err := a.svc.UpdateGroup(ctx, req.GetTenantId(), req.GetId(), req.Name, req.Description, m)
	if err != nil {
		return nil, err
	}
	return &chabipb.UpdateGroupResponse{Group: groupMsg(g)}, nil
}

func (a *api) DeleteGroup(ctx context.Context, req *chabipb.DeleteGroupRequest) (*chabipb.DeleteGroupResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.DeleteGroup(ctx, req.GetTenantId(), req.GetId(), m); err != nil {
		return nil, err
	}
	return &chabipb.DeleteGroupResponse{}, nil
}

func (a *api) AssignGroupRole(ctx context.Context, req *chabipb.AssignGroupRoleRequest) (*chabipb.AssignGroupRoleResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.AssignGroupRole(ctx, req.GetTenantId(), req.GetGroupId(), req.GetRoleId(), m); err != nil {
		return nil, err
	}
	return &chabipb.AssignGroupRoleResponse{}, nil
}

func (a *api) UnassignGroupRole(ctx context.Context, req *chabipb.UnassignGroupRoleRequest) (*chabipb.UnassignGroupRoleResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.UnassignGroupRole(ctx, req.GetTenantId(), req.GetGroupId(), req.GetRoleId(), m); err != nil {
		return nil, err
	}
	return &chabipb.UnassignGroupRoleResponse{}, nil
}

func (a *api) ListGroupRoles(ctx context.Context, req *chabipb.ListGroupRolesRequest) (*chabipb.ListGroupRolesResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	roles, err := a.svc.ListGroupRoles(ctx, req.GetTenantId(), req.GetGroupId())
	if err != nil {
		return nil, err
	}
	return &chabipb.ListGroupRolesResponse{Roles: each(roles, roleMsg)}, nil
}

func (a *api) AddGroupMember(ctx context.Context, req *chabipb.AddGroupMemberRequest) (*chabipb.AddGroupMemberResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.AddGroupMember(ctx, req.GetTenantId(), req.GetGroupId(), req.GetUserId(), m); err != nil {
		return nil, err
	}
	return &chabipb.AddGroupMemberResponse{}, nil
}

func (a *api) RemoveGroupMember(ctx context.Context, req *chabipb.RemoveGroupMemberRequest) (*chabipb.RemoveGroupMemberResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.RemoveGroupMember(ctx, req.GetTenantId(), req.GetGroupId(), req.GetUserId(), m); err != nil {
		return nil, err
	}
	return &chabipb.RemoveGroupMemberResponse{}, nil
}

func (a *api) ListGroupMembers(ctx context.Context, req *chabipb.ListGroupMembersRequest) (*chabipb.ListGroupMembersResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	pg, err := pageOf(req)
	if err != nil {
		return nil, err
	}
	list, info, err := a.svc.ListGroupMembers(ctx, req.GetTenantId(), req.GetGroupId(), pg)
	if err != nil {
		return nil, err
	}
	return &chabipb.ListGroupMembersResponse{Users: each(list, adminUserMsg), Total: int64(info.Total), NextCursor: info.NextCursor}, nil
}

func (a *api) ListUserGroups(ctx context.Context, req *chabipb.ListUserGroupsRequest) (*chabipb.ListUserGroupsResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	groups, err := a.svc.ListUserGroups(ctx, req.GetTenantId(), req.GetUserId())
	if err != nil {
		return nil, err
	}
	return &chabipb.ListUserGroupsResponse{Groups: each(groups, groupMsg)}, nil
}
