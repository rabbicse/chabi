package graphqlapi

import (
	"context"

	graphql "github.com/graph-gophers/graphql-go"
)

// Groups: sets of users of one tenant who all have the group's roles. Every
// field goes through resolver.tenantAdmin, as in resolvers_manage.go.

func (r *resolver) Groups(ctx context.Context, args struct {
	TenantID graphql.ID
	pageArgs
}) (*connection[group], error) {
	tenantID, _, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	pg, err := args.page()
	if err != nil {
		return nil, err
	}
	items, info, err := r.svc.ListGroups(ctx, tenantID, pg)
	if err != nil {
		return nil, err
	}
	return newConnection(items, newGroup, info, pg), nil
}

func (r *resolver) Group(ctx context.Context, args struct{ TenantID, ID graphql.ID }) (*group, error) {
	tenantID, _, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	g, err := r.svc.GetGroup(ctx, tenantID, string(args.ID))
	if err != nil {
		return nil, err
	}
	return newGroup(g), nil
}

func (r *resolver) GroupRoles(ctx context.Context, args struct{ TenantID, GroupID graphql.ID }) (*[]*role, error) {
	tenantID, _, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	roles, err := r.svc.ListGroupRoles(ctx, tenantID, string(args.GroupID))
	if err != nil {
		return nil, err
	}
	out := convertAll(roles, newRole)
	return &out, nil
}

func (r *resolver) GroupMembers(ctx context.Context, args struct {
	TenantID, GroupID graphql.ID
	pageArgs
}) (*connection[user], error) {
	tenantID, _, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	pg, err := args.page()
	if err != nil {
		return nil, err
	}
	items, info, err := r.svc.ListGroupMembers(ctx, tenantID, string(args.GroupID), pg)
	if err != nil {
		return nil, err
	}
	return newConnection(items, newAdminUser, info, pg), nil
}

func (r *resolver) UserGroups(ctx context.Context, args struct{ TenantID, UserID graphql.ID }) (*[]*group, error) {
	tenantID, _, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	groups, err := r.svc.ListUserGroups(ctx, tenantID, string(args.UserID))
	if err != nil {
		return nil, err
	}
	out := convertAll(groups, newGroup)
	return &out, nil
}

func (r *resolver) CreateGroup(ctx context.Context, args struct {
	TenantID    graphql.ID
	Name        string
	Description *string
}) (*group, error) {
	tenantID, m, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	g, err := r.svc.CreateGroup(ctx, tenantID, args.Name, deref(args.Description), m)
	if err != nil {
		return nil, err
	}
	return newGroup(g), nil
}

func (r *resolver) UpdateGroup(ctx context.Context, args struct {
	TenantID, ID      graphql.ID
	Name, Description *string
	IfMatch           *string
}) (*group, error) {
	tenantID, m, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	if _, err := (condition{IfMatch: args.IfMatch}).apply(&m); err != nil {
		return nil, err
	}
	g, err := r.svc.UpdateGroup(ctx, tenantID, string(args.ID), args.Name, args.Description, m)
	if err != nil {
		return nil, err
	}
	return newGroup(g), nil
}

func (r *resolver) DeleteGroup(ctx context.Context, args struct{ TenantID, ID graphql.ID }) (*bool, error) {
	tenantID, m, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	return done(r.svc.DeleteGroup(ctx, tenantID, string(args.ID), m))
}

func (r *resolver) AssignGroupRole(ctx context.Context, args struct{ TenantID, GroupID, RoleID graphql.ID }) (*bool, error) {
	tenantID, m, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	return done(r.svc.AssignGroupRole(ctx, tenantID, string(args.GroupID), string(args.RoleID), m))
}

func (r *resolver) UnassignGroupRole(ctx context.Context, args struct{ TenantID, GroupID, RoleID graphql.ID }) (*bool, error) {
	tenantID, m, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	return done(r.svc.UnassignGroupRole(ctx, tenantID, string(args.GroupID), string(args.RoleID), m))
}

func (r *resolver) AddGroupMember(ctx context.Context, args struct{ TenantID, GroupID, UserID graphql.ID }) (*bool, error) {
	tenantID, m, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	return done(r.svc.AddGroupMember(ctx, tenantID, string(args.GroupID), string(args.UserID), m))
}

func (r *resolver) RemoveGroupMember(ctx context.Context, args struct{ TenantID, GroupID, UserID graphql.ID }) (*bool, error) {
	tenantID, m, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	return done(r.svc.RemoveGroupMember(ctx, tenantID, string(args.GroupID), string(args.UserID), m))
}
