package grpcapi

import (
	"context"

	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// ApplicationService. The plain-text client secret appears in exactly two
// responses: CreateApplication and RotateApplicationSecret.

// replacement turns an optional list of a partial update into the service's
// form: nil leaves the stored list alone, anything else replaces it.
func replacement(l *chabipb.StringList) *[]string {
	if l == nil {
		return nil
	}
	values := l.GetValues()
	return &values
}

func (a *api) CreateApplication(ctx context.Context, req *chabipb.CreateApplicationRequest) (*chabipb.CreateApplicationResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := refuseMember("token_fields", len(req.GetTokenFields()) > 0); err != nil {
		return nil, err
	}
	rep, err := idempotent(req.IdempotencyKey).apply(&m)
	if err != nil {
		return nil, err
	}
	// The plain proto3 fields carry "", an empty list or false when the
	// request leaves them out. They go to the service as absent (nil), as REST
	// and GraphQL pass a field left out, so the same request has the same
	// idempotency fingerprint in every transport; the service gives an absent
	// field the same default.
	name := req.GetName()
	in := service.ApplicationInput{Name: &name,
		AccessTokenTTL: req.AccessTokenTtlSeconds, RefreshTokenTTL: req.RefreshTokenTtlSeconds}
	if typ := req.GetType(); typ != "" {
		in.Type = &typ
	}
	if uris := req.GetRedirectUris(); len(uris) > 0 {
		in.RedirectURIs = &uris
	}
	if origins := req.GetAllowedOrigins(); len(origins) > 0 {
		in.AllowedOrigins = &origins
	}
	if req.GetTrackDevices() {
		in.TrackDevices = new(true)
	}
	if req.GetRequireDpop() {
		in.RequireDPoP = new(true)
	}
	// Empty means not set, so that setting only one of the two is refused.
	if rp := req.GetWebauthnRpId(); rp != "" {
		in.WebAuthnRPID = &rp
	}
	if o := req.GetWebauthnOrigins(); len(o) > 0 {
		in.WebAuthnOrigins = &o
	}
	app, secret, err := a.svc.CreateApplication(ctx, req.GetTenantId(), in, m)
	if err != nil {
		return nil, err
	}
	return &chabipb.CreateApplicationResponse{Application: applicationMsg(app), ClientSecret: secret, Replayed: *rep}, nil
}

func (a *api) ListApplications(ctx context.Context, req *chabipb.ListApplicationsRequest) (*chabipb.ListApplicationsResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	pg, err := pageOf(req)
	if err != nil {
		return nil, err
	}
	list, info, err := a.svc.ListApplications(ctx, req.GetTenantId(), pg)
	if err != nil {
		return nil, err
	}
	return &chabipb.ListApplicationsResponse{Applications: each(list, applicationMsg), Total: int64(info.Total), NextCursor: info.NextCursor}, nil
}

func (a *api) GetApplication(ctx context.Context, req *chabipb.GetApplicationRequest) (*chabipb.GetApplicationResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	app, err := a.svc.GetApplication(ctx, req.GetTenantId(), req.GetId())
	if err != nil {
		return nil, err
	}
	return &chabipb.GetApplicationResponse{Application: applicationMsg(app)}, nil
}

func (a *api) UpdateApplication(ctx context.Context, req *chabipb.UpdateApplicationRequest) (*chabipb.UpdateApplicationResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := refuseMember("token_fields", req.GetTokenFields() != nil); err != nil {
		return nil, err
	}
	if _, err := ifMatch(req.IfMatch).apply(&m); err != nil {
		return nil, err
	}
	app, err := a.svc.UpdateApplication(ctx, req.GetTenantId(), req.GetId(), service.ApplicationInput{
		Name: req.Name, RedirectURIs: replacement(req.GetRedirectUris()), AllowedOrigins: replacement(req.GetAllowedOrigins()),
		AccessTokenTTL: req.AccessTokenTtlSeconds, RefreshTokenTTL: req.RefreshTokenTtlSeconds, Status: req.Status,
		WebAuthnRPID: req.WebauthnRpId, WebAuthnOrigins: replacement(req.GetWebauthnOrigins()),
		TrackDevices: req.TrackDevices, RequireDPoP: req.RequireDpop,
	}, m)
	if err != nil {
		return nil, err
	}
	return &chabipb.UpdateApplicationResponse{Application: applicationMsg(app)}, nil
}

func (a *api) DeleteApplication(ctx context.Context, req *chabipb.DeleteApplicationRequest) (*chabipb.DeleteApplicationResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.DeleteApplication(ctx, req.GetTenantId(), req.GetId(), m); err != nil {
		return nil, err
	}
	return &chabipb.DeleteApplicationResponse{}, nil
}

func (a *api) RotateApplicationSecret(ctx context.Context, req *chabipb.RotateApplicationSecretRequest) (*chabipb.RotateApplicationSecretResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	app, secret, err := a.svc.RotateApplicationSecret(ctx, req.GetTenantId(), req.GetId(), m)
	if err != nil {
		return nil, err
	}
	return &chabipb.RotateApplicationSecretResponse{Application: applicationMsg(app), ClientSecret: secret}, nil
}

func (a *api) ListApplicationRoles(ctx context.Context, req *chabipb.ListApplicationRolesRequest) (*chabipb.ListApplicationRolesResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	roles, err := a.svc.ListApplicationRoles(ctx, req.GetTenantId(), req.GetApplicationId())
	if err != nil {
		return nil, err
	}
	return &chabipb.ListApplicationRolesResponse{Roles: each(roles, roleMsg)}, nil
}

func (a *api) ListApplicationEffectivePermissions(ctx context.Context, req *chabipb.ListApplicationEffectivePermissionsRequest) (*chabipb.ListApplicationEffectivePermissionsResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	perms, err := a.svc.ApplicationEffectivePermissions(ctx, req.GetTenantId(), req.GetApplicationId())
	if err != nil {
		return nil, err
	}
	return &chabipb.ListApplicationEffectivePermissionsResponse{Permissions: each(perms, effectivePermissionMsg)}, nil
}

func (a *api) AssignApplicationRole(ctx context.Context, req *chabipb.AssignApplicationRoleRequest) (*chabipb.AssignApplicationRoleResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.AssignApplicationRole(ctx, req.GetTenantId(), req.GetApplicationId(), req.GetRoleId(), m); err != nil {
		return nil, err
	}
	return &chabipb.AssignApplicationRoleResponse{}, nil
}

func (a *api) UnassignApplicationRole(ctx context.Context, req *chabipb.UnassignApplicationRoleRequest) (*chabipb.UnassignApplicationRoleResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.UnassignApplicationRole(ctx, req.GetTenantId(), req.GetApplicationId(), req.GetRoleId(), m); err != nil {
		return nil, err
	}
	return &chabipb.UnassignApplicationRoleResponse{}, nil
}
