package grpcapi

import (
	"context"

	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// TenantService: root only, except reading your own tenant.

func (a *api) CreateTenant(ctx context.Context, req *chabipb.CreateTenantRequest) (*chabipb.CreateTenantResponse, error) {
	m, err := a.root(ctx)
	if err != nil {
		return nil, err
	}
	rep, err := idempotent(req.IdempotencyKey).apply(&m)
	if err != nil {
		return nil, err
	}
	slug, name := req.GetSlug(), req.GetName()
	t, err := a.svc.CreateTenant(ctx, service.TenantInput{Slug: &slug, Name: &name}, m)
	if err != nil {
		return nil, err
	}
	return &chabipb.CreateTenantResponse{Tenant: tenantMsg(t), Replayed: *rep}, nil
}

func (a *api) ListTenants(ctx context.Context, req *chabipb.ListTenantsRequest) (*chabipb.ListTenantsResponse, error) {
	if _, err := a.root(ctx); err != nil {
		return nil, err
	}
	pg, err := pageOf(req)
	if err != nil {
		return nil, err
	}
	list, info, err := a.svc.ListTenants(ctx, pg)
	if err != nil {
		return nil, err
	}
	return &chabipb.ListTenantsResponse{Tenants: each(list, tenantMsg), Total: int64(info.Total), NextCursor: info.NextCursor}, nil
}

func (a *api) GetTenant(ctx context.Context, req *chabipb.GetTenantRequest) (*chabipb.GetTenantResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	t, err := a.svc.GetTenant(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	return &chabipb.GetTenantResponse{Tenant: tenantMsg(t)}, nil
}

func (a *api) UpdateTenant(ctx context.Context, req *chabipb.UpdateTenantRequest) (*chabipb.UpdateTenantResponse, error) {
	m, err := a.root(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := ifMatch(req.IfMatch).apply(&m); err != nil {
		return nil, err
	}
	var days *int
	if req.MfaRememberDays != nil {
		n := int(*req.MfaRememberDays)
		days = &n
	}
	t, err := a.svc.UpdateTenant(ctx, req.GetTenantId(), service.TenantInput{Name: req.Name, Status: req.Status, MFARememberDays: days}, m)
	if err != nil {
		return nil, err
	}
	return &chabipb.UpdateTenantResponse{Tenant: tenantMsg(t)}, nil
}
