package grpcapi

import (
	"context"

	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// TenantService: root only, except reading your own tenant and its policy,
// and changing that policy.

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

// GetTenantPolicy and UpdateTenantPolicy go through tenantAdmin: unlike the
// tenant itself, the policy is its administrators' to change too.
func (a *api) GetTenantPolicy(ctx context.Context, req *chabipb.GetTenantPolicyRequest) (*chabipb.GetTenantPolicyResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	p, err := a.svc.GetTenantPolicy(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	return &chabipb.GetTenantPolicyResponse{Policy: tenantPolicyMsg(p)}, nil
}

func (a *api) UpdateTenantPolicy(ctx context.Context, req *chabipb.UpdateTenantPolicyRequest) (*chabipb.UpdateTenantPolicyResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if _, err := ifMatch(req.IfMatch).apply(&m); err != nil {
		return nil, err
	}
	p, err := a.svc.UpdateTenantPolicy(ctx, req.GetTenantId(), service.TenantPolicyInput{MFARequired: req.MfaRequired,
		PasswordMinLength: widen(req.PasswordMinLength), MaxFailedLogins: widen(req.MaxFailedLogins),
		LockoutSeconds: widen(req.LockoutSeconds), SignUp: req.SignUp}, m)
	if err != nil {
		return nil, err
	}
	return &chabipb.UpdateTenantPolicyResponse{Policy: tenantPolicyMsg(p)}, nil
}

// widen converts an optional int32 field to the service's int.
func widen(n *int32) *int {
	if n == nil {
		return nil
	}
	v := int(*n)
	return &v
}
