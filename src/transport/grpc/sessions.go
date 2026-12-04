package grpcapi

import (
	"context"

	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// SessionService and AuditService: a tenant's sessions and its audit trail.

func (a *api) ListSessions(ctx context.Context, req *chabipb.ListSessionsRequest) (*chabipb.ListSessionsResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	pg, err := pageOf(req)
	if err != nil {
		return nil, err
	}
	list, info, err := a.svc.ListSessions(ctx, req.GetTenantId(), req.GetUserId(), req.GetActiveOnly(), pg)
	if err != nil {
		return nil, err
	}
	return &chabipb.ListSessionsResponse{Sessions: each(list, sessionMsg), Total: int64(info.Total), NextCursor: info.NextCursor}, nil
}

func (a *api) RevokeSession(ctx context.Context, req *chabipb.RevokeSessionRequest) (*chabipb.RevokeSessionResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	// An empty user ID: an administrator may end any session of the tenant.
	if err := a.svc.RevokeSession(ctx, req.GetTenantId(), "", req.GetId(), m); err != nil {
		return nil, err
	}
	return &chabipb.RevokeSessionResponse{}, nil
}

func (a *api) ListAuditEvents(ctx context.Context, req *chabipb.ListAuditEventsRequest) (*chabipb.ListAuditEventsResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	pg, err := pageOf(req)
	if err != nil {
		return nil, err
	}
	filter := store.AuditFilter{Type: req.GetType(), ActorID: req.GetActorId()}
	list, info, err := a.svc.ListAuditEvents(ctx, req.GetTenantId(), filter, pg)
	if err != nil {
		return nil, err
	}
	return &chabipb.ListAuditEventsResponse{Events: each(list, auditEventMsg), Total: int64(info.Total), NextCursor: info.NextCursor}, nil
}
