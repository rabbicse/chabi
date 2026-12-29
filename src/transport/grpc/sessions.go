package grpcapi

import (
	"context"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/rabbicse/chabi/src/internal/domain"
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

func (a *api) ExportAuditEvents(ctx context.Context, req *chabipb.ExportAuditEventsRequest) (*chabipb.ExportAuditEventsResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	f := store.AuditFilter{Type: req.GetType(), ActorID: req.GetActorId()}
	var err error
	if f.From, err = timeOf("from", req.GetFrom()); err != nil {
		return nil, err
	}
	if f.Until, err = timeOf("to", req.GetTo()); err != nil {
		return nil, err
	}
	// As in pageOf, a cursor that is present but empty is refused. A limit of 0
	// selects the default, which is the service's own meaning of 0.
	if req.Cursor != nil && req.GetCursor() == "" {
		return nil, domain.Invalid("cursor", "must not be empty")
	}
	x, err := a.svc.ExportAuditEvents(ctx, req.GetTenantId(), f, req.GetCursor(), int(req.GetLimit()))
	if err != nil {
		return nil, err
	}
	return &chabipb.ExportAuditEventsResponse{Events: each(x.Events, auditEventMsg), NextCursor: x.NextCursor}, nil
}

// timeOf reads an optional time of a request. Unset is the zero time.
func timeOf(field string, t *timestamppb.Timestamp) (time.Time, error) {
	if t == nil {
		return time.Time{}, nil
	}
	if t.CheckValid() != nil {
		return time.Time{}, domain.Invalid(field, "must be a valid time")
	}
	return t.AsTime(), nil
}
