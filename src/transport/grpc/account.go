package grpcapi

import (
	"context"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// AccountService: what a signed-in user does with their own account.

func (a *api) GetMe(ctx context.Context, _ *chabipb.GetMeRequest) (*chabipb.GetMeResponse, error) {
	p, _, err := a.user(ctx)
	if err != nil {
		return nil, err
	}
	pr, err := a.svc.GetProfile(ctx, p)
	if err != nil {
		return nil, err
	}
	return &chabipb.GetMeResponse{User: userMsg(pr.UserView), Roles: pr.Roles, Permissions: pr.Permissions, Etag: service.ProfileETag(pr)}, nil
}

func (a *api) UpdateMe(ctx context.Context, req *chabipb.UpdateMeRequest) (*chabipb.UpdateMeResponse, error) {
	p, m, err := a.user(ctx)
	if err != nil {
		return nil, err
	}
	if err := refuseMember("fields", len(req.GetFields()) > 0); err != nil {
		return nil, err
	}
	if _, err := ifMatch(req.IfMatch).apply(&m); err != nil {
		return nil, err
	}
	if req.Name == nil {
		return nil, domain.Invalid("name", "is required")
	}
	pr, err := a.svc.UpdateProfile(ctx, p, req.GetName(), m)
	if err != nil {
		return nil, err
	}
	return &chabipb.UpdateMeResponse{User: userMsg(pr.UserView), Etag: service.ProfileETag(pr)}, nil
}

func (a *api) ChangePassword(ctx context.Context, req *chabipb.ChangePasswordRequest) (*chabipb.ChangePasswordResponse, error) {
	p, m, err := a.user(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.svc.ChangePassword(ctx, p, req.GetCurrentPassword(), req.GetNewPassword(), m); err != nil {
		return nil, err
	}
	return &chabipb.ChangePasswordResponse{}, nil
}

func (a *api) ListMySessions(ctx context.Context, req *chabipb.ListMySessionsRequest) (*chabipb.ListMySessionsResponse, error) {
	p, _, err := a.user(ctx)
	if err != nil {
		return nil, err
	}
	pg, err := pageOf(req)
	if err != nil {
		return nil, err
	}
	list, info, err := a.svc.ListSessions(ctx, p.TenantID, p.UserID, true, pg)
	if err != nil {
		return nil, err
	}
	return &chabipb.ListMySessionsResponse{Sessions: each(list, sessionMsg), Total: int64(info.Total), NextCursor: info.NextCursor}, nil
}

func (a *api) RevokeMySession(ctx context.Context, req *chabipb.RevokeMySessionRequest) (*chabipb.RevokeMySessionResponse, error) {
	p, m, err := a.user(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.svc.RevokeSession(ctx, p.TenantID, p.UserID, req.GetSessionId(), m); err != nil {
		return nil, err
	}
	return &chabipb.RevokeMySessionResponse{}, nil
}
