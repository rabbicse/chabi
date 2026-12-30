package grpcapi

import (
	"context"

	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// Invitations (new, not independently reviewed): InvitationService, for a
// tenant's administrators, and the RPCs of AuthService for the invited person.
//
// The token of an invitation is a secret. It leaves the server only in the
// answers of CreateInvitation and ResendInvitation, and only if Chabi did not
// mail it. Nothing here may log it.

func (a *api) CreateInvitation(ctx context.Context, req *chabipb.CreateInvitationRequest) (*chabipb.CreateInvitationResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	inv, token, err := a.svc.CreateInvitation(ctx, req.GetTenantId(), service.InvitationInput{Email: req.GetEmail(), Name: req.Name,
		RoleIDs: req.GetRoleIds(), GroupIDs: req.GetGroupIds(), Fields: fieldsInput(req.GetFields()),
		ExpiresIn: req.ExpiresInSeconds, SendEmail: req.SendEmail}, m)
	if err != nil {
		return nil, err
	}
	return &chabipb.CreateInvitationResponse{Invitation: invitationMsg(inv), Token: optionalString(token)}, nil
}

func (a *api) GetInvitation(ctx context.Context, req *chabipb.GetInvitationRequest) (*chabipb.GetInvitationResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	inv, err := a.svc.GetInvitation(ctx, req.GetTenantId(), req.GetId())
	if err != nil {
		return nil, err
	}
	return &chabipb.GetInvitationResponse{Invitation: invitationMsg(inv)}, nil
}

func (a *api) ListInvitations(ctx context.Context, req *chabipb.ListInvitationsRequest) (*chabipb.ListInvitationsResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	pg, err := pageOf(req)
	if err != nil {
		return nil, err
	}
	list, info, err := a.svc.ListInvitations(ctx, req.GetTenantId(), req.GetStatus(), pg)
	if err != nil {
		return nil, err
	}
	return &chabipb.ListInvitationsResponse{Invitations: each(list, invitationMsg), Total: int64(info.Total), NextCursor: info.NextCursor}, nil
}

func (a *api) ResendInvitation(ctx context.Context, req *chabipb.ResendInvitationRequest) (*chabipb.ResendInvitationResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	inv, token, err := a.svc.ResendInvitation(ctx, req.GetTenantId(), req.GetId(),
		service.ResendInput{ExpiresIn: req.ExpiresInSeconds, SendEmail: req.SendEmail}, m)
	if err != nil {
		return nil, err
	}
	return &chabipb.ResendInvitationResponse{Invitation: invitationMsg(inv), Token: optionalString(token)}, nil
}

func (a *api) RevokeInvitation(ctx context.Context, req *chabipb.RevokeInvitationRequest) (*chabipb.RevokeInvitationResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.RevokeInvitation(ctx, req.GetTenantId(), req.GetId(), m); err != nil {
		return nil, err
	}
	return &chabipb.RevokeInvitationResponse{}, nil
}

// The RPCs of AuthService. They authenticate the application as Register does,
// which is what refuses a disabled application or tenant.

func (a *api) InspectInvitation(ctx context.Context, req *chabipb.InspectInvitationRequest) (*chabipb.InspectInvitationResponse, error) {
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	info, err := a.svc.InspectInvitation(ctx, app, req.GetToken(), meta(ctx))
	if err != nil {
		return nil, err
	}
	return &chabipb.InspectInvitationResponse{TenantName: info.TenantName, Email: info.Email, Name: info.Name,
		ExpiresAt: timestamp(info.ExpiresAt)}, nil
}

func (a *api) AcceptInvitation(ctx context.Context, req *chabipb.AcceptInvitationRequest) (*chabipb.AcceptInvitationResponse, error) {
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	u, err := a.svc.AcceptInvitation(ctx, app, service.AcceptInput{Token: req.GetToken(), Password: req.GetPassword(),
		Name: req.Name, Fields: fieldsInput(req.GetFields())}, meta(ctx))
	if err != nil {
		return nil, err
	}
	return &chabipb.AcceptInvitationResponse{User: userMsg(u)}, nil
}

// StartOPAQUEInvitation is the first request of accepting with OPAQUE.
// Experimental, off by default, not independently reviewed; NOT_FOUND unless
// CHABI_OPAQUE_KEY is set.
func (a *api) StartOPAQUEInvitation(ctx context.Context, req *chabipb.StartOPAQUEInvitationRequest) (*chabipb.StartOPAQUEInvitationResponse, error) {
	if err := a.opaqueOn(); err != nil {
		return nil, err
	}
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	in := service.OPAQUEInvitationInput{Token: req.GetToken(), Name: req.Name, Fields: fieldsInput(req.GetFields())}
	reg, err := a.svc.OPAQUEInvitationStart(ctx, app, in, req.GetRegistrationRequest(), meta(ctx))
	if err != nil {
		return nil, err
	}
	return &chabipb.StartOPAQUEInvitationResponse{RegistrationId: reg.RegistrationID, RegistrationResponse: reg.Response,
		ExpiresIn: int64(reg.ExpiresIn)}, nil
}

// FinishOPAQUEInvitation creates the user and answers as AcceptInvitation does.
// Experimental, off by default, not independently reviewed; NOT_FOUND unless
// CHABI_OPAQUE_KEY is set.
func (a *api) FinishOPAQUEInvitation(ctx context.Context, req *chabipb.FinishOPAQUEInvitationRequest) (*chabipb.FinishOPAQUEInvitationResponse, error) {
	if err := a.opaqueOn(); err != nil {
		return nil, err
	}
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	u, err := a.svc.OPAQUEInvitationFinish(ctx, app, req.GetToken(), req.GetRegistrationId(), req.GetRecord(), meta(ctx))
	if err != nil {
		return nil, err
	}
	return &chabipb.FinishOPAQUEInvitationResponse{User: userMsg(u)}, nil
}
