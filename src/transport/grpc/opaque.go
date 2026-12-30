package grpcapi

import (
	"context"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// OPAQUE sign-up, sign-in, reset and switch (experimental, off by default, not
// independently reviewed), as REST serves them under /api/v1/auth/opaque/ and
// /api/v1/users/me/opaque/. Every RPC here fails with not_found unless
// CHABI_OPAQUE_KEY is set, before anything else is checked (after the rate
// limit, which is an interceptor, as REST's middleware runs first): while
// OPAQUE is off, neither the caller nor the content of the request changes the
// answer. (gRPC itself refuses a request that protobuf cannot decode, on or
// off.)
//
// Protocol messages and records travel as bytes, unchanged in both directions.
//
// Nothing here may be logged: ke1, ke2, ke3, registration requests and
// responses, records, login or registration IDs, reset tokens.

func (a *api) opaqueOn() error {
	if !a.svc.OPAQUEEnabled() {
		return domain.ErrNotFound
	}
	return nil
}

// opaqueUser answers not_found while OPAQUE is off, then identifies the user.
func (a *api) opaqueUser(ctx context.Context) (*service.Principal, service.Meta, error) {
	if err := a.opaqueOn(); err != nil {
		return nil, service.Meta{}, err
	}
	return a.user(ctx)
}

// opaqueProof answers not_found when either OPAQUE field of an authorization
// request is present while OPAQUE is off. An empty field counts as not sent;
// the service refuses one without the other.
func (a *api) opaqueProof(loginID string, ke3 []byte) error {
	if loginID == "" && len(ke3) == 0 {
		return nil
	}
	return a.opaqueOn()
}

// StartOPAQUELogin is the first sign-in request. Its errors, account_locked
// included, are those of Login.
// Experimental, off by default, not independently reviewed; NOT_FOUND unless
// CHABI_OPAQUE_KEY is set.
func (a *api) StartOPAQUELogin(ctx context.Context, req *chabipb.StartOPAQUELoginRequest) (*chabipb.StartOPAQUELoginResponse, error) {
	if err := a.opaqueOn(); err != nil {
		return nil, err
	}
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	start, err := a.svc.OPAQUELoginStart(ctx, app, req.GetEmail(), req.GetKe1(), meta(ctx))
	if err != nil {
		return nil, err
	}
	return &chabipb.StartOPAQUELoginResponse{LoginId: start.LoginID, Ke2: start.KE2, ExpiresIn: int64(start.ExpiresIn)}, nil
}

// FinishOPAQUELogin answers as Login does.
// Experimental, off by default, not independently reviewed; NOT_FOUND unless
// CHABI_OPAQUE_KEY is set.
func (a *api) FinishOPAQUELogin(ctx context.Context, req *chabipb.FinishOPAQUELoginRequest) (*chabipb.FinishOPAQUELoginResponse, error) {
	if err := a.opaqueOn(); err != nil {
		return nil, err
	}
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	tokens, u, err := a.svc.OPAQUELoginFinish(ctx, app, req.GetLoginId(), req.GetKe3(), signInMeta(ctx, req.GetDeviceToken(), false))
	if err != nil {
		return nil, err
	}
	return &chabipb.FinishOPAQUELoginResponse{Tokens: tokensMsg(tokens), User: userMsg(u), Device: deviceGrantMsg(tokens.Device)}, nil
}

// StartOPAQUERegister is the first sign-up request.
// Experimental, off by default, not independently reviewed; NOT_FOUND unless
// CHABI_OPAQUE_KEY is set.
func (a *api) StartOPAQUERegister(ctx context.Context, req *chabipb.StartOPAQUERegisterRequest) (*chabipb.StartOPAQUERegisterResponse, error) {
	if err := a.opaqueOn(); err != nil {
		return nil, err
	}
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	if err := refuseMember("fields", len(req.GetFields()) > 0); err != nil {
		return nil, err
	}
	reg, err := a.svc.OPAQUESignUpStart(ctx, app, service.OPAQUESignUpInput{Email: req.GetEmail(), Name: req.GetName()}, req.GetRegistrationRequest(), meta(ctx))
	if err != nil {
		return nil, err
	}
	return &chabipb.StartOPAQUERegisterResponse{RegistrationId: reg.RegistrationID, RegistrationResponse: reg.Response,
		ExpiresIn: int64(reg.ExpiresIn)}, nil
}

// FinishOPAQUERegister creates the user and answers as Register does.
// Experimental, off by default, not independently reviewed; NOT_FOUND unless
// CHABI_OPAQUE_KEY is set.
func (a *api) FinishOPAQUERegister(ctx context.Context, req *chabipb.FinishOPAQUERegisterRequest) (*chabipb.FinishOPAQUERegisterResponse, error) {
	if err := a.opaqueOn(); err != nil {
		return nil, err
	}
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	u, err := a.svc.OPAQUESignUpFinish(ctx, app, req.GetRegistrationId(), req.GetRecord(), meta(ctx))
	if err != nil {
		return nil, err
	}
	return &chabipb.FinishOPAQUERegisterResponse{User: userMsg(u)}, nil
}

// StartOPAQUEReset is the first request of a password reset with a reset
// token. The token is not used up until the finish.
// Experimental, off by default, not independently reviewed; NOT_FOUND unless
// CHABI_OPAQUE_KEY is set.
func (a *api) StartOPAQUEReset(ctx context.Context, req *chabipb.StartOPAQUEResetRequest) (*chabipb.StartOPAQUEResetResponse, error) {
	if err := a.opaqueOn(); err != nil {
		return nil, err
	}
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	reg, err := a.svc.OPAQUEResetStart(ctx, app, req.GetToken(), req.GetRegistrationRequest(), meta(ctx))
	if err != nil {
		return nil, err
	}
	return &chabipb.StartOPAQUEResetResponse{RegistrationId: reg.RegistrationID, RegistrationResponse: reg.Response,
		ExpiresIn: int64(reg.ExpiresIn)}, nil
}

// FinishOPAQUEReset answers as ResetPassword does. Like it, it authenticates
// no application: the token is enough.
// Experimental, off by default, not independently reviewed; NOT_FOUND unless
// CHABI_OPAQUE_KEY is set.
func (a *api) FinishOPAQUEReset(ctx context.Context, req *chabipb.FinishOPAQUEResetRequest) (*chabipb.FinishOPAQUEResetResponse, error) {
	if err := a.opaqueOn(); err != nil {
		return nil, err
	}
	if err := a.svc.OPAQUEResetFinish(ctx, req.GetToken(), req.GetRegistrationId(), req.GetRecord(), meta(ctx)); err != nil {
		return nil, err
	}
	return &chabipb.FinishOPAQUEResetResponse{}, nil
}

// StartOPAQUESwitch is the first request of registering a new record for the
// signed-in user.
// Experimental, off by default, not independently reviewed; NOT_FOUND unless
// CHABI_OPAQUE_KEY is set.
func (a *api) StartOPAQUESwitch(ctx context.Context, req *chabipb.StartOPAQUESwitchRequest) (*chabipb.StartOPAQUESwitchResponse, error) {
	p, m, err := a.opaqueUser(ctx)
	if err != nil {
		return nil, err
	}
	reg, err := a.svc.OPAQUERegisterStart(ctx, p, req.GetRegistrationRequest(), m)
	if err != nil {
		return nil, err
	}
	return &chabipb.StartOPAQUESwitchResponse{RegistrationId: reg.RegistrationID, RegistrationResponse: reg.Response,
		ExpiresIn: int64(reg.ExpiresIn)}, nil
}

// FinishOPAQUESwitch answers as ChangePassword does.
// Experimental, off by default, not independently reviewed; NOT_FOUND unless
// CHABI_OPAQUE_KEY is set.
func (a *api) FinishOPAQUESwitch(ctx context.Context, req *chabipb.FinishOPAQUESwitchRequest) (*chabipb.FinishOPAQUESwitchResponse, error) {
	p, m, err := a.opaqueUser(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.svc.OPAQUERegisterFinish(ctx, p, req.GetRegistrationId(), req.GetRecord(), m); err != nil {
		return nil, err
	}
	return &chabipb.FinishOPAQUESwitchResponse{}, nil
}
