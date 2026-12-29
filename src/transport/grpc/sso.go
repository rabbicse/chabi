package grpcapi

import (
	"context"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// SSOService: single sign-on (not ready to use; not independently reviewed).
// The rules live in the service and the gate; these handlers only decode and
// call.

// ssoClient authenticates the sign-in app: Basic metadata first, then the
// sign_in_client_id and sign_in_client_secret fields. The target client_id is
// never used here. A call with an origin is refused by the gate before any
// lookup.
func (a *api) ssoClient(ctx context.Context, id, secret string) (*domain.Application, error) {
	if u, p, ok := basicAuth(ctx); ok {
		id, secret = u, p
	}
	return a.gate.SSOClient(ctx, id, secret, header(ctx, "origin"))
}

// ssoAPI implements SSOService. It is a type of its own because its RPC names
// (Authorize, Logout) are those of OAuthService and AuthService, which api
// already implements.
type ssoAPI struct{ *api }

func (s ssoAPI) Authorize(ctx context.Context, req *chabipb.SSOAuthorizeRequest) (*chabipb.SSOAuthorizeResponse, error) {
	app, err := s.ssoClient(ctx, req.GetSignInClientId(), req.GetSignInClientSecret())
	if err != nil {
		return nil, err
	}
	res, err := s.svc.SSOAuthorize(ctx, app, service.AuthorizeRequest{
		ClientID: req.GetClientId(), RedirectURI: req.GetRedirectUri(), ResponseType: req.GetResponseType(),
		State: req.GetState(), Scope: req.GetScope(), Nonce: req.GetNonce(),
		Prompt: req.GetPrompt(), MaxAge: req.MaxAge,
		CodeChallenge: req.GetCodeChallenge(), CodeChallengeMethod: req.GetCodeChallengeMethod(),
	}, service.SSOInput{SSOToken: req.GetSsoToken(), SignIn: service.SignInInput{
		Email: req.GetEmail(), Password: req.GetPassword(), MFAToken: req.GetMfaToken(), MFACode: req.GetMfaCode(),
		EnrollmentToken: req.GetEnrollmentToken()}},
		header(ctx, "origin"), meta(ctx))
	if err != nil {
		return nil, err
	}
	return &chabipb.SSOAuthorizeResponse{
		Code: res.Code, State: res.State, RedirectUri: res.RedirectURI, RedirectTo: res.RedirectTo,
		ExpiresIn: res.ExpiresIn, Iss: res.Issuer, SsoToken: res.SSOToken,
		AuthTime: timestamp(res.AuthTime), SsoExpiresAt: timestamp(res.ExpiresAt), RecoveryCodes: res.RecoveryCodes,
	}, nil
}

func (s ssoAPI) Logout(ctx context.Context, req *chabipb.SSOLogoutRequest) (*chabipb.SSOLogoutResponse, error) {
	app, err := s.ssoClient(ctx, req.GetSignInClientId(), req.GetSignInClientSecret())
	if err != nil {
		return nil, err
	}
	if err := s.svc.SSOLogout(ctx, app, req.GetSsoToken(), header(ctx, "origin"), meta(ctx)); err != nil {
		return nil, err
	}
	return &chabipb.SSOLogoutResponse{}, nil
}

func (a *api) SetTenantSSOApplication(ctx context.Context, req *chabipb.SetTenantSSOApplicationRequest) (*chabipb.SetTenantSSOApplicationResponse, error) {
	m, err := a.root(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.svc.SetTenantSSOApplication(ctx, req.GetTenantId(), req.GetApplicationId(), m); err != nil {
		return nil, err
	}
	return &chabipb.SetTenantSSOApplicationResponse{}, nil
}

func (a *api) SetApplicationSSO(ctx context.Context, req *chabipb.SetApplicationSSORequest) (*chabipb.SetApplicationSSOResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.SetApplicationSSO(ctx, req.GetTenantId(), req.GetId(), req.GetEnabled(), m); err != nil {
		return nil, err
	}
	return &chabipb.SetApplicationSSOResponse{}, nil
}

func (a *api) EndUserSSO(ctx context.Context, req *chabipb.EndUserSSORequest) (*chabipb.EndUserSSOResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.EndUserSSO(ctx, req.GetTenantId(), req.GetId(), m); err != nil {
		return nil, err
	}
	return &chabipb.EndUserSSOResponse{}, nil
}
