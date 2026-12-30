package grpcapi

import (
	"context"
	"errors"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// OAuthService: the authorization code flow with PKCE, the token endpoint,
// token revocation and userinfo.

// Failures of the Token RPC that happen before a grant is looked at.
var (
	errTokenClient = domain.E(domain.KindUnauthenticated, "invalid_client", "client authentication failed")
	errGrantType   = domain.E(domain.KindInvalid, "unsupported_grant_type", "supported grants: authorization_code, refresh_token, client_credentials")
)

// Authorize issues an authorization code in one call: the authorization
// request and the user's credentials go in, the code comes back.
func (a *api) Authorize(ctx context.Context, req *chabipb.AuthorizeRequest) (*chabipb.AuthorizeResponse, error) {
	cred, err := a.credential(req.GetWebauthnChallengeId(), req.GetWebauthnCredentialJson())
	if err != nil {
		return nil, err
	}
	passkey, err := a.passkeyCredential(req.GetPasskeyChallengeId(), req.GetPasskeyCredentialJson())
	if err != nil {
		return nil, err
	}
	if err := a.opaqueProof(req.GetOpaqueLoginId(), req.GetKe3()); err != nil {
		return nil, err
	}
	res, err := a.svc.AuthorizeUser(ctx, service.AuthorizeRequest{
		ClientID: req.GetClientId(), RedirectURI: req.GetRedirectUri(), ResponseType: req.GetResponseType(),
		State: req.GetState(), Scope: req.GetScope(), Nonce: req.GetNonce(),
		Prompt: req.GetPrompt(), MaxAge: req.MaxAge,
		CodeChallenge: req.GetCodeChallenge(), CodeChallengeMethod: req.GetCodeChallengeMethod(),
	}, service.SignInInput{Email: req.GetEmail(), Password: req.GetPassword(),
		OPAQUELoginID: req.GetOpaqueLoginId(), KE3: req.GetKe3(),
		MFAToken: req.GetMfaToken(), MFACode: req.GetMfaCode(), EnrollmentToken: req.GetEnrollmentToken(),
		ExternalState: req.GetExternalState(), ExternalCode: req.GetExternalCode(),
		WebAuthnChallengeID: req.GetWebauthnChallengeId(), WebAuthnCredential: cred,
		PasskeyChallengeID: req.GetPasskeyChallengeId(), PasskeyCredential: passkey}, header(ctx, "origin"),
		signInMeta(ctx, req.GetDeviceToken(), req.GetRememberDevice()))
	if err != nil {
		return nil, err
	}
	return &chabipb.AuthorizeResponse{
		Code: res.Code, State: res.State, RedirectUri: res.RedirectURI, RedirectTo: res.RedirectTo,
		ExpiresIn: res.ExpiresIn, Iss: res.Issuer, Device: deviceGrantMsg(res.Device), RecoveryCodes: res.RecoveryCodes,
	}, nil
}

func (a *api) Token(ctx context.Context, req *chabipb.TokenRequest) (*chabipb.TokenResponse, error) {
	grant := req.GetGrantType()
	switch grant {
	case "authorization_code", "refresh_token", "client_credentials":
	default:
		return nil, errGrantType
	}
	// Confidential applications authenticate with their secret; public ones
	// are identified by client_id and protected by PKCE.
	app, err := a.client(ctx, req, grant == "client_credentials")
	var de *domain.Error
	if errors.As(err, &de) && de.Kind != domain.KindInternal {
		// One answer for every application that cannot be authenticated, as
		// at the REST token endpoint.
		return nil, errTokenClient
	}
	if err != nil {
		return nil, err
	}

	// service.GrantError gives every unusable grant the same answer,
	// invalid_grant, on every transport.
	var tokens *service.Tokens
	scope := ""
	switch grant {
	case "authorization_code":
		tokens, scope, err = a.svc.ExchangeCode(ctx, app, req.GetCode(), req.GetRedirectUri(), req.GetCodeVerifier(), meta(ctx))
		err = service.GrantError(err)
	case "refresh_token":
		tokens, err = a.svc.Refresh(ctx, app, req.GetRefreshToken(), meta(ctx))
		err = service.GrantError(err)
	default:
		tokens, scope, err = a.svc.ClientCredentialsGrant(ctx, app, req.GetScope(), meta(ctx))
	}
	if err != nil {
		return nil, err
	}
	return &chabipb.TokenResponse{Tokens: tokensMsg(tokens), Scope: scope}, nil
}

// Revoke ends the session behind a refresh token or an access token of the
// calling application. The service decides what the token is and whose; a
// token it does not revoke is answered like one it does.
func (a *api) Revoke(ctx context.Context, req *chabipb.RevokeRequest) (*chabipb.RevokeResponse, error) {
	// Every application that cannot be identified gets one answer,
	// invalid_client, as at the REST revocation endpoint.
	app, err := a.oauthClient(ctx, req, false)
	if err != nil {
		return nil, err
	}
	if err := a.svc.RevokeToken(ctx, app, req.GetToken(), req.GetTokenTypeHint(), meta(ctx)); err != nil {
		return nil, err
	}
	return &chabipb.RevokeResponse{}, nil
}

func (a *api) UserInfo(ctx context.Context, _ *chabipb.UserInfoRequest) (*chabipb.UserInfoResponse, error) {
	p, _, err := a.user(ctx)
	if err != nil {
		return nil, err
	}
	info, err := a.svc.UserInfo(ctx, p)
	if err != nil {
		return nil, err
	}
	return &chabipb.UserInfoResponse{
		Subject: info.Subject, Email: info.Email, Name: info.Name,
		EmailVerified: info.EmailVerified != nil && *info.EmailVerified, Fields: fieldValuesMsg(info.Fields),
	}, nil
}
