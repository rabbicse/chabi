package grpcapi

import (
	"context"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// Social sign-in with Google, GitHub and the generic OpenID Connect providers
// a tenant names (new, not independently reviewed; off unless
// CHABI_SOCIAL_OIDC is set), as REST serves it under
// /api/v1/auth/external, /api/v1/users/me/external-identities and
// /api/v1/tenants/{tenant_id}/identity-providers. While CHABI_SOCIAL_KEY is
// unset, every user RPC here, and external_state and external_code of
// Authorize, fail with not_found before anything else is checked (after the
// rate limit, which is an interceptor, as REST's middleware runs first). The
// provider administration RPCs are for tenant administrators and fail with
// social_login_unavailable instead.
//
// Nothing here may be logged: states, codes and client secrets.

func (a *api) socialOn() error {
	if !a.svc.SocialEnabled() {
		return domain.ErrNotFound
	}
	return nil
}

// socialUser answers not_found while social sign-in is off, then identifies
// the user.
func (a *api) socialUser(ctx context.Context) (*service.Principal, service.Meta, error) {
	if err := a.socialOn(); err != nil {
		return nil, service.Meta{}, err
	}
	return a.user(ctx)
}

func externalStartFields(st *service.ExternalStart) (url, state string, expiresIn int64) {
	return st.AuthorizationURL, st.State, int64(st.ExpiresIn)
}

func externalIdentityMsg(x service.ExternalIdentityView) *chabipb.ExternalIdentity {
	return &chabipb.ExternalIdentity{Id: x.ID, Provider: x.Provider, Email: x.Email, CreatedAt: timestamp(x.CreatedAt),
		LastUsedAt: optionalTimestamp(x.LastUsedAt)}
}

func identityProviderMsg(v service.IdentityProviderView) *chabipb.IdentityProvider {
	return &chabipb.IdentityProvider{Provider: v.Provider, ClientId: v.ClientID, ClientSecretSet: v.ClientSecretSet,
		Enabled: v.Enabled, AllowSignUp: v.AllowSignUp, AllowedDomains: v.AllowedDomains,
		CreatedAt: timestamp(v.CreatedAt), UpdatedAt: timestamp(v.UpdatedAt), Etag: service.ETag(v),
		Issuer: v.Issuer, Scopes: v.Scopes, TrustEmailVerified: v.TrustEmailVerified, DisplayName: v.DisplayName,
		ClaimMapping: &chabipb.IdentityProviderClaims{Email: v.ClaimMapping.Email, EmailVerified: v.ClaimMapping.EmailVerified,
			Name: v.ClaimMapping.Name}}
}

// sentList is the list of a request, nil when it was not sent.
func sentList(l *chabipb.StringList) *[]string {
	if l == nil {
		return nil
	}
	values := append([]string{}, l.GetValues()...)
	return &values
}

// StartExternalLogin starts a sign-in at a provider. Without authorize it is
// the direct flow, for an application that authenticates; with it, the start
// of an Authorize request, which a public client makes from its allowed
// origin.
func (a *api) StartExternalLogin(ctx context.Context, req *chabipb.StartExternalLoginRequest) (*chabipb.StartExternalLoginResponse, error) {
	if err := a.socialOn(); err != nil {
		return nil, err
	}
	var (
		st  *service.ExternalStart
		err error
	)
	if az := req.GetAuthorize(); az != nil {
		st, err = a.svc.StartExternalAuthorize(ctx, service.AuthorizeRequest{
			ClientID: req.GetClientId(), RedirectURI: az.GetRedirectUri(), ResponseType: az.GetResponseType(),
			State: az.GetState(), Scope: az.GetScope(), Nonce: az.GetNonce(), Prompt: az.GetPrompt(), MaxAge: az.MaxAge,
			CodeChallenge: az.GetCodeChallenge(), CodeChallengeMethod: az.GetCodeChallengeMethod(),
		}, req.GetProvider(), req.GetRedirectUri(), header(ctx, "origin"), meta(ctx))
	} else {
		app, cerr := a.client(ctx, req, false)
		if cerr != nil {
			return nil, cerr
		}
		st, err = a.svc.StartExternalLogin(ctx, app, req.GetProvider(), req.GetRedirectUri(), meta(ctx))
	}
	if err != nil {
		return nil, err
	}
	url, state, expires := externalStartFields(st)
	return &chabipb.StartExternalLoginResponse{AuthorizationUrl: url, State: state, ExpiresIn: expires}, nil
}

// FinishExternalLogin finishes a sign-in; the answer is that of Login.
func (a *api) FinishExternalLogin(ctx context.Context, req *chabipb.FinishExternalLoginRequest) (*chabipb.FinishExternalLoginResponse, error) {
	if err := a.socialOn(); err != nil {
		return nil, err
	}
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	tokens, u, err := a.svc.FinishExternalLogin(ctx, app, req.GetProvider(), req.GetState(), req.GetCode(),
		signInMeta(ctx, req.GetDeviceToken(), false))
	if err != nil {
		return nil, err
	}
	return &chabipb.FinishExternalLoginResponse{Tokens: tokensMsg(tokens), User: userMsg(u), Device: deviceGrantMsg(tokens.Device)}, nil
}

// ListMyExternalIdentities takes no credential, so it is not rate limited, as
// REST's list is not.
func (a *api) ListMyExternalIdentities(ctx context.Context, _ *chabipb.ListMyExternalIdentitiesRequest) (*chabipb.ListMyExternalIdentitiesResponse, error) {
	p, _, err := a.socialUser(ctx)
	if err != nil {
		return nil, err
	}
	ids, err := a.svc.ListExternalIdentities(ctx, p)
	if err != nil {
		return nil, err
	}
	return &chabipb.ListMyExternalIdentitiesResponse{Identities: each(ids, externalIdentityMsg)}, nil
}

func (a *api) StartExternalLink(ctx context.Context, req *chabipb.StartExternalLinkRequest) (*chabipb.StartExternalLinkResponse, error) {
	p, m, err := a.socialUser(ctx)
	if err != nil {
		return nil, err
	}
	st, err := a.svc.StartExternalLink(ctx, p, req.GetProvider(), req.GetRedirectUri(), req.GetPassword(), m)
	if err != nil {
		return nil, err
	}
	url, state, expires := externalStartFields(st)
	return &chabipb.StartExternalLinkResponse{AuthorizationUrl: url, State: state, ExpiresIn: expires}, nil
}

func (a *api) FinishExternalLink(ctx context.Context, req *chabipb.FinishExternalLinkRequest) (*chabipb.FinishExternalLinkResponse, error) {
	p, m, err := a.socialUser(ctx)
	if err != nil {
		return nil, err
	}
	x, err := a.svc.FinishExternalLink(ctx, p, req.GetProvider(), req.GetState(), req.GetCode(), m)
	if err != nil {
		return nil, err
	}
	return &chabipb.FinishExternalLinkResponse{Identity: externalIdentityMsg(*x)}, nil
}

func (a *api) UnlinkExternalIdentity(ctx context.Context, req *chabipb.UnlinkExternalIdentityRequest) (*chabipb.UnlinkExternalIdentityResponse, error) {
	p, m, err := a.socialUser(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.svc.UnlinkExternalIdentity(ctx, p, req.GetId(), req.GetPassword(), m); err != nil {
		return nil, err
	}
	return &chabipb.UnlinkExternalIdentityResponse{}, nil
}

// ---- IdentityProviderService (tenant administrators) ----

func (a *api) SetIdentityProvider(ctx context.Context, req *chabipb.SetIdentityProviderRequest) (*chabipb.SetIdentityProviderResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	in := service.IdentityProviderInput{ClientID: req.ClientId, ClientSecret: req.ClientSecret, Enabled: req.Enabled, AllowSignUp: req.AllowSignUp,
		AllowedDomains: sentList(req.GetAllowedDomains()), Issuer: req.Issuer, Scopes: sentList(req.GetScopes()),
		TrustEmailVerified: req.TrustEmailVerified, DisplayName: req.DisplayName}
	if c := req.GetClaimMapping(); c != nil {
		in.ClaimMapping = &domain.ClaimMapping{Email: c.GetEmail(), EmailVerified: c.GetEmailVerified(), Name: c.GetName()}
	}
	if _, err := (condition{IfMatch: req.IfMatch, IfNoneMatch: req.IfNoneMatch}).apply(&m); err != nil {
		return nil, err
	}
	v, err := a.svc.SetIdentityProvider(ctx, req.GetTenantId(), req.GetProvider(), in, m)
	if err != nil {
		return nil, err
	}
	return &chabipb.SetIdentityProviderResponse{IdentityProvider: identityProviderMsg(*v)}, nil
}

func (a *api) ListIdentityProviders(ctx context.Context, req *chabipb.ListIdentityProvidersRequest) (*chabipb.ListIdentityProvidersResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	vs, err := a.svc.ListIdentityProviders(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	return &chabipb.ListIdentityProvidersResponse{IdentityProviders: each(vs, identityProviderMsg)}, nil
}

func (a *api) DeleteIdentityProvider(ctx context.Context, req *chabipb.DeleteIdentityProviderRequest) (*chabipb.DeleteIdentityProviderResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.DeleteIdentityProvider(ctx, req.GetTenantId(), req.GetProvider(), m); err != nil {
		return nil, err
	}
	return &chabipb.DeleteIdentityProviderResponse{}, nil
}
