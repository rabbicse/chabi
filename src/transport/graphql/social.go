package graphqlapi

import (
	"context"

	graphql "github.com/graph-gophers/graphql-go"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

// Social sign-in with Google, GitHub and the generic OpenID Connect providers
// a tenant names (new, not independently reviewed; off unless
// CHABI_SOCIAL_OIDC is set), as REST serves it under
// /api/v1/auth/external, /api/v1/users/me/external-identities and
// /api/v1/tenants/{tenant_id}/identity-providers. While CHABI_SOCIAL_KEY is
// unset, every user field here, and externalState and externalCode of
// authorize, fail with not_found before anything else is checked (after the
// rate limit, as REST's middleware runs first). The provider administration
// fields are for tenant administrators and fail with social_login_unavailable
// instead.
//
// Nothing here may be logged: states, codes and client secrets.

func (r *resolver) socialOn() error {
	if !r.svc.SocialEnabled() {
		return domain.ErrNotFound
	}
	return nil
}

// socialUser applies the credential rate limit, answers not_found while
// social sign-in is off, then identifies the user.
func (r *resolver) socialUser(ctx context.Context) (*service.Principal, service.Meta, error) {
	if _, err := r.throttled(ctx); err != nil {
		return nil, service.Meta{}, err
	}
	if err := r.socialOn(); err != nil {
		return nil, service.Meta{}, err
	}
	return r.user(ctx)
}

type externalAuthorizeInput struct {
	RedirectURI                        string
	ResponseType, State, Scope, Nonce  *string
	Prompt                             *string
	MaxAge                             *int32
	CodeChallenge, CodeChallengeMethod string
}

func (in externalAuthorizeInput) request(clientID string) service.AuthorizeRequest {
	var maxAge *int64
	if in.MaxAge != nil {
		v := int64(*in.MaxAge)
		maxAge = &v
	}
	return service.AuthorizeRequest{ClientID: clientID, RedirectURI: in.RedirectURI, ResponseType: deref(in.ResponseType),
		State: deref(in.State), Scope: deref(in.Scope), Nonce: deref(in.Nonce), Prompt: deref(in.Prompt), MaxAge: maxAge,
		CodeChallenge: in.CodeChallenge, CodeChallengeMethod: in.CodeChallengeMethod}
}

// StartExternalLogin starts a sign-in at a provider. Without authorize it is
// the direct flow, for an application that authenticates; with it, the start
// of an authorize request, which a public client makes from its allowed
// origin.
func (r *resolver) StartExternalLogin(ctx context.Context, args struct {
	Provider, RedirectURI, ClientID string
	ClientSecret                    *string
	Authorize                       *externalAuthorizeInput
}) (*externalLoginStart, error) {
	c, err := r.throttled(ctx)
	if err != nil {
		return nil, err
	}
	if err := r.socialOn(); err != nil {
		return nil, err
	}
	var st *service.ExternalStart
	if args.Authorize != nil {
		st, err = r.svc.StartExternalAuthorize(ctx, args.Authorize.request(args.ClientID), args.Provider, args.RedirectURI, c.origin, c.meta)
	} else {
		var app *domain.Application
		app, err = r.client(ctx, c, clientArgs{ClientID: &args.ClientID, ClientSecret: args.ClientSecret}, false)
		if err != nil {
			return nil, err
		}
		st, err = r.svc.StartExternalLogin(ctx, app, args.Provider, args.RedirectURI, c.meta)
	}
	if err != nil {
		return nil, err
	}
	return newExternalLoginStart(st), nil
}

// FinishExternalLogin finishes a sign-in; the answer is that of login.
func (r *resolver) FinishExternalLogin(ctx context.Context, args struct {
	Provider, State, Code, ClientID string
	ClientSecret                    *string
	DeviceToken                     *string
}) (*loginResult, error) {
	c, err := r.throttled(ctx)
	if err != nil {
		return nil, err
	}
	if err := r.socialOn(); err != nil {
		return nil, err
	}
	app, err := r.client(ctx, c, clientArgs{ClientID: &args.ClientID, ClientSecret: args.ClientSecret}, false)
	if err != nil {
		return nil, err
	}
	t, u, err := r.svc.FinishExternalLogin(ctx, app, args.Provider, args.State, args.Code, signInMeta(c.meta, args.DeviceToken, nil))
	if err != nil {
		return nil, err
	}
	return newLoginResult(t, u), nil
}

// MyExternalIdentities takes no credential, so it is not rate limited, as
// REST's list is not.
func (r *resolver) MyExternalIdentities(ctx context.Context) (*[]*externalIdentity, error) {
	if err := r.socialOn(); err != nil {
		return nil, err
	}
	p, _, err := r.user(ctx)
	if err != nil {
		return nil, err
	}
	ids, err := r.svc.ListExternalIdentities(ctx, p)
	if err != nil {
		return nil, err
	}
	out := make([]*externalIdentity, len(ids))
	for i := range ids {
		out[i] = newExternalIdentity(&ids[i])
	}
	return &out, nil
}

func (r *resolver) StartExternalLink(ctx context.Context, args struct {
	Provider, RedirectURI string
	Password              *string
}) (*externalLoginStart, error) {
	p, m, err := r.socialUser(ctx)
	if err != nil {
		return nil, err
	}
	st, err := r.svc.StartExternalLink(ctx, p, args.Provider, args.RedirectURI, deref(args.Password), m)
	if err != nil {
		return nil, err
	}
	return newExternalLoginStart(st), nil
}

func (r *resolver) FinishExternalLink(ctx context.Context, args struct{ Provider, State, Code string }) (*externalIdentity, error) {
	p, m, err := r.socialUser(ctx)
	if err != nil {
		return nil, err
	}
	x, err := r.svc.FinishExternalLink(ctx, p, args.Provider, args.State, args.Code, m)
	if err != nil {
		return nil, err
	}
	return newExternalIdentity(x), nil
}

func (r *resolver) UnlinkExternalIdentity(ctx context.Context, args struct {
	ID       graphql.ID
	Password *string
}) (*bool, error) {
	p, m, err := r.socialUser(ctx)
	if err != nil {
		return nil, err
	}
	return done(r.svc.UnlinkExternalIdentity(ctx, p, string(args.ID), deref(args.Password), m))
}

// ---- administration (tenant administrators) ----

type identityProviderInput struct {
	ClientID, ClientSecret *string
	Enabled, AllowSignUp   *bool
	AllowedDomains         *[]string
	// For generic providers only.
	Issuer             *string
	Scopes             *[]string
	ClaimMapping       *identityProviderClaimsInput
	TrustEmailVerified *bool
	DisplayName        *string
}

type identityProviderClaimsInput struct{ Email, EmailVerified, Name *string }

// mapping is nil when no mapping was sent. A name left out is empty, which
// the service gives its default.
func (in *identityProviderClaimsInput) mapping() *domain.ClaimMapping {
	if in == nil {
		return nil
	}
	return &domain.ClaimMapping{Email: deref(in.Email), EmailVerified: deref(in.EmailVerified), Name: deref(in.Name)}
}

func (r *resolver) SetIdentityProvider(ctx context.Context, args struct {
	TenantID             graphql.ID
	Provider             string
	Input                identityProviderInput
	IfMatch, IfNoneMatch *string
}) (*identityProvider, error) {
	tenantID, m, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	if _, err := (condition{IfMatch: args.IfMatch, IfNoneMatch: args.IfNoneMatch}).apply(&m); err != nil {
		return nil, err
	}
	in := args.Input
	v, err := r.svc.SetIdentityProvider(ctx, tenantID, args.Provider, service.IdentityProviderInput{
		ClientID: in.ClientID, ClientSecret: in.ClientSecret, Enabled: in.Enabled, AllowSignUp: in.AllowSignUp,
		AllowedDomains: in.AllowedDomains, Issuer: in.Issuer, Scopes: in.Scopes, ClaimMapping: in.ClaimMapping.mapping(),
		TrustEmailVerified: in.TrustEmailVerified, DisplayName: in.DisplayName}, m)
	if err != nil {
		return nil, err
	}
	return newIdentityProvider(v), nil
}

func (r *resolver) IdentityProviders(ctx context.Context, args struct{ TenantID graphql.ID }) (*[]*identityProvider, error) {
	tenantID, _, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	vs, err := r.svc.ListIdentityProviders(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := make([]*identityProvider, len(vs))
	for i := range vs {
		out[i] = newIdentityProvider(&vs[i])
	}
	return &out, nil
}

func (r *resolver) DeleteIdentityProvider(ctx context.Context, args struct {
	TenantID graphql.ID
	Provider string
}) (*bool, error) {
	tenantID, m, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	return done(r.svc.DeleteIdentityProvider(ctx, tenantID, args.Provider, m))
}
