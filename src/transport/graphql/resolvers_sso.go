package graphqlapi

import (
	"context"

	graphql "github.com/graph-gophers/graphql-go"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

// Single sign-on (not ready to use; not independently reviewed). The rules
// live in the service and the gate; these resolvers only decode and call.

// ssoClient authenticates the sign-in app: HTTP Basic first, then the
// signInClientId and signInClientSecret arguments. The target clientId is
// never used here. A request with an Origin header is refused by the gate
// before any lookup.
func (r *resolver) ssoClient(ctx context.Context, c *caller, id, secret *string) (*domain.Application, error) {
	i, s := deref(id), deref(secret)
	if c.hasBasic {
		i, s = c.basicID, c.basicSecret
	}
	return r.gate.SSOClient(ctx, i, s, c.origin)
}

type ssoAuthorizeInput struct {
	ClientID, RedirectURI              string
	ResponseType, State, Scope, Nonce  *string
	Prompt                             *string
	MaxAge                             *int32
	CodeChallenge, CodeChallengeMethod string
	Email, Password                    *string
	MfaToken, MfaCode                  *string
	EnrollmentToken                    *string
	SsoToken                           *string
	SignInClientID, SignInClientSecret *string
}

func (r *resolver) SsoAuthorize(ctx context.Context, args struct{ Input ssoAuthorizeInput }) (*ssoAuthorization, error) {
	c, err := r.throttled(ctx)
	if err != nil {
		return nil, err
	}
	in := args.Input
	app, err := r.ssoClient(ctx, c, in.SignInClientID, in.SignInClientSecret)
	if err != nil {
		return nil, err
	}
	var maxAge *int64
	if in.MaxAge != nil {
		v := int64(*in.MaxAge)
		maxAge = &v
	}
	res, err := r.svc.SSOAuthorize(ctx, app, service.AuthorizeRequest{
		ClientID: in.ClientID, RedirectURI: in.RedirectURI, ResponseType: deref(in.ResponseType),
		State: deref(in.State), Scope: deref(in.Scope), Nonce: deref(in.Nonce),
		Prompt: deref(in.Prompt), MaxAge: maxAge,
		CodeChallenge: in.CodeChallenge, CodeChallengeMethod: in.CodeChallengeMethod,
	}, service.SSOInput{SSOToken: deref(in.SsoToken), SignIn: service.SignInInput{
		Email: deref(in.Email), Password: deref(in.Password), MFAToken: deref(in.MfaToken), MFACode: deref(in.MfaCode),
		EnrollmentToken: deref(in.EnrollmentToken)}},
		c.origin, c.meta)
	if err != nil {
		return nil, err
	}
	return &ssoAuthorization{Code: res.Code, State: optional(res.State), RedirectURI: res.RedirectURI, RedirectTo: res.RedirectTo,
		ExpiresIn: i32(res.ExpiresIn), Iss: res.Issuer, SsoToken: optional(res.SSOToken),
		AuthTime: ts(res.AuthTime), SsoExpiresAt: ts(res.ExpiresAt), RecoveryCodes: optionalList(res.RecoveryCodes)}, nil
}

func (r *resolver) SsoLogout(ctx context.Context, args struct {
	SsoToken                           string
	SignInClientID, SignInClientSecret *string
}) (bool, error) {
	c, err := r.throttled(ctx)
	if err != nil {
		return false, err
	}
	app, err := r.ssoClient(ctx, c, args.SignInClientID, args.SignInClientSecret)
	if err != nil {
		return false, err
	}
	if err := r.svc.SSOLogout(ctx, app, args.SsoToken, c.origin, c.meta); err != nil {
		return false, err
	}
	return true, nil
}

func (r *resolver) SetTenantSSOApplication(ctx context.Context, args struct{ TenantID, ApplicationID graphql.ID }) (bool, error) {
	m, err := r.root(ctx)
	if err != nil {
		return false, err
	}
	return true, r.svc.SetTenantSSOApplication(ctx, string(args.TenantID), string(args.ApplicationID), m)
}

func (r *resolver) SetApplicationSSO(ctx context.Context, args struct {
	TenantID, ID graphql.ID
	Enabled      bool
}) (bool, error) {
	tenantID, m, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return false, err
	}
	return true, r.svc.SetApplicationSSO(ctx, tenantID, string(args.ID), args.Enabled, m)
}

func (r *resolver) EndUserSSO(ctx context.Context, args struct{ TenantID, UserID graphql.ID }) (bool, error) {
	tenantID, m, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return false, err
	}
	return true, r.svc.EndUserSSO(ctx, tenantID, string(args.UserID), m)
}
