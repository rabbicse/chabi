package graphqlapi

import (
	"context"

	graphql "github.com/graph-gophers/graphql-go"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

// OAuth 2.0: the fields REST serves under /api/v1/oauth/. Each one is rate
// limited per field (see resolver.throttled).

type authorizeInput struct {
	ClientID, RedirectURI              string
	ResponseType, State, Scope, Nonce  *string
	Prompt                             *string
	MaxAge                             *int32
	CodeChallenge, CodeChallengeMethod string
	Email, Password                    *string
	MfaToken, MfaCode                  *string
	EnrollmentToken                    *string
	WebauthnChallengeID                *string
	WebauthnCredential                 *string
	PasskeyChallengeID                 *string
	PasskeyCredential                  *string
	OpaqueLoginID, KE3                 *string
	ExternalState, ExternalCode        *string
	DeviceToken                        *string
	RememberDevice                     *bool
}

// Authorize checks the user's credentials and issues an authorization code.
// The application is named, not authenticated: the code is bound to its
// registered redirect URI and to the PKCE challenge.
func (r *resolver) Authorize(ctx context.Context, args struct{ Input authorizeInput }) (*authorization, error) {
	c, err := r.throttled(ctx)
	if err != nil {
		return nil, err
	}
	in := args.Input
	cred, err := r.credential(in.WebauthnChallengeID, in.WebauthnCredential)
	if err != nil {
		return nil, err
	}
	passkey, err := r.passkeyCredential(in.PasskeyChallengeID, in.PasskeyCredential)
	if err != nil {
		return nil, err
	}
	ke3, err := r.opaqueProof(in.OpaqueLoginID, in.KE3)
	if err != nil {
		return nil, err
	}
	var maxAge *int64
	if in.MaxAge != nil {
		v := int64(*in.MaxAge)
		maxAge = &v
	}
	res, err := r.svc.AuthorizeUser(ctx, service.AuthorizeRequest{
		ClientID: in.ClientID, RedirectURI: in.RedirectURI, ResponseType: deref(in.ResponseType),
		State: deref(in.State), Scope: deref(in.Scope), Nonce: deref(in.Nonce),
		Prompt: deref(in.Prompt), MaxAge: maxAge,
		CodeChallenge: in.CodeChallenge, CodeChallengeMethod: in.CodeChallengeMethod,
	}, service.SignInInput{Email: deref(in.Email), Password: deref(in.Password),
		MFAToken: deref(in.MfaToken), MFACode: deref(in.MfaCode), EnrollmentToken: deref(in.EnrollmentToken),
		OPAQUELoginID: deref(in.OpaqueLoginID), KE3: ke3,
		ExternalState: deref(in.ExternalState), ExternalCode: deref(in.ExternalCode),
		WebAuthnChallengeID: deref(in.WebauthnChallengeID), WebAuthnCredential: cred,
		PasskeyChallengeID: deref(in.PasskeyChallengeID), PasskeyCredential: passkey}, c.origin, signInMeta(c.meta, in.DeviceToken, in.RememberDevice))
	if err != nil {
		return nil, err
	}
	return &authorization{Code: res.Code, State: optional(res.State), RedirectURI: res.RedirectURI, RedirectTo: res.RedirectTo,
		ExpiresIn: i32(res.ExpiresIn), Iss: res.Issuer, Device: newDeviceGrant(res.Device), RecoveryCodes: optionalList(res.RecoveryCodes)}, nil
}

// The values of the GrantType enum.
const (
	grantAuthorizationCode = "AUTHORIZATION_CODE"
	grantRefreshToken      = "REFRESH_TOKEN"
	grantClientCredentials = "CLIENT_CREDENTIALS"
)

type tokenInput struct {
	clientArgs
	GrantType                       string
	Code, RedirectURI, CodeVerifier *string
	RefreshToken                    *string
	Scope                           *string
}

// Token is the token endpoint. Confidential applications authenticate with
// their secret; public ones are identified by client ID and protected by
// PKCE. Only the client credentials grant insists on a secret.
func (r *resolver) Token(ctx context.Context, args struct{ Input tokenInput }) (*tokens, error) {
	c, err := r.throttled(ctx)
	if err != nil {
		return nil, err
	}
	in := args.Input
	app, err := r.client(ctx, c, in.clientArgs, in.GrantType == grantClientCredentials)
	if err != nil {
		return nil, err
	}
	var (
		t     *service.Tokens
		scope string
	)
	switch in.GrantType {
	case grantAuthorizationCode:
		t, scope, err = r.svc.ExchangeCode(ctx, app, deref(in.Code), deref(in.RedirectURI), deref(in.CodeVerifier), c.meta)
		err = service.GrantError(err)
	case grantRefreshToken:
		t, err = r.svc.Refresh(ctx, app, deref(in.RefreshToken), c.meta)
		err = service.GrantError(err)
	case grantClientCredentials:
		t, scope, err = r.svc.ClientCredentialsGrant(ctx, app, deref(in.Scope), c.meta)
	default:
		err = domain.Invalid("grantType", "is not a supported grant")
	}
	if err != nil {
		return nil, err
	}
	return newTokens(t, scope), nil
}

// RevokeToken ends the session behind a refresh token or an access token of
// the calling application. The service decides what the token is and whose;
// a token it does not revoke is answered like one it does.
func (r *resolver) RevokeToken(ctx context.Context, args struct {
	clientArgs
	Token         string
	TokenTypeHint *string
}) (*bool, error) {
	c, err := r.throttled(ctx)
	if err != nil {
		return nil, err
	}
	app, err := r.oauthClient(ctx, c, args.clientArgs, false)
	if err != nil {
		return nil, err
	}
	return done(r.svc.RevokeToken(ctx, app, args.Token, deref(args.TokenTypeHint), c.meta))
}

// Userinfo returns the OpenID Connect claims about the user behind the
// bearer access token.
func (r *resolver) Userinfo(ctx context.Context) (*userInfo, error) {
	c, err := r.throttled(ctx)
	if err != nil {
		return nil, err
	}
	p, _, err := r.gate.User(ctx, c.bearer, c.meta)
	if err != nil {
		return nil, err
	}
	info, err := r.svc.UserInfo(ctx, p)
	if err != nil {
		return nil, err
	}
	out := &userInfo{Sub: graphql.ID(info.Subject), Email: optional(info.Email), EmailVerified: info.EmailVerified, Name: optional(info.Name)}
	if len(info.Fields) > 0 {
		out.Fields = (*fieldValues)(&info.Fields)
	}
	return out, nil
}
