package graphqlapi

import (
	"context"

	graphql "github.com/graph-gophers/graphql-go"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

// Passkeys (new, not independently reviewed), as REST serves them under
// /api/v1/users/me/passkeys, /api/v1/auth/passkey/ and the tenant's user
// passkeys. Every field here, and every passkey argument of authorize, fails
// with not_found unless CHABI_PASSKEYS is set, before anything else is
// checked (after the rate limit, as REST's middleware runs first). A passkey
// satisfies MFA: no field here asks for an MFA code, except adding one while
// the user has MFA.
//
// Credentials and options travel as JSON strings. Nothing here may be logged:
// credentials, options, challenges, registration or challenge IDs.

func (r *resolver) passkeysOn() error {
	if !r.svc.PasskeysEnabled() {
		return domain.ErrNotFound
	}
	return nil
}

// passkeyCredential returns the credential argument, or not_found when either
// passkey argument is present while passkeys are off.
func (r *resolver) passkeyCredential(challengeID, credential *string) ([]byte, error) {
	cred := keyCredential(credential)
	if deref(challengeID) != "" || cred != nil {
		if err := r.passkeysOn(); err != nil {
			return nil, err
		}
	}
	return cred, nil
}

// passkeyUser applies the credential rate limit, answers not_found while
// passkeys are off, then identifies the user.
func (r *resolver) passkeyUser(ctx context.Context) (*service.Principal, service.Meta, error) {
	if _, err := r.throttled(ctx); err != nil {
		return nil, service.Meta{}, err
	}
	if err := r.passkeysOn(); err != nil {
		return nil, service.Meta{}, err
	}
	return r.user(ctx)
}

func (r *resolver) MyPasskeys(ctx context.Context) (*[]*passkey, error) {
	p, _, err := r.passkeyUser(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := r.svc.ListMyPasskeys(ctx, p)
	if err != nil {
		return nil, err
	}
	return newPasskeys(keys), nil
}

func (r *resolver) BeginPasskeyRegistration(ctx context.Context, args struct {
	Password string
	MfaCode  *string
}) (*passkeyRegistration, error) {
	p, m, err := r.passkeyUser(ctx)
	if err != nil {
		return nil, err
	}
	reg, err := r.svc.BeginPasskeyRegistration(ctx, p, args.Password, deref(args.MfaCode), m)
	if err != nil {
		return nil, err
	}
	opts, err := optionsJSON(reg.PublicKey)
	if err != nil {
		return nil, err
	}
	return &passkeyRegistration{RegistrationID: reg.RegistrationID, PublicKey: opts, ExpiresIn: i32(int64(reg.ExpiresIn))}, nil
}

func (r *resolver) ConfirmPasskeyRegistration(ctx context.Context, args struct {
	RegistrationID, Name, Credential string
}) (*passkey, error) {
	p, m, err := r.passkeyUser(ctx)
	if err != nil {
		return nil, err
	}
	key, err := r.svc.ConfirmPasskeyRegistration(ctx, p, args.RegistrationID, args.Name, keyCredential(&args.Credential), m)
	if err != nil {
		return nil, err
	}
	return newPasskey(*key), nil
}

func (r *resolver) RemovePasskey(ctx context.Context, args struct {
	ID       graphql.ID
	Password string
}) (*bool, error) {
	p, m, err := r.passkeyUser(ctx)
	if err != nil {
		return nil, err
	}
	return done(r.svc.RemoveMyPasskey(ctx, p, string(args.ID), args.Password, m))
}

// BeginPasskeyLogin authenticates the application as beginWebauthnLogin does.
func (r *resolver) BeginPasskeyLogin(ctx context.Context, args struct{ clientArgs }) (*passkeyLoginChallenge, error) {
	c, err := r.throttled(ctx)
	if err != nil {
		return nil, err
	}
	if err := r.passkeysOn(); err != nil {
		return nil, err
	}
	app, err := r.client(ctx, c, args.clientArgs, false)
	if err != nil {
		return nil, err
	}
	start, err := r.svc.BeginPasskeyLogin(ctx, app, c.meta)
	if err != nil {
		return nil, err
	}
	opts, err := optionsJSON(start.PublicKey)
	if err != nil {
		return nil, err
	}
	return &passkeyLoginChallenge{ChallengeID: start.ChallengeID, PublicKey: opts, ExpiresIn: i32(int64(start.ExpiresIn))}, nil
}

// FinishPasskeyLogin answers as login does.
func (r *resolver) FinishPasskeyLogin(ctx context.Context, args struct {
	clientArgs
	ChallengeID, Credential string
	DeviceToken             *string
}) (*loginResult, error) {
	c, err := r.throttled(ctx)
	if err != nil {
		return nil, err
	}
	if err := r.passkeysOn(); err != nil {
		return nil, err
	}
	app, err := r.client(ctx, c, args.clientArgs, false)
	if err != nil {
		return nil, err
	}
	t, u, err := r.svc.FinishPasskeyLogin(ctx, app, args.ChallengeID, keyCredential(&args.Credential),
		signInMeta(c.meta, args.DeviceToken, nil))
	if err != nil {
		return nil, err
	}
	return &loginResult{Tokens: newTokens(t, ""), User: newUser(u), Device: newDeviceGrant(t.Device)}, nil
}

func (r *resolver) UserPasskeys(ctx context.Context, args struct{ TenantID, UserID graphql.ID }) (*[]*passkey, error) {
	if err := r.passkeysOn(); err != nil {
		return nil, err
	}
	tenantID, _, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	keys, err := r.svc.ListUserPasskeys(ctx, tenantID, string(args.UserID))
	if err != nil {
		return nil, err
	}
	return newPasskeys(keys), nil
}

func (r *resolver) RemoveUserPasskey(ctx context.Context, args struct{ TenantID, UserID, PasskeyID graphql.ID }) (*bool, error) {
	if err := r.passkeysOn(); err != nil {
		return nil, err
	}
	tenantID, m, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	return done(r.svc.RemoveUserPasskey(ctx, tenantID, string(args.UserID), string(args.PasskeyID), m))
}
