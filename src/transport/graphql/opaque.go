package graphqlapi

import (
	"context"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/service"
)

// OPAQUE sign-up, sign-in, reset and switch (experimental, off by default, not
// independently reviewed), as REST serves them under /api/v1/auth/opaque/ and
// /api/v1/users/me/opaque/. Every field here, and every OPAQUE argument of
// authorize, fails with not_found unless CHABI_OPAQUE_KEY is set, before
// anything else is checked (after the rate limit, as REST's middleware runs
// first): while OPAQUE is off, neither the caller nor the values of the
// arguments change the answer. (A document that the engine refuses is
// invalid_query, on or off.)
//
// Protocol messages and records travel as text, in the form REST uses:
// base64url. An argument may carry correct padding; an answer never does. Any
// other argument is invalid_input before the service is called, so a bad ke3
// does not use the sign-in up.
//
// Nothing here may be logged: ke1, ke2, ke3, registration requests and
// responses, records, login or registration IDs, reset tokens.

func (r *resolver) opaqueOn() error {
	if !r.svc.OPAQUEEnabled() {
		return domain.ErrNotFound
	}
	return nil
}

// opaqueClient applies the credential rate limit, answers not_found while
// OPAQUE is off, then authenticates the application as login does.
func (r *resolver) opaqueClient(ctx context.Context, a clientArgs) (*caller, *domain.Application, error) {
	c, err := r.throttled(ctx)
	if err != nil {
		return nil, nil, err
	}
	if err := r.opaqueOn(); err != nil {
		return nil, nil, err
	}
	app, err := r.client(ctx, c, a, false)
	if err != nil {
		return nil, nil, err
	}
	return c, app, nil
}

// opaqueUser applies the credential rate limit, answers not_found while OPAQUE
// is off, then identifies the user.
func (r *resolver) opaqueUser(ctx context.Context) (*service.Principal, service.Meta, error) {
	if _, err := r.throttled(ctx); err != nil {
		return nil, service.Meta{}, err
	}
	if err := r.opaqueOn(); err != nil {
		return nil, service.Meta{}, err
	}
	return r.user(ctx)
}

// opaqueBytes decodes the binary argument named arg, in the text form of
// pake.DecodeText.
func opaqueBytes(arg, value string) ([]byte, error) {
	b, ok := pake.DecodeText(value)
	if !ok {
		return nil, domain.E(domain.KindInvalid, "invalid_input", arg+" must be base64url (RFC 4648 section 5) without padding")
	}
	return b, nil
}

// opaqueProof returns the ke3 argument of authorize, or not_found when either
// OPAQUE argument is present while OPAQUE is off. An empty argument counts as
// not sent; the service refuses one without the other.
func (r *resolver) opaqueProof(loginID, ke3 *string) ([]byte, error) {
	if deref(loginID) == "" && deref(ke3) == "" {
		return nil, nil
	}
	if err := r.opaqueOn(); err != nil {
		return nil, err
	}
	return opaqueBytes("ke3", deref(ke3))
}

// StartOpaqueLogin is the first sign-in request. Its errors, account_locked
// included, are those of login.
func (r *resolver) StartOpaqueLogin(ctx context.Context, args struct {
	clientArgs
	Email, KE1 string
}) (*opaqueLoginStart, error) {
	c, app, err := r.opaqueClient(ctx, args.clientArgs)
	if err != nil {
		return nil, err
	}
	ke1, err := opaqueBytes("ke1", args.KE1)
	if err != nil {
		return nil, err
	}
	start, err := r.svc.OPAQUELoginStart(ctx, app, args.Email, ke1, c.meta)
	if err != nil {
		return nil, err
	}
	return &opaqueLoginStart{LoginID: start.LoginID, KE2: pake.EncodeText(start.KE2), ExpiresIn: i32(int64(start.ExpiresIn))}, nil
}

// FinishOpaqueLogin answers as login does.
func (r *resolver) FinishOpaqueLogin(ctx context.Context, args struct {
	clientArgs
	LoginID, KE3 string
	DeviceToken  *string
}) (*loginResult, error) {
	c, app, err := r.opaqueClient(ctx, args.clientArgs)
	if err != nil {
		return nil, err
	}
	ke3, err := opaqueBytes("ke3", args.KE3)
	if err != nil {
		return nil, err
	}
	t, u, err := r.svc.OPAQUELoginFinish(ctx, app, args.LoginID, ke3, signInMeta(c.meta, args.DeviceToken, nil))
	if err != nil {
		return nil, err
	}
	return &loginResult{Tokens: newTokens(t, ""), User: newUser(u), Device: newDeviceGrant(t.Device)}, nil
}

// StartOpaqueRegister is the first sign-up request.
func (r *resolver) StartOpaqueRegister(ctx context.Context, args struct {
	clientArgs
	Email               string
	Name                *string
	Fields              *fieldValues
	RegistrationRequest string
}) (*opaqueRegistration, error) {
	c, app, err := r.opaqueClient(ctx, args.clientArgs)
	if err != nil {
		return nil, err
	}
	request, err := opaqueBytes("registrationRequest", args.RegistrationRequest)
	if err != nil {
		return nil, err
	}
	reg, err := r.svc.OPAQUESignUpStart(ctx, app, service.OPAQUESignUpInput{Email: args.Email, Name: deref(args.Name), Fields: deref(args.Fields)}, request, c.meta)
	if err != nil {
		return nil, err
	}
	return newOpaqueRegistration(reg), nil
}

// FinishOpaqueRegister creates the user and answers as register does.
func (r *resolver) FinishOpaqueRegister(ctx context.Context, args struct {
	clientArgs
	RegistrationID, Record string
}) (*user, error) {
	c, app, err := r.opaqueClient(ctx, args.clientArgs)
	if err != nil {
		return nil, err
	}
	record, err := opaqueBytes("record", args.Record)
	if err != nil {
		return nil, err
	}
	u, err := r.svc.OPAQUESignUpFinish(ctx, app, args.RegistrationID, record, c.meta)
	if err != nil {
		return nil, err
	}
	return newUser(u), nil
}

// StartOpaqueReset is the first request of a password reset with a reset
// token. The token is not used up until the finish.
func (r *resolver) StartOpaqueReset(ctx context.Context, args struct {
	clientArgs
	Token, RegistrationRequest string
}) (*opaqueRegistration, error) {
	c, app, err := r.opaqueClient(ctx, args.clientArgs)
	if err != nil {
		return nil, err
	}
	request, err := opaqueBytes("registrationRequest", args.RegistrationRequest)
	if err != nil {
		return nil, err
	}
	reg, err := r.svc.OPAQUEResetStart(ctx, app, args.Token, request, c.meta)
	if err != nil {
		return nil, err
	}
	return newOpaqueRegistration(reg), nil
}

// FinishOpaqueReset answers as resetPassword does. Like it, it authenticates
// no application: the token is enough.
func (r *resolver) FinishOpaqueReset(ctx context.Context, args struct {
	Token, RegistrationID, Record string
}) (*bool, error) {
	c, err := r.throttled(ctx)
	if err != nil {
		return nil, err
	}
	if err := r.opaqueOn(); err != nil {
		return nil, err
	}
	record, err := opaqueBytes("record", args.Record)
	if err != nil {
		return nil, err
	}
	return done(r.svc.OPAQUEResetFinish(ctx, args.Token, args.RegistrationID, record, c.meta))
}

// StartOpaqueSwitch is the first request of registering a new record for the
// signed-in user.
func (r *resolver) StartOpaqueSwitch(ctx context.Context, args struct{ RegistrationRequest string }) (*opaqueRegistration, error) {
	p, m, err := r.opaqueUser(ctx)
	if err != nil {
		return nil, err
	}
	request, err := opaqueBytes("registrationRequest", args.RegistrationRequest)
	if err != nil {
		return nil, err
	}
	reg, err := r.svc.OPAQUERegisterStart(ctx, p, request, m)
	if err != nil {
		return nil, err
	}
	return newOpaqueRegistration(reg), nil
}

// FinishOpaqueSwitch answers as changePassword does.
func (r *resolver) FinishOpaqueSwitch(ctx context.Context, args struct{ RegistrationID, Record string }) (*bool, error) {
	p, m, err := r.opaqueUser(ctx)
	if err != nil {
		return nil, err
	}
	record, err := opaqueBytes("record", args.Record)
	if err != nil {
		return nil, err
	}
	return done(r.svc.OPAQUERegisterFinish(ctx, p, args.RegistrationID, record, m))
}
