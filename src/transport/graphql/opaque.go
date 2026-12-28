package graphqlapi

import (
	"context"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/pake"
)

// OPAQUE sign-up and sign-in (experimental, off by default, not independently
// reviewed), as REST serves them under /api/v1/auth/opaque/. Every field here
// fails with not_found unless CHABI_OPAQUE_KEY is set, before anything else is
// checked (after the rate limit, as REST's middleware runs first): not even
// wrong application credentials show that the server knows the field.
//
// Protocol messages and records travel as text, in the form REST uses:
// base64url without padding, which an argument may have and an answer never
// does. An argument that is anything else is invalid_input before the service
// is called, so a bad ke3 does not use the sign-in up.
//
// Nothing here may be logged: ke1, ke2, ke3, registration requests and
// responses, records, login or registration IDs.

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

// opaqueBytes decodes the binary argument named arg, in the text form of
// pake.DecodeText.
func opaqueBytes(arg, value string) ([]byte, error) {
	b, ok := pake.DecodeText(value)
	if !ok {
		return nil, domain.E(domain.KindInvalid, "invalid_input", arg+" must be base64url (RFC 4648 section 5) without padding")
	}
	return b, nil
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
	reg, err := r.svc.OPAQUESignUpStart(ctx, app, args.Email, deref(args.Name), request, c.meta)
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
