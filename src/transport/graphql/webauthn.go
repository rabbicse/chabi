package graphqlapi

import (
	"bytes"
	"context"
	"encoding/json"

	graphql "github.com/graph-gophers/graphql-go"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

// Security keys (WebAuthn) as a second factor, as REST serves them under
// /api/v1/users/me/mfa/webauthn and /api/v1/auth/login/mfa/webauthn. While no
// verifier is wired, every field here, and every WebAuthn argument of
// loginMfa and authorize, fails with not_found before anything else is
// checked (after the rate limit, as REST's middleware runs first).
//
// Credentials and options travel as JSON strings. Nothing here may be logged:
// credentials, options, challenges, registration IDs.

func (r *resolver) webauthnOn() error {
	if !r.svc.WebAuthnEnabled() {
		return domain.ErrNotFound
	}
	return nil
}

// keyCredential is a credential argument. A JSON null, or nothing, is no
// credential.
func keyCredential(s *string) []byte {
	raw := []byte(deref(s))
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	return raw
}

// credential returns the credential argument, or not_found when either
// WebAuthn argument is present while WebAuthn is off.
func (r *resolver) credential(challengeID, credential *string) ([]byte, error) {
	cred := keyCredential(credential)
	if deref(challengeID) != "" || cred != nil {
		if err := r.webauthnOn(); err != nil {
			return nil, err
		}
	}
	return cred, nil
}

// webauthnUser applies the credential rate limit, answers not_found while
// WebAuthn is off, then identifies the user.
func (r *resolver) webauthnUser(ctx context.Context) (*service.Principal, service.Meta, error) {
	if _, err := r.throttled(ctx); err != nil {
		return nil, service.Meta{}, err
	}
	if err := r.webauthnOn(); err != nil {
		return nil, service.Meta{}, err
	}
	return r.user(ctx)
}

// optionsJSON is a set of options as the JSON string the browser needs.
func optionsJSON(v any) (string, error) {
	b, err := json.Marshal(v)
	return string(b), err
}

func (r *resolver) MyWebauthnCredentials(ctx context.Context) (*[]*webauthnCredential, error) {
	p, _, err := r.webauthnUser(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := r.svc.ListWebAuthnKeys(ctx, p)
	if err != nil {
		return nil, err
	}
	out := make([]*webauthnCredential, 0, len(keys))
	for _, k := range keys {
		out = append(out, newWebauthnCredential(k))
	}
	return &out, nil
}

func (r *resolver) BeginWebauthnRegistration(ctx context.Context, args struct{ Password, MfaCode string }) (*webauthnRegistration, error) {
	p, m, err := r.webauthnUser(ctx)
	if err != nil {
		return nil, err
	}
	reg, err := r.svc.BeginWebAuthnRegistration(ctx, p, args.Password, args.MfaCode, m)
	if err != nil {
		return nil, err
	}
	opts, err := optionsJSON(reg.PublicKey)
	if err != nil {
		return nil, err
	}
	return &webauthnRegistration{RegistrationID: reg.RegistrationID, PublicKey: opts, ExpiresIn: i32(int64(reg.ExpiresIn))}, nil
}

func (r *resolver) ConfirmWebauthnRegistration(ctx context.Context, args struct {
	RegistrationID, Name, Credential string
}) (*webauthnCredential, error) {
	p, m, err := r.webauthnUser(ctx)
	if err != nil {
		return nil, err
	}
	key, err := r.svc.ConfirmWebAuthnRegistration(ctx, p, args.RegistrationID, args.Name, keyCredential(&args.Credential), m)
	if err != nil {
		return nil, err
	}
	return newWebauthnCredential(*key), nil
}

func (r *resolver) RemoveWebauthnCredential(ctx context.Context, args struct {
	ID       graphql.ID
	Password string
}) (*bool, error) {
	p, m, err := r.webauthnUser(ctx)
	if err != nil {
		return nil, err
	}
	return done(r.svc.RemoveWebAuthnKey(ctx, p, string(args.ID), args.Password, m))
}

// BeginWebauthnLogin authenticates the application as loginMfa does.
func (r *resolver) BeginWebauthnLogin(ctx context.Context, args struct {
	clientArgs
	MfaToken string
}) (*webauthnLoginChallenge, error) {
	c, err := r.throttled(ctx)
	if err != nil {
		return nil, err
	}
	if err := r.webauthnOn(); err != nil {
		return nil, err
	}
	app, err := r.client(ctx, c, args.clientArgs, false)
	if err != nil {
		return nil, err
	}
	start, err := r.svc.BeginWebAuthnLogin(ctx, app, args.MfaToken, c.meta)
	if err != nil {
		return nil, err
	}
	opts, err := optionsJSON(start.PublicKey)
	if err != nil {
		return nil, err
	}
	return &webauthnLoginChallenge{ChallengeID: start.ChallengeID, PublicKey: opts, ExpiresIn: i32(int64(start.ExpiresIn))}, nil
}
