package grpcapi

import (
	"context"
	"encoding/json"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// Security keys (WebAuthn) as a second factor, as REST serves them under
// /api/v1/users/me/mfa/webauthn and /api/v1/auth/login/mfa/webauthn. While no
// verifier is wired, every RPC here, and every WebAuthn field of LoginMFA and
// Authorize, fails with not_found before anything else is checked (after the
// rate limit, which is an interceptor, as REST's middleware runs first).
//
// Credentials and options travel as JSON strings. Nothing here may be logged.

func (a *api) webauthnOn() error {
	if !a.svc.WebAuthnEnabled() {
		return domain.ErrNotFound
	}
	return nil
}

// keyCredential is a credential field. Empty, or a JSON null, is no credential.
func keyCredential(s string) []byte {
	if s == "" || s == "null" {
		return nil
	}
	return []byte(s)
}

// credential returns the credential field, or not_found when either WebAuthn
// field is present while WebAuthn is off.
func (a *api) credential(challengeID, credential string) ([]byte, error) {
	cred := keyCredential(credential)
	if challengeID != "" || cred != nil {
		if err := a.webauthnOn(); err != nil {
			return nil, err
		}
	}
	return cred, nil
}

// webauthnUser answers not_found while WebAuthn is off, then identifies the user.
func (a *api) webauthnUser(ctx context.Context) (*service.Principal, service.Meta, error) {
	if err := a.webauthnOn(); err != nil {
		return nil, service.Meta{}, err
	}
	return a.user(ctx)
}

func credentialMsg(k service.WebAuthnKey) *chabipb.WebAuthnCredential {
	return &chabipb.WebAuthnCredential{Id: k.ID, Name: k.Name, CreatedAt: timestamp(k.CreatedAt),
		LastUsedAt: optionalTimestamp(k.LastUsedAt), BackedUp: k.BackedUp}
}

func (a *api) ListMyWebAuthnCredentials(ctx context.Context, _ *chabipb.ListMyWebAuthnCredentialsRequest) (*chabipb.ListMyWebAuthnCredentialsResponse, error) {
	p, _, err := a.webauthnUser(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := a.svc.ListWebAuthnKeys(ctx, p)
	if err != nil {
		return nil, err
	}
	return &chabipb.ListMyWebAuthnCredentialsResponse{Credentials: each(keys, credentialMsg)}, nil
}

func (a *api) BeginWebAuthnRegistration(ctx context.Context, req *chabipb.BeginWebAuthnRegistrationRequest) (*chabipb.BeginWebAuthnRegistrationResponse, error) {
	p, m, err := a.webauthnUser(ctx)
	if err != nil {
		return nil, err
	}
	reg, err := a.svc.BeginWebAuthnRegistration(ctx, p, req.GetPassword(), req.GetMfaCode(), m)
	if err != nil {
		return nil, err
	}
	opts, err := json.Marshal(reg.PublicKey)
	if err != nil {
		return nil, err
	}
	return &chabipb.BeginWebAuthnRegistrationResponse{RegistrationId: reg.RegistrationID, PublicKeyJson: string(opts),
		ExpiresIn: int64(reg.ExpiresIn)}, nil
}

func (a *api) ConfirmWebAuthnRegistration(ctx context.Context, req *chabipb.ConfirmWebAuthnRegistrationRequest) (*chabipb.ConfirmWebAuthnRegistrationResponse, error) {
	p, m, err := a.webauthnUser(ctx)
	if err != nil {
		return nil, err
	}
	key, err := a.svc.ConfirmWebAuthnRegistration(ctx, p, req.GetRegistrationId(), req.GetName(), keyCredential(req.GetCredentialJson()), m)
	if err != nil {
		return nil, err
	}
	return &chabipb.ConfirmWebAuthnRegistrationResponse{Credential: credentialMsg(*key)}, nil
}

func (a *api) RemoveWebAuthnCredential(ctx context.Context, req *chabipb.RemoveWebAuthnCredentialRequest) (*chabipb.RemoveWebAuthnCredentialResponse, error) {
	p, m, err := a.webauthnUser(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.svc.RemoveWebAuthnKey(ctx, p, req.GetId(), req.GetPassword(), m); err != nil {
		return nil, err
	}
	return &chabipb.RemoveWebAuthnCredentialResponse{}, nil
}

// BeginWebAuthnLogin authenticates the application as LoginMFA does.
func (a *api) BeginWebAuthnLogin(ctx context.Context, req *chabipb.BeginWebAuthnLoginRequest) (*chabipb.BeginWebAuthnLoginResponse, error) {
	if err := a.webauthnOn(); err != nil {
		return nil, err
	}
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	start, err := a.svc.BeginWebAuthnLogin(ctx, app, req.GetMfaToken(), meta(ctx))
	if err != nil {
		return nil, err
	}
	opts, err := json.Marshal(start.PublicKey)
	if err != nil {
		return nil, err
	}
	return &chabipb.BeginWebAuthnLoginResponse{ChallengeId: start.ChallengeID, PublicKeyJson: string(opts), ExpiresIn: int64(start.ExpiresIn)}, nil
}
