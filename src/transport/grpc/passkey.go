package grpcapi

import (
	"context"
	"encoding/json"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// Passkeys (new, not independently reviewed), as REST serves them under
// /api/v1/users/me/passkeys, /api/v1/auth/passkey/ and the tenant's user
// passkeys. Every RPC here, and every passkey field of Authorize, fails with
// not_found unless CHABI_PASSKEYS is set, before anything else is checked
// (after the rate limit, which is an interceptor, as REST's middleware runs
// first). A passkey satisfies MFA: no RPC here asks for an MFA code, except
// adding one while the user has MFA.
//
// Credentials and options travel as JSON strings. Nothing here may be logged:
// credentials, options, challenges, registration or challenge IDs.

func (a *api) passkeysOn() error {
	if !a.svc.PasskeysEnabled() {
		return domain.ErrNotFound
	}
	return nil
}

// passkeyCredential returns the credential field, or not_found when either
// passkey field is present while passkeys are off.
func (a *api) passkeyCredential(challengeID, credential string) ([]byte, error) {
	cred := keyCredential(credential)
	if challengeID != "" || cred != nil {
		if err := a.passkeysOn(); err != nil {
			return nil, err
		}
	}

	return cred, nil
}

// passkeyUser answers not_found while passkeys are off, then identifies the user.
func (a *api) passkeyUser(ctx context.Context) (*service.Principal, service.Meta, error) {
	if err := a.passkeysOn(); err != nil {
		return nil, service.Meta{}, err
	}
	return a.user(ctx)
}

func passkeyMsg(k service.PasskeyView) *chabipb.Passkey {
	return &chabipb.Passkey{Id: k.ID, Name: k.Name, CreatedAt: timestamp(k.CreatedAt),
		LastUsedAt: optionalTimestamp(k.LastUsedAt), BackedUp: k.BackedUp}
}

// New, not independently reviewed; NOT_FOUND unless CHABI_PASSKEYS is set.
func (a *api) ListMyPasskeys(ctx context.Context, _ *chabipb.ListMyPasskeysRequest) (*chabipb.ListMyPasskeysResponse, error) {
	p, _, err := a.passkeyUser(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := a.svc.ListMyPasskeys(ctx, p)
	if err != nil {
		return nil, err
	}
	return &chabipb.ListMyPasskeysResponse{Passkeys: each(keys, passkeyMsg)}, nil
}

// New, not independently reviewed; NOT_FOUND unless CHABI_PASSKEYS is set.
func (a *api) BeginPasskeyRegistration(ctx context.Context, req *chabipb.BeginPasskeyRegistrationRequest) (*chabipb.BeginPasskeyRegistrationResponse, error) {
	p, m, err := a.passkeyUser(ctx)
	if err != nil {
		return nil, err
	}
	reg, err := a.svc.BeginPasskeyRegistration(ctx, p, req.GetPassword(), req.GetMfaCode(), m)
	if err != nil {
		return nil, err
	}
	opts, err := json.Marshal(reg.PublicKey)
	if err != nil {
		return nil, err
	}
	return &chabipb.BeginPasskeyRegistrationResponse{RegistrationId: reg.RegistrationID, PublicKeyJson: string(opts),
		ExpiresIn: int64(reg.ExpiresIn)}, nil
}

// New, not independently reviewed; NOT_FOUND unless CHABI_PASSKEYS is set.
func (a *api) ConfirmPasskeyRegistration(ctx context.Context, req *chabipb.ConfirmPasskeyRegistrationRequest) (*chabipb.ConfirmPasskeyRegistrationResponse, error) {
	p, m, err := a.passkeyUser(ctx)
	if err != nil {
		return nil, err
	}
	key, err := a.svc.ConfirmPasskeyRegistration(ctx, p, req.GetRegistrationId(), req.GetName(), keyCredential(req.GetCredentialJson()), m)
	if err != nil {
		return nil, err
	}
	return &chabipb.ConfirmPasskeyRegistrationResponse{Passkey: passkeyMsg(*key)}, nil
}

// New, not independently reviewed; NOT_FOUND unless CHABI_PASSKEYS is set.
func (a *api) RemovePasskey(ctx context.Context, req *chabipb.RemovePasskeyRequest) (*chabipb.RemovePasskeyResponse, error) {
	p, m, err := a.passkeyUser(ctx)
	if err != nil {
		return nil, err
	}
	if err := a.svc.RemoveMyPasskey(ctx, p, req.GetId(), req.GetPassword(), m); err != nil {
		return nil, err
	}
	return &chabipb.RemovePasskeyResponse{}, nil
}

// BeginPasskeyLogin authenticates the application as BeginWebAuthnLogin does.
// New, not independently reviewed; NOT_FOUND unless CHABI_PASSKEYS is set.
func (a *api) BeginPasskeyLogin(ctx context.Context, req *chabipb.BeginPasskeyLoginRequest) (*chabipb.BeginPasskeyLoginResponse, error) {
	if err := a.passkeysOn(); err != nil {
		return nil, err
	}
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	start, err := a.svc.BeginPasskeyLogin(ctx, app, meta(ctx))
	if err != nil {
		return nil, err
	}
	opts, err := json.Marshal(start.PublicKey)
	if err != nil {
		return nil, err
	}
	return &chabipb.BeginPasskeyLoginResponse{ChallengeId: start.ChallengeID, PublicKeyJson: string(opts), ExpiresIn: int64(start.ExpiresIn)}, nil
}

// FinishPasskeyLogin answers as Login does.
// New, not independently reviewed; NOT_FOUND unless CHABI_PASSKEYS is set.
func (a *api) FinishPasskeyLogin(ctx context.Context, req *chabipb.FinishPasskeyLoginRequest) (*chabipb.FinishPasskeyLoginResponse, error) {
	if err := a.passkeysOn(); err != nil {
		return nil, err
	}
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	tokens, u, err := a.svc.FinishPasskeyLogin(ctx, app, req.GetChallengeId(), keyCredential(req.GetCredentialJson()),
		signInMeta(ctx, req.GetDeviceToken(), false))
	if err != nil {
		return nil, err
	}
	return &chabipb.FinishPasskeyLoginResponse{Tokens: tokensMsg(tokens), User: userMsg(u), Device: deviceGrantMsg(tokens.Device)}, nil
}

// New, not independently reviewed; NOT_FOUND unless CHABI_PASSKEYS is set.
func (a *api) ListUserPasskeys(ctx context.Context, req *chabipb.ListUserPasskeysRequest) (*chabipb.ListUserPasskeysResponse, error) {
	if err := a.passkeysOn(); err != nil {
		return nil, err
	}
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	keys, err := a.svc.ListUserPasskeys(ctx, req.GetTenantId(), req.GetUserId())
	if err != nil {
		return nil, err
	}
	return &chabipb.ListUserPasskeysResponse{Passkeys: each(keys, passkeyMsg)}, nil
}

// New, not independently reviewed; NOT_FOUND unless CHABI_PASSKEYS is set.
func (a *api) RemoveUserPasskey(ctx context.Context, req *chabipb.RemoveUserPasskeyRequest) (*chabipb.RemoveUserPasskeyResponse, error) {
	if err := a.passkeysOn(); err != nil {
		return nil, err
	}
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.RemoveUserPasskey(ctx, req.GetTenantId(), req.GetUserId(), req.GetPasskeyId(), m); err != nil {
		return nil, err
	}
	return &chabipb.RemoveUserPasskeyResponse{}, nil
}
