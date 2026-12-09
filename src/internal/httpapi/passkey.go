package httpapi

import (
	"encoding/json"
	"net/http"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/fido"
)

// Passkeys (new, not independently reviewed): sign-in with a discoverable
// WebAuthn credential alone. The routes answer 404 not_found, whatever the
// request, unless CHABI_PASSKEYS is set. Nothing in these requests or answers
// (credentials, options, challenges, registration_id, challenge_id) may be
// logged: the access log has no bodies, and no handler here logs.

// passkeysOn answers 404 not_found while passkeys are off, before the request
// is read, so that nothing about the request changes the answer.
func (a *API) passkeysOn() error {
	if !a.svc.PasskeysEnabled() {
		return domain.ErrNotFound
	}
	return nil
}

// passkeyFields are the fields of a sign-in with a passkey on
// /api/v1/oauth/authorize.
type passkeyFields struct {
	PasskeyChallengeID string          `json:"passkey_challenge_id"`
	PasskeyCredential  json.RawMessage `json:"passkey_credential"`
}

// passkeyCredential returns the credential, or not_found when either field is
// present while passkeys are off.
func (a *API) passkeyCredential(p passkeyFields) ([]byte, error) {
	cred := keyCredential(p.PasskeyCredential)
	if p.PasskeyChallengeID != "" || cred != nil {
		if err := a.passkeysOn(); err != nil {
			return nil, err
		}
	}
	return cred, nil
}

type passkeyRegistrationResponse struct {
	RegistrationID string               `json:"registration_id"`
	PublicKey      fido.CreationOptions `json:"public_key"`
	ExpiresIn      int                  `json:"expires_in"`
}

type passkeyChallengeResponse struct {
	ChallengeID string              `json:"challenge_id"`
	PublicKey   fido.RequestOptions `json:"public_key"`
	ExpiresIn   int                 `json:"expires_in"`
}

// beginPasskey is the first step of adding a passkey.
func (a *API) beginPasskey(w http.ResponseWriter, r *http.Request) error {
	if err := a.passkeysOn(); err != nil {
		return err
	}
	p, m, err := a.user(r)
	if err != nil {
		return err
	}
	var req mfaRequest
	if err := decode(w, r, &req); err != nil {
		return err
	}
	reg, err := a.svc.BeginPasskeyRegistration(r.Context(), p, req.Password, req.MFACode, m)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, passkeyRegistrationResponse{RegistrationID: reg.RegistrationID, PublicKey: reg.PublicKey,
		ExpiresIn: reg.ExpiresIn})
	return nil
}

// confirmPasskey is the second step of adding a passkey.
func (a *API) confirmPasskey(w http.ResponseWriter, r *http.Request) error {
	if err := a.passkeysOn(); err != nil {
		return err
	}
	p, m, err := a.user(r)
	if err != nil {
		return err
	}
	var req struct {
		RegistrationID string          `json:"registration_id"`
		Name           string          `json:"name"`
		Credential     json.RawMessage `json:"credential"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	k, err := a.svc.ConfirmPasskeyRegistration(r.Context(), p, req.RegistrationID, req.Name, keyCredential(req.Credential), m)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusCreated, k)
	return nil
}

func (a *API) listPasskeys(w http.ResponseWriter, r *http.Request) error {
	if err := a.passkeysOn(); err != nil {
		return err
	}
	p, _, err := a.user(r)
	if err != nil {
		return err
	}
	keys, err := a.svc.ListMyPasskeys(r.Context(), p)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, keys)
	return nil
}

func (a *API) removePasskey(w http.ResponseWriter, r *http.Request) error {
	if err := a.passkeysOn(); err != nil {
		return err
	}
	p, m, err := a.user(r)
	if err != nil {
		return err
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	if err := a.svc.RemoveMyPasskey(r.Context(), p, r.PathValue("id"), req.Password, m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// passkeyLoginStart starts a sign-in with a passkey. It authenticates the
// application as /api/v1/auth/login/mfa/webauthn does: a public application
// sends only client_id, from an allowed origin.
func (a *API) passkeyLoginStart(w http.ResponseWriter, r *http.Request) error {
	if err := a.passkeysOn(); err != nil {
		return err
	}
	var req clientFields
	if err := decode(w, r, &req); err != nil {
		return err
	}
	app, err := a.client(r, req.ClientID, req.ClientSecret, false)
	if err != nil {
		return err
	}
	start, err := a.svc.BeginPasskeyLogin(r.Context(), app, metaFrom(r))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, passkeyChallengeResponse{ChallengeID: start.ChallengeID, PublicKey: start.PublicKey,
		ExpiresIn: start.ExpiresIn})
	return nil
}

// passkeyLoginFinish answers as /api/v1/auth/login does.
func (a *API) passkeyLoginFinish(w http.ResponseWriter, r *http.Request) error {
	if err := a.passkeysOn(); err != nil {
		return err
	}
	var req struct {
		clientFields
		ChallengeID string          `json:"challenge_id"`
		Credential  json.RawMessage `json:"credential"`
		DeviceToken string          `json:"device_token"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	app, err := a.client(r, req.ClientID, req.ClientSecret, false)
	if err != nil {
		return err
	}
	tokens, u, err := a.svc.FinishPasskeyLogin(r.Context(), app, req.ChallengeID, keyCredential(req.Credential),
		signInMeta(r, deviceFields{DeviceToken: req.DeviceToken}))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, loginResponse{Tokens: tokens, User: u})
	return nil
}

func (a *API) listUserPasskeys(w http.ResponseWriter, r *http.Request) error {
	if err := a.passkeysOn(); err != nil {
		return err
	}
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	keys, err := a.svc.ListUserPasskeys(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, keys)
	return nil
}

func (a *API) removeUserPasskey(w http.ResponseWriter, r *http.Request) error {
	if err := a.passkeysOn(); err != nil {
		return err
	}
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.RemoveUserPasskey(r.Context(), tenantID, r.PathValue("id"), r.PathValue("passkey_id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
