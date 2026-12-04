package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/fido"
)

// Security keys (WebAuthn) as a second factor. The routes answer 404
// not_found, whatever the request, while no verifier is wired.
//
// Credentials and options travel as JSON objects: a credential is the
// browser's PublicKeyCredential in its toJSON() form, passed to the service
// unchanged. Nothing in these requests or answers (credentials, options,
// challenges, registration_id, challenge_id) may be logged: the access log
// has no bodies, and no handler here logs.

// webauthnOn answers 404 not_found while WebAuthn is off, before the request
// is read, so that nothing about the request changes the answer.
func (a *API) webauthnOn() error {
	if !a.svc.WebAuthnEnabled() {
		return domain.ErrNotFound
	}
	return nil
}

// keyCredential is a credential field. A JSON null is no credential.
func keyCredential(raw json.RawMessage) []byte {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil
	}
	return raw
}

// keyFields are the second-step fields of a sign-in with a key, as sent to
// /api/v1/auth/login/mfa and /api/v1/oauth/authorize.
type keyFields struct {
	WebAuthnChallengeID string          `json:"webauthn_challenge_id"`
	WebAuthnCredential  json.RawMessage `json:"webauthn_credential"`
}

// credential returns the credential, or not_found when either field is
// present while WebAuthn is off.
func (a *API) credential(k keyFields) ([]byte, error) {
	cred := keyCredential(k.WebAuthnCredential)
	if k.WebAuthnChallengeID != "" || cred != nil {
		if err := a.webauthnOn(); err != nil {
			return nil, err
		}
	}
	return cred, nil
}

type keyRegistrationResponse struct {
	RegistrationID string               `json:"registration_id"`
	PublicKey      fido.CreationOptions `json:"public_key"`
	ExpiresIn      int                  `json:"expires_in"`
}

type keyChallengeResponse struct {
	ChallengeID string              `json:"challenge_id"`
	PublicKey   fido.RequestOptions `json:"public_key"`
	ExpiresIn   int                 `json:"expires_in"`
}

// beginKey is the first step of adding a key.
func (a *API) beginKey(w http.ResponseWriter, r *http.Request) error {
	if err := a.webauthnOn(); err != nil {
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
	reg, err := a.svc.BeginWebAuthnRegistration(r.Context(), p, req.Password, req.MFACode, m)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, keyRegistrationResponse{RegistrationID: reg.RegistrationID, PublicKey: reg.PublicKey,
		ExpiresIn: reg.ExpiresIn})
	return nil
}

// confirmKey is the second step of adding a key.
func (a *API) confirmKey(w http.ResponseWriter, r *http.Request) error {
	if err := a.webauthnOn(); err != nil {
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
	key, err := a.svc.ConfirmWebAuthnRegistration(r.Context(), p, req.RegistrationID, req.Name, keyCredential(req.Credential), m)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusCreated, key)
	return nil
}

func (a *API) listKeys(w http.ResponseWriter, r *http.Request) error {
	if err := a.webauthnOn(); err != nil {
		return err
	}
	p, _, err := a.user(r)
	if err != nil {
		return err
	}
	keys, err := a.svc.ListWebAuthnKeys(r.Context(), p)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, keys)
	return nil
}

func (a *API) removeKey(w http.ResponseWriter, r *http.Request) error {
	if err := a.webauthnOn(); err != nil {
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
	if err := a.svc.RemoveWebAuthnKey(r.Context(), p, r.PathValue("id"), req.Password, m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// beginKeyLogin starts the second step of a sign-in with a key. It
// authenticates the application as /api/v1/auth/login/mfa does: a public
// application sends only client_id, from an allowed origin.
func (a *API) beginKeyLogin(w http.ResponseWriter, r *http.Request) error {
	if err := a.webauthnOn(); err != nil {
		return err
	}
	var req struct {
		clientFields
		MFAToken string `json:"mfa_token"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	app, err := a.client(r, req.ClientID, req.ClientSecret, false)
	if err != nil {
		return err
	}
	start, err := a.svc.BeginWebAuthnLogin(r.Context(), app, req.MFAToken, metaFrom(r))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, keyChallengeResponse{ChallengeID: start.ChallengeID, PublicKey: start.PublicKey,
		ExpiresIn: start.ExpiresIn})
	return nil
}
