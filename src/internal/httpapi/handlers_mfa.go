package httpapi

import (
	"net/http"

	"github.com/rabbicse/chabi/src/internal/service"
)

// recoveryCodes is the only response that contains the recovery codes.
type recoveryCodes struct {
	RecoveryCodes []string `json:"recovery_codes"`
}

// mfaRequest confirms a change to MFA that is already turned on.
type mfaRequest struct {
	Password string `json:"password"`
	MFACode  string `json:"mfa_code"`
}

// loginMFA is the second step of login: an mfa_token with a code, or with a
// security key's answer to a challenge from beginKeyLogin.
func (a *API) loginMFA(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		clientFields
		MFAToken string `json:"mfa_token"`
		MFACode  string `json:"mfa_code"`
		keyFields
		deviceFields
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	cred, err := a.credential(req.keyFields)
	if err != nil {
		return err
	}
	app, err := a.client(r, req.ClientID, req.ClientSecret, false)
	if err != nil {
		return err
	}
	tokens, u, err := a.svc.LoginSecondStep(r.Context(), app, service.SignInInput{MFAToken: req.MFAToken, MFACode: req.MFACode,
		WebAuthnChallengeID: req.WebAuthnChallengeID, WebAuthnCredential: cred}, signInMeta(r, req.deviceFields))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, loginResponse{Tokens: tokens, User: u})
	return nil
}

func (a *API) mfaStatus(w http.ResponseWriter, r *http.Request) error {
	p, _, err := a.user(r)
	if err != nil {
		return err
	}
	st, err := a.svc.MFAStatus(r.Context(), p)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, st)
	return nil
}

func (a *API) beginTOTP(w http.ResponseWriter, r *http.Request) error {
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
	setup, err := a.svc.BeginTOTP(r.Context(), p, req.Password, m)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, setup)
	return nil
}

func (a *API) confirmTOTP(w http.ResponseWriter, r *http.Request) error {
	p, m, err := a.user(r)
	if err != nil {
		return err
	}
	var req struct {
		MFACode string `json:"mfa_code"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	codes, err := a.svc.ConfirmTOTP(r.Context(), p, req.MFACode, m)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, recoveryCodes{codes})
	return nil
}

func (a *API) regenerateRecoveryCodes(w http.ResponseWriter, r *http.Request) error {
	p, m, err := a.user(r)
	if err != nil {
		return err
	}
	var req mfaRequest
	if err := decode(w, r, &req); err != nil {
		return err
	}
	codes, err := a.svc.RegenerateRecoveryCodes(r.Context(), p, req.Password, req.MFACode, m)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, recoveryCodes{codes})
	return nil
}

func (a *API) disableMFA(w http.ResponseWriter, r *http.Request) error {
	p, m, err := a.user(r)
	if err != nil {
		return err
	}
	var req mfaRequest
	if err := decode(w, r, &req); err != nil {
		return err
	}
	if err := a.svc.DisableMFA(r.Context(), p, req.Password, req.MFACode, m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// resetUserMFA is for administrators. It needs no code from the user.
func (a *API) resetUserMFA(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.ResetUserMFA(r.Context(), tenantID, r.PathValue("id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
