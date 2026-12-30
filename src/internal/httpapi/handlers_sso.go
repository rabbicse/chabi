package httpapi

import (
	"net/http"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

// Single sign-on (not ready to use; not independently reviewed). The rules
// live in the service; these handlers only decode and call the gate.

func errSSOField(msg string) error { return domain.E(domain.KindInvalid, "invalid_request", msg) }

// ssoClient authenticates the sign-in app: HTTP Basic first, then the body's
// sign_in_client_id and sign_in_client_secret. The body's client_id is the
// target application and is never used here. A request with an Origin header
// is refused by the gate before any lookup.
func (a *API) ssoClient(r *http.Request, bodyID, bodySecret string) (*domain.Application, error) {
	id, secret := bodyID, bodySecret
	if u, p, ok := r.BasicAuth(); ok {
		id, secret = u, p
	}
	return a.gate.SSOClient(r.Context(), id, secret, r.Header.Get("Origin"))
}

// ssoAuthorize is POST /api/v1/sso/authorize.
func (a *API) ssoAuthorize(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		ClientID            string `json:"client_id"`
		RedirectURI         string `json:"redirect_uri"`
		ResponseType        string `json:"response_type"`
		State               string `json:"state"`
		Scope               string `json:"scope"`
		Nonce               string `json:"nonce"`
		Prompt              string `json:"prompt"`
		MaxAge              *int64 `json:"max_age"`
		CodeChallenge       string `json:"code_challenge"`
		CodeChallengeMethod string `json:"code_challenge_method"`
		Email               string `json:"email"`
		Password            string `json:"password"`
		MFAToken            string `json:"mfa_token"`
		MFACode             string `json:"mfa_code"`
		EnrollmentToken     string `json:"enrollment_token"`
		SSOToken            string `json:"sso_token"`
		SignInClientID      string `json:"sign_in_client_id"`
		SignInClientSecret  string `json:"sign_in_client_secret"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	app, err := a.ssoClient(r, req.SignInClientID, req.SignInClientSecret)
	if err != nil {
		return err
	}
	res, err := a.svc.SSOAuthorize(r.Context(), app, service.AuthorizeRequest{
		ClientID: req.ClientID, RedirectURI: req.RedirectURI, ResponseType: req.ResponseType,
		State: req.State, Scope: req.Scope, Nonce: req.Nonce, Prompt: req.Prompt, MaxAge: req.MaxAge,
		CodeChallenge: req.CodeChallenge, CodeChallengeMethod: req.CodeChallengeMethod,
	}, service.SSOInput{SSOToken: req.SSOToken, SignIn: service.SignInInput{
		Email: req.Email, Password: req.Password, MFAToken: req.MFAToken, MFACode: req.MFACode,
		EnrollmentToken: req.EnrollmentToken}},
		r.Header.Get("Origin"), signInMeta(r, deviceFields{}))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, res)
	return nil
}

// ssoLogout is POST /api/v1/sso/logout.
func (a *API) ssoLogout(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		SSOToken           string `json:"sso_token"`
		SignInClientID     string `json:"sign_in_client_id"`
		SignInClientSecret string `json:"sign_in_client_secret"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	app, err := a.ssoClient(r, req.SignInClientID, req.SignInClientSecret)
	if err != nil {
		return err
	}
	if err := a.svc.SSOLogout(r.Context(), app, req.SSOToken, r.Header.Get("Origin"), signInMeta(r, deviceFields{})); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// setTenantSSOApplication is PUT /api/v1/tenants/{tenant_id}/sso-application
// (root only). An empty application_id clears the setting.
func (a *API) setTenantSSOApplication(w http.ResponseWriter, r *http.Request) error {
	m, err := a.root(r)
	if err != nil {
		return err
	}
	var req struct {
		ApplicationID *string `json:"application_id"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	if req.ApplicationID == nil {
		return errSSOField("application_id is required (an empty string clears it)")
	}
	if err := a.svc.SetTenantSSOApplication(r.Context(), r.PathValue("tenant_id"), *req.ApplicationID, m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// setApplicationSSO is PUT /api/v1/tenants/{tenant_id}/applications/{id}/sso.
func (a *API) setApplicationSSO(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	if req.Enabled == nil {
		return errSSOField("enabled is required")
	}
	if err := a.svc.SetApplicationSSO(r.Context(), tenantID, r.PathValue("id"), *req.Enabled, m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// endUserSSO is DELETE /api/v1/tenants/{tenant_id}/users/{id}/sso-sessions.
func (a *API) endUserSSO(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.EndUserSSO(r.Context(), tenantID, r.PathValue("id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
