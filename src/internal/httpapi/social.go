package httpapi

import (
	"net/http"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

// Social sign-in with Google, GitHub and the generic OpenID Connect providers
// a tenant names (new, not independently reviewed; off unless
// CHABI_SOCIAL_OIDC is set). Every user route answers 404 not_found while
// CHABI_SOCIAL_KEY is unset, before the request is read, so that nothing
// about the request changes the answer. The provider administration routes
// are for tenant administrators and answer social_login_unavailable instead.
//
// Nothing in these requests or answers (state, code, client secret) may be
// logged: the access log has no bodies, and no handler here logs.

// socialOn answers 404 not_found while social sign-in is off.
func (a *API) socialOn() error {
	if !a.svc.SocialEnabled() {
		return domain.ErrNotFound
	}
	return nil
}

// authorizeFields is the authorization request a code-flow start carries.
type authorizeFields struct {
	RedirectURI         string `json:"redirect_uri"`
	ResponseType        string `json:"response_type"`
	State               string `json:"state"`
	Scope               string `json:"scope"`
	Nonce               string `json:"nonce"`
	Prompt              string `json:"prompt"`
	MaxAge              *int64 `json:"max_age"`
	CodeChallenge       string `json:"code_challenge"`
	CodeChallengeMethod string `json:"code_challenge_method"`
}

// startExternal starts a sign-in at the provider in the path. Without
// authorize it is the direct flow, for an application that authenticates;
// with it, the start of an /oauth/authorize request, which a public client
// makes from its allowed origin.
func (a *API) startExternal(w http.ResponseWriter, r *http.Request) error {
	if err := a.socialOn(); err != nil {
		return err
	}
	var req struct {
		clientFields
		RedirectURI string           `json:"redirect_uri"`
		Authorize   *authorizeFields `json:"authorize"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	var st *service.ExternalStart
	if req.Authorize != nil {
		az := req.Authorize
		var err error
		st, err = a.svc.StartExternalAuthorize(r.Context(), service.AuthorizeRequest{
			ClientID: req.ClientID, RedirectURI: az.RedirectURI, ResponseType: az.ResponseType, State: az.State,
			Scope: az.Scope, Nonce: az.Nonce, Prompt: az.Prompt, MaxAge: az.MaxAge,
			CodeChallenge: az.CodeChallenge, CodeChallengeMethod: az.CodeChallengeMethod,
		}, r.PathValue("provider"), req.RedirectURI, r.Header.Get("Origin"), metaFrom(r))
		if err != nil {
			return err
		}
	} else {
		app, err := a.client(r, req.ClientID, req.ClientSecret, false)
		if err != nil {
			return err
		}
		if st, err = a.svc.StartExternalLogin(r.Context(), app, r.PathValue("provider"), req.RedirectURI, metaFrom(r)); err != nil {
			return err
		}
	}
	respond(w, r, http.StatusOK, st)
	return nil
}

// finishExternal finishes a sign-in; the answer is the one of /auth/login.
func (a *API) finishExternal(w http.ResponseWriter, r *http.Request) error {
	if err := a.socialOn(); err != nil {
		return err
	}
	var req struct {
		clientFields
		State       string `json:"state"`
		Code        string `json:"code"`
		DeviceToken string `json:"device_token"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	app, err := a.client(r, req.ClientID, req.ClientSecret, false)
	if err != nil {
		return err
	}
	tokens, u, err := a.svc.FinishExternalLogin(r.Context(), app, r.PathValue("provider"), req.State, req.Code,
		signInMeta(r, deviceFields{DeviceToken: req.DeviceToken}))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, loginResponse{Tokens: tokens, User: u})
	return nil
}

func (a *API) listExternalIdentities(w http.ResponseWriter, r *http.Request) error {
	if err := a.socialOn(); err != nil {
		return err
	}
	p, _, err := a.user(r)
	if err != nil {
		return err
	}
	ids, err := a.svc.ListExternalIdentities(r.Context(), p)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, ids)
	return nil
}

func (a *API) startExternalLink(w http.ResponseWriter, r *http.Request) error {
	if err := a.socialOn(); err != nil {
		return err
	}
	p, m, err := a.user(r)
	if err != nil {
		return err
	}
	var req struct {
		RedirectURI string `json:"redirect_uri"`
		Password    string `json:"password"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	st, err := a.svc.StartExternalLink(r.Context(), p, r.PathValue("provider"), req.RedirectURI, req.Password, m)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, st)
	return nil
}

func (a *API) finishExternalLink(w http.ResponseWriter, r *http.Request) error {
	if err := a.socialOn(); err != nil {
		return err
	}
	p, m, err := a.user(r)
	if err != nil {
		return err
	}
	var req struct {
		State string `json:"state"`
		Code  string `json:"code"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	x, err := a.svc.FinishExternalLink(r.Context(), p, r.PathValue("provider"), req.State, req.Code, m)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusCreated, x)
	return nil
}

func (a *API) removeExternalIdentity(w http.ResponseWriter, r *http.Request) error {
	if err := a.socialOn(); err != nil {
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
	if err := a.svc.UnlinkExternalIdentity(r.Context(), p, r.PathValue("id"), req.Password, m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ---- administration (tenant administrators) ----

func (a *API) setIdentityProvider(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	var req struct {
		ClientID       *string   `json:"client_id"`
		ClientSecret   *string   `json:"client_secret"`
		Enabled        *bool     `json:"enabled"`
		AllowSignUp    *bool     `json:"allow_sign_up"`
		AllowedDomains *[]string `json:"allowed_domains"`
		// For generic providers only. Null is the same as left out.
		Issuer             *string              `json:"issuer"`
		Scopes             *[]string            `json:"scopes"`
		ClaimMapping       *domain.ClaimMapping `json:"claim_mapping"`
		TrustEmailVerified *bool                `json:"trust_email_verified"`
		DisplayName        *string              `json:"display_name"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	v, err := a.svc.SetIdentityProvider(r.Context(), tenantID, r.PathValue("provider"), service.IdentityProviderInput{
		ClientID: req.ClientID, ClientSecret: req.ClientSecret, Enabled: req.Enabled, AllowSignUp: req.AllowSignUp,
		AllowedDomains: req.AllowedDomains, Issuer: req.Issuer, Scopes: req.Scopes, ClaimMapping: req.ClaimMapping,
		TrustEmailVerified: req.TrustEmailVerified, DisplayName: req.DisplayName}, m)
	if err != nil {
		return err
	}
	respondTagged(w, r, http.StatusOK, v, service.ETag(v))
	return nil
}

func (a *API) listIdentityProviders(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	vs, err := a.svc.ListIdentityProviders(r.Context(), tenantID)
	if err != nil {
		return err
	}
	// The list is the only read of a provider, so each item carries the tag
	// its PUT answers, for a later PUT with If-Match.
	out := make([]taggedIdentityProvider, len(vs))
	for i, v := range vs {
		out[i] = taggedIdentityProvider{v, service.ETag(v)}
	}
	respond(w, r, http.StatusOK, out)
	return nil
}

// taggedIdentityProvider is an item of the identity provider list: the view
// and its entity tag, which is the tag of the view alone.
type taggedIdentityProvider struct {
	service.IdentityProviderView
	ETag string `json:"etag"`
}

func (a *API) deleteIdentityProvider(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.DeleteIdentityProvider(r.Context(), tenantID, r.PathValue("provider"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
