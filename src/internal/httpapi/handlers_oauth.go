package httpapi

import (
	"errors"
	"net/http"
	"net/url"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

// This file implements the OAuth 2.0 endpoints:
//
//   - the authorization endpoint (authorization code flow, RFC 6749 section
//     4.1, with mandatory PKCE, RFC 7636);
//   - the token endpoint (authorization_code, refresh_token and
//     client_credentials grants);
//   - the revocation endpoint (the request and answer formats of RFC 7009);
//   - the plain introspection endpoint (the request and answer formats of
//     RFC 7662);
//   - authorization server metadata (RFC 8414).
//
// Chabi is API only. It serves no page and never redirects a browser: the
// application collects the user's credentials in its own interface and
// obtains the authorization code with one JSON call
// (POST /api/v1/oauth/authorize).
//
// The token, revocation, plain introspection and metadata endpoints speak the
// RFCs' wire formats rather than the Chabi envelope so that standard OAuth
// client libraries can redeem codes, refresh and revoke tokens and ask about
// them unchanged. That covers the OAuth error codes each handler names.
// Every other error, such as a request over the rate limit or an internal
// error, is answered with the Chabi envelope on these routes too.

// authorize issues an authorization code to the application's own sign-in
// screen: the authorization request and the user's credentials go in as JSON,
// the code comes back as JSON. No cookie is read or set, so there is no
// ambient credential for another site to abuse.
func (a *API) authorize(w http.ResponseWriter, r *http.Request) error {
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
		OPAQUELoginID       string `json:"opaque_login_id"`
		KE3                 string `json:"ke3"`
		ExternalState       string `json:"external_state"`
		ExternalCode        string `json:"external_code"`
		keyFields
		passkeyFields
		deviceFields
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	cred, err := a.credential(req.keyFields)
	if err != nil {
		return err
	}
	passkey, err := a.passkeyCredential(req.passkeyFields)
	if err != nil {
		return err
	}
	var ke3 []byte
	if req.OPAQUELoginID != "" || req.KE3 != "" {
		if err := a.opaqueOn(); err != nil {
			return err
		}
		var err error
		if ke3, err = opaqueBytes("ke3", req.KE3); err != nil {
			return err
		}
	}
	res, err := a.svc.AuthorizeUser(r.Context(), service.AuthorizeRequest{
		ClientID: req.ClientID, RedirectURI: req.RedirectURI, ResponseType: req.ResponseType,
		State: req.State, Scope: req.Scope, Nonce: req.Nonce, Prompt: req.Prompt, MaxAge: req.MaxAge,
		CodeChallenge: req.CodeChallenge, CodeChallengeMethod: req.CodeChallengeMethod,
	}, service.SignInInput{Email: req.Email, Password: req.Password, MFAToken: req.MFAToken, MFACode: req.MFACode,
		EnrollmentToken: req.EnrollmentToken, OPAQUELoginID: req.OPAQUELoginID, KE3: ke3,
		ExternalState: req.ExternalState, ExternalCode: req.ExternalCode,
		WebAuthnChallengeID: req.WebAuthnChallengeID, WebAuthnCredential: cred,
		PasskeyChallengeID: req.PasskeyChallengeID, PasskeyCredential: passkey},
		r.Header.Get("Origin"), signInMeta(r, req.deviceFields))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, res)
	return nil
}

// userinfo is the OpenID Connect userinfo endpoint (OIDC Core section 5.3).
func (a *API) userinfo(w http.ResponseWriter, r *http.Request) error {
	p, _, err := a.user(r)
	if err != nil {
		return err
	}
	info, err := a.svc.UserInfo(r.Context(), p)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, info)
	return nil
}

// introspectionAuthMethods is what both metadata documents list for the
// introspection endpoint. It never contains "none": that endpoint answers
// only a confidential application.
func introspectionAuthMethods() []string {
	return []string{"client_secret_basic", "client_secret_post"}
}

// dpopSigningAlgs is what both metadata documents list for DPoP proofs.
func dpopSigningAlgs() []string { return []string{"ES256"} }

// oidcDiscovery is the OpenID Provider configuration document. It lists only
// what Chabi implements: the authorization code flow, ID tokens signed with
// the configured algorithm, and the openid, email and profile scopes.
func (a *API) oidcDiscovery(w http.ResponseWriter, _ *http.Request) error {
	iss := a.svc.Issuer()
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                         iss,
		"authorization_endpoint":                         iss + "/api/v1/oauth/authorize",
		"token_endpoint":                                 iss + "/api/v1/oauth/token",
		"userinfo_endpoint":                              iss + "/api/v1/oauth/userinfo",
		"jwks_uri":                                       iss + "/.well-known/jwks.json",
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token", "client_credentials"},
		"subject_types_supported":                        []string{"public"},
		"id_token_signing_alg_values_supported":          []string{string(a.svc.IDTokenAlg())},
		"scopes_supported":                               []string{"openid", "email", "profile"},
		"claims_supported":                               []string{"sub", "iss", "aud", "exp", "iat", "auth_time", "amr", "nonce", "at_hash", "sid", "email", "email_verified", "name"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{"client_secret_basic", "client_secret_post", "none"},
		"revocation_endpoint":                            iss + "/api/v1/oauth/revoke",
		"revocation_endpoint_auth_methods_supported":     []string{"client_secret_basic", "client_secret_post", "none"},
		"introspection_endpoint":                         iss + "/api/v1/oauth/introspect",
		"introspection_endpoint_auth_methods_supported":  introspectionAuthMethods(),
		"authorization_response_iss_parameter_supported": true,
		"dpop_signing_alg_values_supported":              dpopSigningAlgs(),
	})
	return nil
}

func (a *API) oauthMetadata(w http.ResponseWriter, _ *http.Request) error {
	iss := a.svc.Issuer()
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Access-Control-Allow-Origin", "*")
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                         iss,
		"authorization_endpoint":                         iss + "/api/v1/oauth/authorize",
		"token_endpoint":                                 iss + "/api/v1/oauth/token",
		"jwks_uri":                                       iss + "/.well-known/jwks.json",
		"response_types_supported":                       []string{"code"},
		"response_modes_supported":                       []string{"query"},
		"grant_types_supported":                          []string{"authorization_code", "refresh_token", "client_credentials"},
		"code_challenge_methods_supported":               []string{"S256"},
		"token_endpoint_auth_methods_supported":          []string{"client_secret_basic", "client_secret_post", "none"},
		"revocation_endpoint":                            iss + "/api/v1/oauth/revoke",
		"revocation_endpoint_auth_methods_supported":     []string{"client_secret_basic", "client_secret_post", "none"},
		"introspection_endpoint":                         iss + "/api/v1/oauth/introspect",
		"introspection_endpoint_auth_methods_supported":  introspectionAuthMethods(),
		"authorization_response_iss_parameter_supported": true,
		"dpop_signing_alg_values_supported":              dpopSigningAlgs(),
	})
	return nil
}

type oauthTokenResponse struct {
	*service.Tokens
	Scope string `json:"scope,omitempty"`
}

// oauthToken is the OAuth 2.0 token endpoint (RFC 6749 section 3.2).
func (a *API) oauthToken(w http.ResponseWriter, r *http.Request) error {
	w.Header().Set("Pragma", "no-cache")
	fail := func(status int, code, desc string) error {
		if status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", `Basic realm="chabi"`)
		}
		writeJSON(w, status, map[string]string{"error": code, "error_description": desc})
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := r.ParseForm(); err != nil {
		return fail(http.StatusBadRequest, "invalid_request", "body must be application/x-www-form-urlencoded")
	}
	form := r.PostForm
	grant := form.Get("grant_type")
	switch grant {
	case "authorization_code", "refresh_token", "client_credentials":
	default:
		return fail(http.StatusBadRequest, "unsupported_grant_type", "supported grants: authorization_code, refresh_token, client_credentials")
	}
	// Confidential applications authenticate with their secret; public ones
	// are identified by client_id and protected by PKCE.
	app, err := a.client(r, form.Get("client_id"), form.Get("client_secret"), grant == "client_credentials")
	if err != nil {
		var de *domain.Error
		if errors.As(err, &de) {
			return fail(http.StatusUnauthorized, "invalid_client", "client authentication failed")
		}
		return err
	}

	var tokens *service.Tokens
	scope := ""
	switch grant {
	case "authorization_code":
		tokens, scope, err = a.svc.ExchangeCode(r.Context(), app, form.Get("code"), form.Get("redirect_uri"), form.Get("code_verifier"), metaFrom(r))
	case "refresh_token":
		tokens, err = a.svc.Refresh(r.Context(), app, form.Get("refresh_token"), metaFrom(r))
	default:
		// form is the body only: a scope in the query string is not read.
		tokens, scope, err = a.svc.ClientCredentialsGrant(r.Context(), app, form.Get("scope"), metaFrom(r))
	}
	if err != nil {
		// Before GrantError, which would report it as invalid_grant.
		if errors.Is(err, domain.ErrInvalidScope) {
			return fail(http.StatusBadRequest, "invalid_scope", "the application does not hold every requested scope")
		}
		// Not a 401: that is for client authentication here. The reason is one of
		// the service's fixed words, never text from the proof.
		var de *domain.Error
		if errors.As(err, &de) && de.Code == domain.ErrInvalidDPoPProof.Code {
			return fail(http.StatusBadRequest, de.Code, de.Message+" (reason: "+de.Details["reason"]+")")
		}
		if errors.Is(err, domain.ErrTokenTooLarge) {
			// RFC 6749 section 5.2: errors of the token endpoint answer 400.
			return fail(http.StatusBadRequest, domain.ErrTokenTooLarge.Code, domain.ErrTokenTooLarge.Message)
		}
		if errors.Is(service.GrantError(err), domain.ErrInvalidGrant) {
			// RFC 6749 section 5.2: one code for every unusable grant.
			return fail(http.StatusBadRequest, "invalid_grant", "the authorization code or refresh token is invalid, expired or already used")
		}
		return err
	}
	writeJSON(w, http.StatusOK, oauthTokenResponse{Tokens: tokens, Scope: scope})
	return nil
}

// oauthError writes the error object of the OAuth endpoints, which is not
// the Chabi envelope. A 401 carries the challenge for HTTP Basic.
func oauthError(w http.ResponseWriter, status int, code, description string) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="chabi"`)
	}
	writeJSON(w, status, map[string]string{"error": code, "error_description": description})
}

// oauthForm reads the form body of the revocation and plain introspection
// endpoints and identifies the calling application, before anything in the
// body is looked at. When app is nil and err is nil, the answer has been
// written.
//
// Values come from r.PostForm only: a token or a secret in the query string
// is never read.
func (a *API) oauthForm(w http.ResponseWriter, r *http.Request, requireConfidential bool) (form url.Values, app *domain.Application, err error) {
	w.Header().Set("Pragma", "no-cache")
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := r.ParseForm(); err != nil {
		oauthError(w, http.StatusBadRequest, "invalid_request", "body must be application/x-www-form-urlencoded")
		return nil, nil, nil
	}
	form = r.PostForm
	id, secret := form.Get("client_id"), form.Get("client_secret")
	if u, p, ok := r.BasicAuth(); ok {
		id, secret = u, p
	}
	app, err = a.gate.OAuthClient(r.Context(), id, secret, r.Header.Get("Origin"), requireConfidential)
	if err != nil {
		var de *domain.Error
		if errors.As(err, &de) && de.Code == domain.ErrInvalidClient.Code {
			oauthError(w, http.StatusUnauthorized, "invalid_client", "client authentication failed")
			return nil, nil, nil
		}
		return nil, nil, err
	}
	return form, app, nil
}

// oauthRevoke ends the session behind a refresh token or an access token of
// the calling application. It uses the request and answer formats of
// RFC 7009. A token that is unknown or belongs to another application is
// answered with success and changes nothing.
func (a *API) oauthRevoke(w http.ResponseWriter, r *http.Request) error {
	form, app, err := a.oauthForm(w, r, false)
	if app == nil {
		return err
	}
	if err := a.svc.RevokeToken(r.Context(), app, form.Get("token"), form.Get("token_type_hint"), metaFrom(r)); err != nil {
		var de *domain.Error
		if errors.As(err, &de) && (de.Code == "invalid_request" || de.Code == domain.ErrUnsupportedTokenType.Code) {
			oauthError(w, http.StatusBadRequest, de.Code, de.Message)
			return nil
		}
		return err
	}
	w.WriteHeader(http.StatusOK)
	return nil
}

// oauthIntrospect is introspect with the request and answer formats of
// RFC 7662: a form in, the same object out without the Chabi envelope. Only
// a confidential application may ask. token_type_hint is accepted and
// ignored.
func (a *API) oauthIntrospect(w http.ResponseWriter, r *http.Request) error {
	form, app, err := a.oauthForm(w, r, true)
	if app == nil {
		return err
	}
	if form.Get("token") == "" {
		oauthError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return nil
	}
	res, err := a.svc.Introspect(r.Context(), app, form.Get("token"))
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, res)
	return nil
}
