package httpapi

import (
	"encoding/base64"
	"net/http"
	"strings"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

// OPAQUE sign-in and registration (RFC 9807), served over REST only for now:
// GraphQL and gRPC do not have these operations yet. The routes answer
// 404 not_found, whatever the request, while CHABI_OPAQUE_KEY is unset.
//
// Every binary field is base64url (RFC 4648 section 5) without padding. A
// request may pad it; the standard alphabet ("+", "/") and anything else
// is invalid_input. Answers are never padded.
//
// Nothing in these requests or answers (ke1, ke2, ke3, records, login_id,
// registration_id) may be logged: the access log has no bodies, and no
// handler here logs.

// opaqueOn answers 404 not_found while OPAQUE is off, before the request is
// read, so that nothing about the request changes the answer. A route that
// does not exist answers 404 route_not_found instead, so the code (not the
// status) tells an off OPAQUE route from a missing one.
func (a *API) opaqueOn() error {
	if !a.svc.OPAQUEEnabled() {
		return domain.ErrNotFound
	}
	return nil
}

// opaqueBytes decodes the binary field named field: base64url, padding
// optional but correct when present. Line breaks, which Go's decoder would
// skip, are refused like any other character outside the alphabet.
func opaqueBytes(field, value string) ([]byte, error) {
	bad := domain.E(domain.KindInvalid, "invalid_input", field+" must be base64url (RFC 4648 section 5) without padding")
	data := strings.TrimRight(value, "=")
	for i := 0; i < len(data); i++ {
		c := data[i]
		if !('A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '_') {
			return nil, bad
		}
	}
	enc := base64.RawURLEncoding.Strict()
	if len(data) != len(value) {
		enc = base64.URLEncoding.Strict()
	}
	b, err := enc.DecodeString(value)
	if err != nil {
		return nil, bad
	}
	return b, nil
}

// opaqueString encodes an answer's binary field: base64url without padding.
func opaqueString(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

type opaqueStartResponse struct {
	LoginID   string `json:"login_id"`
	KE2       string `json:"ke2"`
	ExpiresIn int    `json:"expires_in"`
}

type opaqueRegistrationResponse struct {
	RegistrationID       string `json:"registration_id"`
	RegistrationResponse string `json:"registration_response"`
	ExpiresIn            int    `json:"expires_in"`
}

func registrationResponse(reg *service.OPAQUERegistration) opaqueRegistrationResponse {
	return opaqueRegistrationResponse{RegistrationID: reg.RegistrationID,
		RegistrationResponse: opaqueString(reg.Response), ExpiresIn: reg.ExpiresIn}
}

// opaqueLoginStart is the first sign-in request. Its errors, account_locked
// included, are those of /api/v1/auth/login.
func (a *API) opaqueLoginStart(w http.ResponseWriter, r *http.Request) error {
	if err := a.opaqueOn(); err != nil {
		return err
	}
	var req struct {
		clientFields
		Email string `json:"email"`
		KE1   string `json:"ke1"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	app, err := a.client(r, req.ClientID, req.ClientSecret, false)
	if err != nil {
		return err
	}
	ke1, err := opaqueBytes("ke1", req.KE1)
	if err != nil {
		return err
	}
	start, err := a.svc.OPAQUELoginStart(r.Context(), app, req.Email, ke1, metaFrom(r))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, opaqueStartResponse{LoginID: start.LoginID, KE2: opaqueString(start.KE2), ExpiresIn: start.ExpiresIn})
	return nil
}

// opaqueLoginFinish answers as /api/v1/auth/login does.
func (a *API) opaqueLoginFinish(w http.ResponseWriter, r *http.Request) error {
	if err := a.opaqueOn(); err != nil {
		return err
	}
	var req struct {
		clientFields
		LoginID     string `json:"login_id"`
		KE3         string `json:"ke3"`
		DeviceToken string `json:"device_token"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	app, err := a.client(r, req.ClientID, req.ClientSecret, false)
	if err != nil {
		return err
	}
	ke3, err := opaqueBytes("ke3", req.KE3)
	if err != nil {
		return err
	}
	tokens, u, err := a.svc.OPAQUELoginFinish(r.Context(), app, req.LoginID, ke3, signInMeta(r, deviceFields{DeviceToken: req.DeviceToken}))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, loginResponse{Tokens: tokens, User: u})
	return nil
}

// opaqueSignUpStart is the first sign-up request.
func (a *API) opaqueSignUpStart(w http.ResponseWriter, r *http.Request) error {
	if err := a.opaqueOn(); err != nil {
		return err
	}
	var req struct {
		clientFields
		Email               string `json:"email"`
		Name                string `json:"name"`
		RegistrationRequest string `json:"registration_request"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	app, err := a.client(r, req.ClientID, req.ClientSecret, false)
	if err != nil {
		return err
	}
	request, err := opaqueBytes("registration_request", req.RegistrationRequest)
	if err != nil {
		return err
	}
	reg, err := a.svc.OPAQUESignUpStart(r.Context(), app, req.Email, req.Name, request, metaFrom(r))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, registrationResponse(reg))
	return nil
}

// opaqueSignUpFinish answers as /api/v1/auth/register does.
func (a *API) opaqueSignUpFinish(w http.ResponseWriter, r *http.Request) error {
	if err := a.opaqueOn(); err != nil {
		return err
	}
	var req struct {
		clientFields
		RegistrationID string `json:"registration_id"`
		Record         string `json:"record"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	app, err := a.client(r, req.ClientID, req.ClientSecret, false)
	if err != nil {
		return err
	}
	record, err := opaqueBytes("record", req.Record)
	if err != nil {
		return err
	}
	u, err := a.svc.OPAQUESignUpFinish(r.Context(), app, req.RegistrationID, record, metaFrom(r))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusCreated, u)
	return nil
}

// opaqueResetStart is the first request of a password reset with a reset
// token. The token is not used up until the finish.
func (a *API) opaqueResetStart(w http.ResponseWriter, r *http.Request) error {
	if err := a.opaqueOn(); err != nil {
		return err
	}
	var req struct {
		clientFields
		Token               string `json:"token"`
		RegistrationRequest string `json:"registration_request"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	app, err := a.client(r, req.ClientID, req.ClientSecret, false)
	if err != nil {
		return err
	}
	request, err := opaqueBytes("registration_request", req.RegistrationRequest)
	if err != nil {
		return err
	}
	reg, err := a.svc.OPAQUEResetStart(r.Context(), app, req.Token, request, metaFrom(r))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, registrationResponse(reg))
	return nil
}

// opaqueResetFinish answers as /api/v1/auth/password/reset does.
func (a *API) opaqueResetFinish(w http.ResponseWriter, r *http.Request) error {
	if err := a.opaqueOn(); err != nil {
		return err
	}
	var req struct {
		Token          string `json:"token"`
		RegistrationID string `json:"registration_id"`
		Record         string `json:"record"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	record, err := opaqueBytes("record", req.Record)
	if err != nil {
		return err
	}
	if err := a.svc.OPAQUEResetFinish(r.Context(), req.Token, req.RegistrationID, record, metaFrom(r)); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// opaqueSwitchStart is the first request of registering a new record for the
// signed-in user.
func (a *API) opaqueSwitchStart(w http.ResponseWriter, r *http.Request) error {
	if err := a.opaqueOn(); err != nil {
		return err
	}
	p, m, err := a.user(r)
	if err != nil {
		return err
	}
	var req struct {
		RegistrationRequest string `json:"registration_request"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	request, err := opaqueBytes("registration_request", req.RegistrationRequest)
	if err != nil {
		return err
	}
	reg, err := a.svc.OPAQUERegisterStart(r.Context(), p, request, m)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, registrationResponse(reg))
	return nil
}

// opaqueSwitchFinish answers as /api/v1/users/me/password does.
func (a *API) opaqueSwitchFinish(w http.ResponseWriter, r *http.Request) error {
	if err := a.opaqueOn(); err != nil {
		return err
	}
	p, m, err := a.user(r)
	if err != nil {
		return err
	}
	var req struct {
		RegistrationID string `json:"registration_id"`
		Record         string `json:"record"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	record, err := opaqueBytes("record", req.Record)
	if err != nil {
		return err
	}
	if err := a.svc.OPAQUERegisterFinish(r.Context(), p, req.RegistrationID, record, m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
