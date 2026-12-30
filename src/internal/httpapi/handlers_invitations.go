package httpapi

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/rabbicse/chabi/src/internal/service"
)

// Invitations (new, not independently reviewed). Administrators of the tenant and
// the root key send them. The person's application calls the routes under /auth/
// with its own credentials; its requests hold the token, which is a secret: it is
// read from the body only, and no handler here logs it or repeats it in an error.
// Answers can hold a token too. ServeHTTP gives every answer Cache-Control:
// no-store, and limits the routes under /auth/.

// invitationView is an invitation in an answer. It is written out member by
// member, so that nothing new in the domain type gets into an answer by itself.
type invitationView struct {
	ID            string                     `json:"id"`
	TenantID      string                     `json:"tenant_id"`
	Email         string                     `json:"email"`
	Name          string                     `json:"name"`
	Status        string                     `json:"status"`
	RoleIDs       []string                   `json:"role_ids"`
	GroupIDs      []string                   `json:"group_ids"`
	Fields        map[string]json.RawMessage `json:"fields"`
	InvitedByType string                     `json:"invited_by_type"`
	InvitedBy     string                     `json:"invited_by"`
	Mailed        bool                       `json:"mailed"`
	UserID        string                     `json:"user_id,omitempty"`
	ExpiresAt     time.Time                  `json:"expires_at"`
	CreatedAt     time.Time                  `json:"created_at"`
	UpdatedAt     time.Time                  `json:"updated_at"`
	ClosedAt      *time.Time                 `json:"closed_at,omitempty"`
}

func newInvitationView(v *service.InvitationView) invitationView {
	return invitationView{
		ID: v.ID, TenantID: v.TenantID, Email: v.Email, Name: v.Name, Status: v.Status,
		RoleIDs: append([]string{}, v.RoleIDs...), GroupIDs: append([]string{}, v.GroupIDs...), Fields: v.Fields,
		InvitedByType: v.InvitedByType, InvitedBy: v.InvitedBy, Mailed: v.Mailed, UserID: v.UserID,
		ExpiresAt: v.ExpiresAt, CreatedAt: v.CreatedAt, UpdatedAt: v.UpdatedAt, ClosedAt: v.ClosedAt,
	}
}

// sentInvitation answers a create and a resend. Token is there only if Chabi did
// not mail it.
type sentInvitation struct {
	Invitation invitationView `json:"invitation"`
	Token      string         `json:"token,omitempty"`
}

func (a *API) createInvitation(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	var req struct {
		Email     string   `json:"email"`
		Name      *string  `json:"name"`
		RoleIDs   []string `json:"role_ids"`
		GroupIDs  []string `json:"group_ids"`
		ExpiresIn *int64   `json:"expires_in_seconds"`
		SendEmail *bool    `json:"send_email"`
		userFieldValues
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	inv, token, err := a.svc.CreateInvitation(r.Context(), tenantID, service.InvitationInput{Email: req.Email, Name: req.Name,
		RoleIDs: req.RoleIDs, GroupIDs: req.GroupIDs, Fields: req.Fields, ExpiresIn: req.ExpiresIn, SendEmail: req.SendEmail}, m)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusCreated, sentInvitation{newInvitationView(inv), token})
	return nil
}

func (a *API) listInvitations(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	pg, err := pageFrom(r)
	if err != nil {
		return err
	}
	list, info, err := a.svc.ListInvitations(r.Context(), tenantID, r.URL.Query().Get("status"), pg)
	if err != nil {
		return err
	}
	out := make([]invitationView, len(list))
	for i, inv := range list {
		out[i] = newInvitationView(inv)
	}
	respondPage(w, r, out, pg, info)
	return nil
}

func (a *API) getInvitation(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	inv, err := a.svc.GetInvitation(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, newInvitationView(inv))
	return nil
}

// resendInvitation takes a request without a body as one without members.
func (a *API) resendInvitation(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	var req struct {
		ExpiresIn *int64 `json:"expires_in_seconds"`
		SendEmail *bool  `json:"send_email"`
	}
	if r.ContentLength != 0 {
		if err := decode(w, r, &req); err != nil {
			return err
		}
	}
	inv, token, err := a.svc.ResendInvitation(r.Context(), tenantID, r.PathValue("id"),
		service.ResendInput{ExpiresIn: req.ExpiresIn, SendEmail: req.SendEmail}, m)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, sentInvitation{newInvitationView(inv), token})
	return nil
}

func (a *API) revokeInvitation(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.RevokeInvitation(r.Context(), tenantID, r.PathValue("id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// inspectInvitation is a POST, so that the token is in no URL.
func (a *API) inspectInvitation(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		clientFields
		Token string `json:"token"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	app, err := a.client(r, req.ClientID, req.ClientSecret, false)
	if err != nil {
		return err
	}
	info, err := a.svc.InspectInvitation(r.Context(), app, req.Token, metaFrom(r))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, struct {
		TenantName string    `json:"tenant_name"`
		Email      string    `json:"email"`
		Name       string    `json:"name"`
		ExpiresAt  time.Time `json:"expires_at"`
	}{info.TenantName, info.Email, info.Name, info.ExpiresAt})
	return nil
}

// acceptInvitation answers as /api/v1/auth/register does.
func (a *API) acceptInvitation(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		clientFields
		Token    string  `json:"token"`
		Password string  `json:"password"`
		Name     *string `json:"name"`
		userFieldValues
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	app, err := a.client(r, req.ClientID, req.ClientSecret, false)
	if err != nil {
		return err
	}
	u, err := a.svc.AcceptInvitation(r.Context(), app,
		service.AcceptInput{Token: req.Token, Password: req.Password, Name: req.Name, Fields: req.Fields}, metaFrom(r))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusCreated, u)
	return nil
}

// opaqueInvitationStart is the first request of accepting an invitation with
// OPAQUE (experimental; see opaque.go for the rules of these routes).
func (a *API) opaqueInvitationStart(w http.ResponseWriter, r *http.Request) error {
	if err := a.opaqueOn(); err != nil {
		return err
	}
	var req struct {
		clientFields
		Token               string  `json:"token"`
		Name                *string `json:"name"`
		RegistrationRequest string  `json:"registration_request"`
		userFieldValues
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
	reg, err := a.svc.OPAQUEInvitationStart(r.Context(), app,
		service.OPAQUEInvitationInput{Token: req.Token, Name: req.Name, Fields: req.Fields}, request, metaFrom(r))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, registrationResponse(reg))
	return nil
}

// opaqueInvitationFinish answers as acceptInvitation does.
func (a *API) opaqueInvitationFinish(w http.ResponseWriter, r *http.Request) error {
	if err := a.opaqueOn(); err != nil {
		return err
	}
	var req struct {
		clientFields
		Token          string `json:"token"`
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
	u, err := a.svc.OPAQUEInvitationFinish(r.Context(), app, req.Token, req.RegistrationID, record, metaFrom(r))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusCreated, u)
	return nil
}
