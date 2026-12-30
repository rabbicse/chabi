package httpapi

import (
	"encoding/json"
	"net/http"

	"github.com/rabbicse/chabi/src/internal/service"
)

// Custom user fields (new, not independently reviewed). Declaring them needs an
// administrator of the tenant or the root key; signUpFields is for applications.

func (a *API) createUserField(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	var req service.UserFieldInput
	if err := decode(w, r, &req); err != nil {
		return err
	}
	replayed := replayable(&m)
	f, err := a.svc.CreateUserField(r.Context(), tenantID, req, m)
	if err != nil {
		return err
	}
	created(w, r, f, service.ETag(f), replayed)
	return nil
}

// userFieldValues is the member of a request that has values of user fields. They
// are kept as they were sent, so that the service checks a number by its digits.
type userFieldValues struct {
	Fields map[string]json.RawMessage `json:"fields"`
}

// listUserFields answers all fields at once: a tenant has only a few.
func (a *API) listUserFields(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	fields, err := a.svc.ListUserFields(r.Context(), tenantID)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, fields)
	return nil
}

func (a *API) getUserField(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	f, err := a.svc.GetUserField(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		return err
	}
	return readTagged(w, r, f, service.ETag(f))
}

func (a *API) updateUserField(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	var req service.UserFieldInput
	if err := decode(w, r, &req); err != nil {
		return err
	}
	f, err := a.svc.UpdateUserField(r.Context(), tenantID, r.PathValue("id"), req, m)
	if err != nil {
		return err
	}
	respondTagged(w, r, http.StatusOK, f, service.ETag(f))
	return nil
}

func (a *API) deleteUserField(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.DeleteUserField(r.Context(), tenantID, r.PathValue("id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// signUpFields tells an application's sign-up form what to ask for. A GET has no
// body, so the client ID is in the query. A secret is taken from HTTP Basic
// only: a URL ends up in logs and in the browser's history.
func (a *API) signUpFields(w http.ResponseWriter, r *http.Request) error {
	app, err := a.client(r, r.URL.Query().Get("client_id"), "", false)
	if err != nil {
		return err
	}
	fields, err := a.svc.SignUpFields(r.Context(), app)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, fields)
	return nil
}
