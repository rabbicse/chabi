package httpapi

import (
	"net/http"

	"github.com/rabbicse/chabi/src/internal/service"
)

// Groups (new, not independently reviewed). Every route needs an administrator
// of the tenant or the root key.

func (a *API) createGroup(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	var req struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	g, err := a.svc.CreateGroup(r.Context(), tenantID, req.Name, req.Description, m)
	if err != nil {
		return err
	}
	respondTagged(w, r, http.StatusCreated, g, service.ETag(g))
	return nil
}

func (a *API) listGroups(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	pg, err := pageFrom(r)
	if err != nil {
		return err
	}
	list, info, err := a.svc.ListGroups(r.Context(), tenantID, pg)
	if err != nil {
		return err
	}
	respondPage(w, r, list, pg, info)
	return nil
}

func (a *API) getGroup(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	g, err := a.svc.GetGroup(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		return err
	}
	return readTagged(w, r, g, service.ETag(g))
}

func (a *API) updateGroup(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	var req struct {
		Name        *string `json:"name"`
		Description *string `json:"description"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	g, err := a.svc.UpdateGroup(r.Context(), tenantID, r.PathValue("id"), req.Name, req.Description, m)
	if err != nil {
		return err
	}
	respondTagged(w, r, http.StatusOK, g, service.ETag(g))
	return nil
}

func (a *API) deleteGroup(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.DeleteGroup(r.Context(), tenantID, r.PathValue("id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) listGroupRoles(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	roles, err := a.svc.ListGroupRoles(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, roles)
	return nil
}

func (a *API) assignGroupRole(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.AssignGroupRole(r.Context(), tenantID, r.PathValue("id"), r.PathValue("role_id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) unassignGroupRole(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.UnassignGroupRole(r.Context(), tenantID, r.PathValue("id"), r.PathValue("role_id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) listGroupMembers(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	pg, err := pageFrom(r)
	if err != nil {
		return err
	}
	list, info, err := a.svc.ListGroupMembers(r.Context(), tenantID, r.PathValue("id"), pg)
	if err != nil {
		return err
	}
	respondPage(w, r, list, pg, info)
	return nil
}

func (a *API) addGroupMember(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.AddGroupMember(r.Context(), tenantID, r.PathValue("id"), r.PathValue("user_id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) removeGroupMember(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.RemoveGroupMember(r.Context(), tenantID, r.PathValue("id"), r.PathValue("user_id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) listUserGroups(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	groups, err := a.svc.ListUserGroups(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, groups)
	return nil
}
