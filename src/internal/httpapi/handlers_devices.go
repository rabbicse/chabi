package httpapi

import (
	"net/http"

	"github.com/rabbicse/chabi/src/internal/service"
)

// deviceFields are what a sign-in sends about the device it is made on.
type deviceFields struct {
	// DeviceToken is the token a previous sign-in returned in device.token.
	DeviceToken string `json:"device_token"`
	// RememberDevice asks the MFA step to let this device skip it for the
	// tenant's mfa_remember_days.
	RememberDevice bool `json:"remember_device"`
}

// signInMeta is the request's Meta with what it says about its device.
func signInMeta(r *http.Request, d deviceFields) service.Meta {
	m := metaFrom(r)
	m.DeviceToken = d.DeviceToken
	m.RememberDevice = d.RememberDevice
	return m
}

type renameDeviceRequest struct {
	Name string `json:"name"`
}

func (a *API) myDevices(w http.ResponseWriter, r *http.Request) error {
	p, _, err := a.user(r)
	if err != nil {
		return err
	}
	pg, err := pageFrom(r)
	if err != nil {
		return err
	}
	list, total, err := a.svc.ListDevices(r.Context(), p.TenantID, p.UserID, pg)
	if err != nil {
		return err
	}
	respondPage(w, r, list, pg, total)
	return nil
}

func (a *API) renameMyDevice(w http.ResponseWriter, r *http.Request) error {
	p, m, err := a.user(r)
	if err != nil {
		return err
	}
	var req renameDeviceRequest
	if err := decode(w, r, &req); err != nil {
		return err
	}
	d, err := a.svc.RenameDevice(r.Context(), p, r.PathValue("device_id"), req.Name, m)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, d)
	return nil
}

func (a *API) removeMyDevice(w http.ResponseWriter, r *http.Request) error {
	p, m, err := a.user(r)
	if err != nil {
		return err
	}
	if err := a.svc.RemoveDevice(r.Context(), p.TenantID, p.UserID, r.PathValue("device_id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) forgetRememberedDevices(w http.ResponseWriter, r *http.Request) error {
	p, m, err := a.user(r)
	if err != nil {
		return err
	}
	if err := a.svc.ForgetRememberedDevices(r.Context(), p, m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) listUserDevices(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	pg, err := pageFrom(r)
	if err != nil {
		return err
	}
	list, total, err := a.svc.ListDevices(r.Context(), tenantID, r.PathValue("id"), pg)
	if err != nil {
		return err
	}
	respondPage(w, r, list, pg, total)
	return nil
}

func (a *API) removeUserDevice(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.RemoveDevice(r.Context(), tenantID, r.PathValue("id"), r.PathValue("device_id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}
