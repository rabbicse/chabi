package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
)

// ---- tenants (root only, except reading your own) ----

type tenantRequest struct {
	Slug   *string `json:"slug"`
	Name   *string `json:"name"`
	Status *string `json:"status"`
	// MFARememberDays can only be changed, not set at creation.
	MFARememberDays *int `json:"mfa_remember_days"`
}

func (a *API) createTenant(w http.ResponseWriter, r *http.Request) error {
	m, err := a.root(r)
	if err != nil {
		return err
	}
	var req tenantRequest
	if err := decode(w, r, &req); err != nil {
		return err
	}
	replayed := replayable(&m)
	t, err := a.svc.CreateTenant(r.Context(), service.TenantInput{Slug: req.Slug, Name: req.Name, MFARememberDays: req.MFARememberDays}, m)
	if err != nil {
		return err
	}
	created(w, r, t, service.ETag(t), replayed)
	return nil
}

func (a *API) listTenants(w http.ResponseWriter, r *http.Request) error {
	if _, err := a.root(r); err != nil {
		return err
	}
	pg, err := pageFrom(r)
	if err != nil {
		return err
	}
	list, info, err := a.svc.ListTenants(r.Context(), pg)
	if err != nil {
		return err
	}
	respondPage(w, r, list, pg, info)
	return nil
}

func (a *API) getTenant(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	t, err := a.svc.GetTenant(r.Context(), tenantID)
	if err != nil {
		return err
	}
	return readTagged(w, r, t, service.ETag(t))
}

func (a *API) updateTenant(w http.ResponseWriter, r *http.Request) error {
	m, err := a.root(r)
	if err != nil {
		return err
	}
	var req tenantRequest
	if err := decode(w, r, &req); err != nil {
		return err
	}
	if req.Slug != nil {
		return domain.Invalid("slug", "cannot be changed after creation")
	}
	t, err := a.svc.UpdateTenant(r.Context(), r.PathValue("tenant_id"), service.TenantInput{Name: req.Name, Status: req.Status, MFARememberDays: req.MFARememberDays}, m)
	if err != nil {
		return err
	}
	respondTagged(w, r, http.StatusOK, t, service.ETag(t))
	return nil
}

// ---- tenant policy (root, or the tenant's administrators) ----

// tenantPolicyRequest changes the fields it names. A tenant's policy has its
// own routes: createTenant and updateTenant refuse these fields.
type tenantPolicyRequest struct {
	MFARequired       *string `json:"mfa_required"`
	PasswordMinLength *int    `json:"password_min_length"`
	MaxFailedLogins   *int    `json:"max_failed_logins"`
	LockoutSeconds    *int    `json:"lockout_seconds"`
	SignUp            *string `json:"sign_up"`
}

func (a *API) getTenantPolicy(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	p, err := a.svc.GetTenantPolicy(r.Context(), tenantID)
	if err != nil {
		return err
	}
	return readTagged(w, r, p, p.ETag)
}

func (a *API) updateTenantPolicy(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	var req tenantPolicyRequest
	if err := decode(w, r, &req); err != nil {
		return err
	}
	p, err := a.svc.UpdateTenantPolicy(r.Context(), tenantID, service.TenantPolicyInput{MFARequired: req.MFARequired,
		PasswordMinLength: req.PasswordMinLength, MaxFailedLogins: req.MaxFailedLogins, LockoutSeconds: req.LockoutSeconds,
		SignUp: req.SignUp}, m)
	if err != nil {
		return err
	}
	respondTagged(w, r, http.StatusOK, p, p.ETag)
	return nil
}

// ---- applications ----

type applicationRequest struct {
	Name            *string   `json:"name"`
	Type            *string   `json:"type"`
	RedirectURIs    *[]string `json:"redirect_uris"`
	AllowedOrigins  *[]string `json:"allowed_origins"`
	AccessTokenTTL  *int64    `json:"access_token_ttl_seconds"`
	RefreshTokenTTL *int64    `json:"refresh_token_ttl_seconds"`
	Status          *string   `json:"status"`
	WebAuthnRPID    *string   `json:"webauthn_rp_id"`
	WebAuthnOrigins *[]string `json:"webauthn_origins"`
	TrackDevices    *bool     `json:"track_devices"`
	RequireDPoP     *bool     `json:"require_dpop"`
	// Names of user fields; null keeps them, as for the other members.
	TokenFields *[]string `json:"token_fields"`
}

func (q applicationRequest) input() service.ApplicationInput {
	return service.ApplicationInput{Name: q.Name, Type: q.Type, RedirectURIs: q.RedirectURIs, AllowedOrigins: q.AllowedOrigins,
		AccessTokenTTL: q.AccessTokenTTL, RefreshTokenTTL: q.RefreshTokenTTL, Status: q.Status,
		WebAuthnRPID: q.WebAuthnRPID, WebAuthnOrigins: q.WebAuthnOrigins, TrackDevices: q.TrackDevices, RequireDPoP: q.RequireDPoP,
		TokenFields: q.TokenFields}
}

// applicationWithSecret is returned only by create and rotate-secret.
type applicationWithSecret struct {
	*service.ApplicationView
	ClientSecret string `json:"client_secret,omitempty"`
}

func (a *API) createApplication(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	var req applicationRequest
	if err := decode(w, r, &req); err != nil {
		return err
	}
	replayed := replayable(&m)
	app, secret, err := a.svc.CreateApplication(r.Context(), tenantID, req.input(), m)
	if err != nil {
		return err
	}
	created(w, r, applicationWithSecret{ApplicationView: app, ClientSecret: secret}, service.ETag(app), replayed)
	return nil
}

func (a *API) listApplications(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	pg, err := pageFrom(r)
	if err != nil {
		return err
	}
	list, info, err := a.svc.ListApplications(r.Context(), tenantID, pg)
	if err != nil {
		return err
	}
	respondPage(w, r, list, pg, info)
	return nil
}

func (a *API) getApplication(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	app, err := a.svc.GetApplication(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		return err
	}
	return readTagged(w, r, app, service.ETag(app))
}

func (a *API) updateApplication(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	var req applicationRequest
	if err := decode(w, r, &req); err != nil {
		return err
	}
	app, err := a.svc.UpdateApplication(r.Context(), tenantID, r.PathValue("id"), req.input(), m)
	if err != nil {
		return err
	}
	respondTagged(w, r, http.StatusOK, app, service.ETag(app))
	return nil
}

func (a *API) deleteApplication(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.DeleteApplication(r.Context(), tenantID, r.PathValue("id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) rotateSecret(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	app, secret, err := a.svc.RotateApplicationSecret(r.Context(), tenantID, r.PathValue("id"), m)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, applicationWithSecret{ApplicationView: app, ClientSecret: secret})
	return nil
}

func (a *API) listApplicationRoles(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	roles, err := a.svc.ListApplicationRoles(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, roles)
	return nil
}

func (a *API) listApplicationEffectivePermissions(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	perms, err := a.svc.ApplicationEffectivePermissions(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, perms)
	return nil
}

func (a *API) assignApplicationRole(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.AssignApplicationRole(r.Context(), tenantID, r.PathValue("id"), r.PathValue("role_id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) unassignApplicationRole(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.UnassignApplicationRole(r.Context(), tenantID, r.PathValue("id"), r.PathValue("role_id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ---- users ----

type userRequest struct {
	Email         *string `json:"email"`
	Password      *string `json:"password"`
	Name          *string `json:"name"`
	Status        *string `json:"status"`
	EmailVerified *bool   `json:"email_verified"`
	userFieldValues
}

func (a *API) createUser(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	var req userRequest
	if err := decode(w, r, &req); err != nil {
		return err
	}
	replayed := replayable(&m)
	u, err := a.svc.AdminCreateUser(r.Context(), tenantID,
		service.UserInput{Email: req.Email, Password: req.Password, Name: req.Name, EmailVerified: req.EmailVerified, Fields: req.Fields}, m)
	if err != nil {
		return err
	}
	created(w, r, u, service.ETag(u), replayed)
	return nil
}

func (a *API) listUsers(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	pg, err := pageFrom(r)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	list, info, err := a.svc.ListUsers(r.Context(), tenantID, store.UserFilter{Email: q.Get("email"), Status: q.Get("status")}, pg)
	if err != nil {
		return err
	}
	respondPage(w, r, list, pg, info)
	return nil
}

func (a *API) getUser(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	u, err := a.svc.GetUser(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		return err
	}
	return readTagged(w, r, u, service.ETag(u))
}

func (a *API) updateUser(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	var req userRequest
	if err := decode(w, r, &req); err != nil {
		return err
	}
	if req.Email != nil || req.Password != nil {
		return domain.E(domain.KindInvalid, "validation_failed", "email and password cannot be changed through this endpoint")
	}
	u, err := a.svc.UpdateUser(r.Context(), tenantID, r.PathValue("id"),
		service.UserInput{Name: req.Name, Status: req.Status, EmailVerified: req.EmailVerified, Fields: req.Fields}, m)
	if err != nil {
		return err
	}
	respondTagged(w, r, http.StatusOK, u, service.ETag(u))
	return nil
}

func (a *API) deleteUser(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.DeleteUser(r.Context(), tenantID, r.PathValue("id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) unlockUser(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	u, err := a.svc.UnlockUser(r.Context(), tenantID, r.PathValue("id"), m)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, u)
	return nil
}

func (a *API) listUserRoles(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	roles, err := a.svc.ListUserRoles(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, roles)
	return nil
}

func (a *API) listEffectivePermissions(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	perms, err := a.svc.EffectivePermissions(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		return err
	}
	respond(w, r, http.StatusOK, perms)
	return nil
}

func (a *API) assignRole(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.AssignRole(r.Context(), tenantID, r.PathValue("id"), r.PathValue("role_id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) unassignRole(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.UnassignRole(r.Context(), tenantID, r.PathValue("id"), r.PathValue("role_id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

// ---- permissions & roles ----

func (a *API) createPermission(w http.ResponseWriter, r *http.Request) error {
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
	replayed := replayable(&m)
	p, err := a.svc.CreatePermission(r.Context(), tenantID, req.Name, req.Description, m)
	if err != nil {
		return err
	}
	created(w, r, p, "", replayed)
	return nil
}

func (a *API) listPermissions(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	pg, err := pageFrom(r)
	if err != nil {
		return err
	}
	list, info, err := a.svc.ListPermissions(r.Context(), tenantID, pg)
	if err != nil {
		return err
	}
	respondPage(w, r, list, pg, info)
	return nil
}

func (a *API) deletePermission(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.DeletePermission(r.Context(), tenantID, r.PathValue("id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) createRole(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	var req struct {
		Name        string   `json:"name"`
		Description string   `json:"description"`
		Permissions []string `json:"permissions"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	replayed := replayable(&m)
	role, err := a.svc.CreateRole(r.Context(), tenantID, req.Name, req.Description, req.Permissions, m)
	if err != nil {
		return err
	}
	created(w, r, role, service.ETag(role), replayed)
	return nil
}

func (a *API) listRoles(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	pg, err := pageFrom(r)
	if err != nil {
		return err
	}
	list, info, err := a.svc.ListRoles(r.Context(), tenantID, pg)
	if err != nil {
		return err
	}
	respondPage(w, r, list, pg, info)
	return nil
}

func (a *API) getRole(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	role, err := a.svc.GetRole(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		return err
	}
	return readTagged(w, r, role, service.ETag(role))
}

func (a *API) updateRole(w http.ResponseWriter, r *http.Request) error {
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
	role, err := a.svc.UpdateRole(r.Context(), tenantID, r.PathValue("id"), req.Name, req.Description, m)
	if err != nil {
		return err
	}
	respondTagged(w, r, http.StatusOK, role, service.ETag(role))
	return nil
}

func (a *API) deleteRole(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.DeleteRole(r.Context(), tenantID, r.PathValue("id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) setRolePermissions(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	var req struct {
		Permissions *[]string `json:"permissions"`
	}
	if err := decode(w, r, &req); err != nil {
		return err
	}
	if req.Permissions == nil {
		return domain.Invalid("permissions", "is required")
	}
	role, err := a.svc.SetRolePermissions(r.Context(), tenantID, r.PathValue("id"), *req.Permissions, m)
	if err != nil {
		return err
	}
	respondTagged(w, r, http.StatusOK, role, service.ETag(role))
	return nil
}

// ---- sessions & audit ----

func (a *API) listSessions(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	pg, err := pageFrom(r)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	list, info, err := a.svc.ListSessions(r.Context(), tenantID, q.Get("user_id"), q.Get("active") == "true", pg)
	if err != nil {
		return err
	}
	respondPage(w, r, list, pg, info)
	return nil
}

func (a *API) revokeSession(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.RevokeSession(r.Context(), tenantID, "", r.PathValue("id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) listAuditEvents(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	pg, err := pageFrom(r)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	list, info, err := a.svc.ListAuditEvents(r.Context(), tenantID, store.AuditFilter{Type: q.Get("type"), ActorID: q.Get("actor_id")}, pg)
	if err != nil {
		return err
	}
	respondPage(w, r, list, pg, info)
	return nil
}

// exportAuditEvents answers JSON Lines, not the envelope. The whole page is
// read before the first byte is written, so an error is always the envelope.
func (a *API) exportAuditEvents(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.tenantAdmin(r)
	if err != nil {
		return err
	}
	q := r.URL.Query()
	f := store.AuditFilter{Type: q.Get("type"), ActorID: q.Get("actor_id")}
	if f.From, err = timeParam(q, "from"); err != nil {
		return err
	}
	if f.Until, err = timeParam(q, "to"); err != nil {
		return err
	}
	limit := 0 // the default
	if v := q.Get("limit"); v != "" {
		if limit, err = strconv.Atoi(v); err != nil || limit < 1 {
			return domain.Invalid("limit", "must be an integer between 1 and 1000")
		}
	}
	cursor := q.Get("cursor")
	if q.Has("cursor") && cursor == "" {
		return domain.Invalid("cursor", "must not be empty")
	}
	x, err := a.svc.ExportAuditEvents(r.Context(), tenantID, f, cursor, limit)
	if err != nil {
		return err
	}
	var body bytes.Buffer
	for _, line := range x.Lines() {
		raw, err := json.Marshal(line)
		if err != nil {
			return err
		}
		body.Write(raw)
		body.WriteByte('\n')
	}
	w.Header().Set("Content-Type", "application/x-ndjson")
	// A body cut short on the way must not pass for a shorter page.
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	if x.NextCursor != "" {
		w.Header().Set("Next-Cursor", x.NextCursor)
	}
	_, _ = w.Write(body.Bytes())
	return nil
}

// timeParam reads an optional time from the query. Zero means it was not sent;
// a parameter sent empty is refused, as an empty cursor is.
func timeParam(q url.Values, name string) (time.Time, error) {
	if !q.Has(name) {
		return time.Time{}, nil
	}
	return ParseTime(name, q.Get(name))
}

// ParseTime reads the RFC 3339 time v of the field name. GraphQL reads its
// times with it too, so both answer the same.
func ParseTime(name, v string) (time.Time, error) {
	if v == "" {
		return time.Time{}, domain.Invalid(name, "must not be empty")
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return time.Time{}, domain.Invalid(name, "must be an RFC 3339 time")
	}
	return t, nil
}
