package main

import (
	"errors"
	"net/http"
	"slices"

	"github.com/rabbicse/chabi/examples/admin-console/api/chabi"
)

// adminPermission is what makes a user a tenant administrator in Chabi
// (docs/authorization.md): the reserved permission of the chabi-admin role.
const adminPermission = "chabi:admin"

// notAdminMessage is the fixed text of the not_admin error.
const notAdminMessage = "This account is not a tenant administrator"

// verdict is what introspection says about a session's access token.
type verdict int

const (
	verdictAdmin    verdict = iota
	verdictNotAdmin         // active, but without chabi:admin (or without a tenant)
	verdictInactive         // revoked or expired at Chabi
)

// checkAdmin asks Chabi, live, whether token belongs to a tenant
// administrator. With wantTenant set, the token must also still be of that
// tenant. The console adds no rule of its own: chabi:admin in introspection's
// permissions is Chabi's answer, and Chabi checks every management call again.
func (a *app) checkAdmin(r *http.Request, token, wantTenant string) (chabi.Introspection, verdict, error) {
	in, err := a.chabi.Introspect(a.withMeta(r), token)
	if err != nil {
		return in, 0, err
	}
	switch {
	case !in.Active:
		return in, verdictInactive, nil
	case in.TenantID == "" || !slices.Contains(in.Permissions, adminPermission):
		return in, verdictNotAdmin, nil
	case wantTenant != "" && in.TenantID != wantTenant:
		return in, verdictNotAdmin, nil
	}
	return in, verdictAdmin, nil
}

// admit finishes a sign-in (password, or password then code): only a tenant
// administrator gets a session, and its tenant is introspection's tid. Anyone
// else is signed out at Chabi at once and gets no session cookie.
func (a *app) admit(w http.ResponseWriter, r *http.Request, t chabi.Tokens) {
	refuse := func() {
		a.endSession(r, t.RefreshToken, t.SessionID)
		if hasCookie(r, a.cookies.mfaName) {
			a.cookies.clear(w, a.cookies.mfaName)
		}
	}
	if t.SessionID == "" {
		refuse()
		a.writeChabiError(w, chabi.Upstream("Chabi's tokens have no session ID"))
		return
	}
	in, v, err := a.checkAdmin(r, t.AccessToken, "")
	switch {
	case err != nil:
		refuse()
		a.writeChabiError(w, err)
	case v == verdictInactive:
		refuse()
		writeError(w, http.StatusUnauthorized, "invalid_token", "the new session is not active")
	case v == verdictNotAdmin:
		refuse()
		writeError(w, http.StatusForbidden, "not_admin", notAdminMessage)
	default:
		a.signedIn(w, r, t, in.TenantID)
	}
}

// revoked ends a session whose user is no longer a tenant administrator:
// signed out at Chabi, cookie cleared, 403 not_admin.
func (a *app) revoked(w http.ResponseWriter, r *http.Request, s sessionData) {
	a.endSession(r, s.RefreshToken, s.SessionID)
	a.cookies.clear(w, a.cookies.name)
	writeError(w, http.StatusForbidden, "not_admin", notAdminMessage)
}

// ended answers for a session Chabi no longer knows (revoked or expired
// there): cookie cleared, 401 invalid_token.
func (a *app) ended(w http.ResponseWriter, s sessionData) {
	a.refresh.forget(s.SessionID)
	a.cookies.clear(w, a.cookies.name)
	writeError(w, http.StatusUnauthorized, "invalid_token", "the session has ended")
}

// me is the page-load check: introspection again (roles are read live), so
// an administrator whose role was removed is signed out here.
func (a *app) me(w http.ResponseWriter, r *http.Request, _ claims) {
	s := sessionFrom(r.Context())
	in, v, err := a.checkAdmin(r, s.AccessToken, s.TenantID)
	switch {
	case err != nil:
		a.userFail(w, err)
	case v == verdictInactive:
		a.ended(w, s)
	case v == verdictNotAdmin:
		a.revoked(w, r, s)
	default:
		writeJSON(w, http.StatusOK, struct {
			UserID          string `json:"user_id"`
			Email           string `json:"email"`
			TenantID        string `json:"tenant_id"`
			ConsoleClientID string `json:"console_client_id"`
		}{in.Sub, in.Email, s.TenantID, a.cfg.ClientID})
	}
}

// manageFail answers a failed management call. forbidden may mean the user
// has lost chabi:admin since sign-in: introspection decides between signing
// them out (not_admin), ending an inactive session as /bff/me does, and
// passing Chabi's forbidden on.
func (a *app) manageFail(w http.ResponseWriter, r *http.Request, err error) {
	var e *chabi.Error
	if errors.As(err, &e) && e.Code == "forbidden" {
		s := sessionFrom(r.Context())
		_, v, ierr := a.checkAdmin(r, s.AccessToken, s.TenantID)
		switch {
		case ierr != nil:
		case v == verdictInactive:
			a.ended(w, s)
			return
		case v == verdictNotAdmin:
			a.revoked(w, r, s)
			return
		}
	}
	a.userFail(w, err)
}
