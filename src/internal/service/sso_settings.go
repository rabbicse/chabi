package service

import (
	"context"
	"errors"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

// Single sign-on settings, and the checks that every session opened from a
// shared sign-in goes through. Single sign-on itself is not served yet.

// errSSOEnded means that the shared sign-in a session was opened from has
// ended or is missing, so the session counts as ended too. Callers report it
// exactly as they report a revoked session.
var errSSOEnded = errors.New("service: the shared sign-in has ended")

// checkSSOLink checks the shared sign-in that sess was opened from, if any.
// It returns errSSOEnded if it has ended or is missing. If it has only
// expired, the session still works. Every check of a session calls it: code
// exchange, refresh, Authenticate and Introspect.
func (s *Service) checkSSOLink(ctx context.Context, sess *domain.Session) error {
	if sess.SSOSessionID == "" {
		return nil
	}
	err := s.store.CheckSSOSession(ctx, sess.TenantID, sess.UserID, sess.SSOSessionID)
	if errors.Is(err, domain.ErrNotFound) {
		return errSSOEnded
	}
	return err
}

// ssoRedirectOK reports whether raw may be a redirect URI of an application
// that uses single sign-on: https, exactly as written, with a host and no user
// information. Custom schemes and http (even for localhost) are refused,
// because another app could claim them and finish a sign-in silently.
func ssoRedirectOK(raw string) bool {
	if !strings.HasPrefix(raw, "https://") {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.Opaque == "" && u.Fragment == ""
}

func checkSSORedirects(uris []string) error {
	for _, raw := range uris {
		if !ssoRedirectOK(raw) {
			return domain.Invalid("redirect_uris", "every redirect URI must be https while single sign-on is on")
		}
	}
	return nil
}

// SetTenantSSOApplication chooses the tenant's sign-in app, the one that holds
// shared sign-ins, or clears it if applicationID is "". It must be an active
// confidential application in the tenant, read from the database.
//
// Any change, including setting the same application again, ends every
// shared sign-in of the tenant and then revokes the sessions opened from
// them. If that fails, the change has still been made and the error is
// returned, so the caller can try again.
func (s *Service) SetTenantSSOApplication(ctx context.Context, tenantID, applicationID string, m Meta) error {
	t, err := s.store.GetTenant(ctx, tenantID)
	if err != nil {
		return err
	}
	if applicationID != "" {
		a, err := s.store.GetApplication(ctx, tenantID, applicationID)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return err
		}
		if err != nil || a.Status != domain.StatusActive || a.Type != domain.AppConfidential {
			return domain.Invalid("sso_application_id", "must be an active confidential application in this tenant")
		}
	}
	now := s.now()
	if err := s.store.SetTenantSSOApplication(ctx, tenantID, applicationID, now); err != nil {
		return err
	}
	ended, revoked, err := s.endTenantSSO(ctx, tenantID, now)
	s.audit(ctx, tenantID, "tenant.sso_application.changed", m, tenantID, map[string]string{
		"previous_application_id": t.SSOApplicationID, "application_id": applicationID,
		"sso_sessions_ended": strconv.Itoa(ended), "sessions_revoked": strconv.Itoa(revoked),
	})
	return err
}

// SetApplicationSSO allows or stops an application opening sessions from a
// shared sign-in. Allowing it needs every redirect URI to be https. Stopping
// it ends nothing: sessions already open keep working.
func (s *Service) SetApplicationSSO(ctx context.Context, tenantID, applicationID string, enabled bool, m Meta) error {
	a, err := s.store.GetApplication(ctx, tenantID, applicationID)
	if err != nil {
		return err
	}
	if enabled {
		if err := checkSSORedirects(a.RedirectURIs); err != nil {
			return err
		}
	}
	if err := s.store.SetApplicationSSO(ctx, tenantID, applicationID, enabled, s.now()); err != nil {
		return err
	}
	s.audit(ctx, tenantID, "application.sso.updated", m, applicationID, map[string]string{"sso_enabled": strconv.FormatBool(enabled)})
	return nil
}

// endTenantSSO ends every shared sign-in of the tenant, then revokes the
// sessions opened from them. Ending comes first, so that none can open a new
// session after its sessions are revoked.
func (s *Service) endTenantSSO(ctx context.Context, tenantID string, at time.Time) (ended, revoked int, err error) {
	all := store.SSOFilter{All: true}
	if ended, err = s.store.EndSSOSessions(ctx, tenantID, all, at); err != nil {
		return 0, 0, err
	}
	revoked, err = s.store.RevokeSSOSessions(ctx, tenantID, all, at)
	return ended, revoked, err
}

// endTenantSSOFor is endTenantSSO for an event other than a settings change,
// audited as sso.ended with the reason.
func (s *Service) endTenantSSOFor(ctx context.Context, tenantID, reason string, m Meta) error {
	ended, revoked, err := s.endTenantSSO(ctx, tenantID, s.now())
	s.auditSSOEnded(ctx, tenantID, reason, ended, revoked, err, m)
	return err
}

func (s *Service) auditSSOEnded(ctx context.Context, tenantID, reason string, ended, revoked int, err error, m Meta) {
	md := map[string]string{"reason": reason, "sso_sessions_ended": strconv.Itoa(ended), "sessions_revoked": strconv.Itoa(revoked)}
	if err != nil {
		md["incomplete"] = "true"
		s.log.Error("shared sign-ins not fully ended", "tenant_id", tenantID, "reason", reason, "error", err)
	}
	s.audit(ctx, tenantID, "sso.ended", m, tenantID, md)
}

// isSignInApp reports whether applicationID is the tenant's sign-in app,
// reading the tenant from the database.
func (s *Service) isSignInApp(ctx context.Context, tenantID, applicationID string) (bool, error) {
	t, err := s.store.GetTenant(ctx, tenantID)
	if err != nil {
		return false, err
	}
	return t.SSOApplicationID != "" && t.SSOApplicationID == applicationID, nil
}
