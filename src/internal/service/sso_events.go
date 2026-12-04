package service

import (
	"context"
	"errors"
	"strconv"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

// The events that end a user's shared sign-ins (single sign-on): a password
// reset or change, MFA turned on or off, the user disabled, and an
// administrator's call. Settings changes that end every shared sign-in of a
// tenant are in sso_settings.go.

// EndUserSSO ends every shared sign-in of the user, then revokes the sessions
// opened from them. Sessions opened normally are kept. It is for
// administrators: check who is asking first. If ending or revoking fails, the
// error is returned and calling it again finishes the job.
func (s *Service) EndUserSSO(ctx context.Context, tenantID, userID string, m Meta) error {
	if userID == "" {
		return domain.ErrNotFound
	}
	if _, err := s.store.GetUser(ctx, tenantID, userID); err != nil {
		return err
	}
	return s.endUserSSO(ctx, tenantID, userID, "administrator", m)
}

// endUserSSO ends every shared sign-in of the user, then revokes the sessions
// opened from them. Ending comes first, so that none can open a new session
// after its sessions are revoked. It is audited as sso.ended about the user;
// a failure is also logged and returned.
func (s *Service) endUserSSO(ctx context.Context, tenantID, userID, reason string, m Meta) error {
	f, now := store.SSOFilter{UserID: userID}, s.now()
	ended, err := s.store.EndSSOSessions(ctx, tenantID, f, now)
	revoked := 0
	if err == nil {
		revoked, err = s.store.RevokeSSOSessions(ctx, tenantID, f, now)
	}
	s.auditSSOEnded(ctx, tenantID, userID, reason, ended, revoked, err, m)
	return err
}

// keepSession keeps the session making a security change (p's) open when
// the user's shared sign-ins end next. A session opened from a shared sign-in
// is detached from it first, which needs the session to be active and the
// user's. Its shared sign-in must not have ended, checked before and after
// detaching: a shared logout may have ended it already, and then the session
// must end too, so it is revoked. Call it after the change is stored and
// before the shared sign-ins are ended.
//
// It reports whether the session is kept, so that the caller can leave it out
// when it revokes the user's other sessions. An error means the session may
// not have been revoked as it should; the caller goes on ending the others
// and returns it.
func (s *Service) keepSession(ctx context.Context, p *Principal, m Meta) (bool, error) {
	if p.SessionID == "" {
		return false, nil
	}
	sess, err := s.store.GetSession(ctx, p.SessionID)
	if errors.Is(err, domain.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if sess.TenantID != p.TenantID || sess.UserID != p.UserID {
		return false, nil
	}
	if sess.SSOSessionID == "" {
		return true, nil
	}
	err = s.checkSSOLink(ctx, sess)
	if err == nil {
		err = s.store.DetachSession(ctx, sess.TenantID, sess.UserID, sess.ID, sess.SSOSessionID, s.now())
		if err == nil {
			// sess still names the shared sign-in it was opened from.
			err = s.checkSSOLink(ctx, sess)
		}
	}
	if err == nil {
		s.audit(ctx, sess.TenantID, "session.sso_detached", m, sess.UserID,
			map[string]string{"session_id": sess.ID, "sso_session_id": sess.SSOSessionID})
		return true, nil
	}
	if rerr := s.store.RevokeSession(ctx, sess.ID, s.now()); rerr != nil && !errors.Is(rerr, domain.ErrNotFound) {
		s.log.Error("the session making a change was not revoked", "session_id", sess.ID, "error", rerr)
		return false, rerr
	}
	if errors.Is(err, errSSOEnded) || errors.Is(err, domain.ErrConflict) {
		return false, nil
	}
	return false, err
}

// keptID is the session to leave out when revoking the user's sessions.
func keptID(p *Principal, keep bool) string {
	if keep {
		return p.SessionID
	}
	return ""
}

// firstError returns the first error that is not nil.
func firstError(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) auditSSOEnded(ctx context.Context, tenantID, target, reason string, ended, revoked int, err error, m Meta) {
	md := map[string]string{"reason": reason, "sso_sessions_ended": strconv.Itoa(ended), "sessions_revoked": strconv.Itoa(revoked)}
	if err != nil {
		md["incomplete"] = "true"
		s.log.Error("shared sign-ins not fully ended", "tenant_id", tenantID, "target_id", target, "reason", reason, "error", err)
	}
	s.audit(ctx, tenantID, "sso.ended", m, target, md)
}
