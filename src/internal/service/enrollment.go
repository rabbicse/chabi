package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
)

// Enrolment at sign-in. When a tenant's mfa_required rule covers a user who
// has no MFA, the first step of a sign-in opens nothing: it answers
// mfa_enrollment_required with an enrollment_token, with which the
// application starts setting up an authenticator for the user
// (BeginMFAEnrollment). The token is never stored, logged or audited.

// EnrollmentTokenTTL is how long an enrollment_token lasts: as long as a new
// TOTP secret waits for its first code.
const EnrollmentTokenTTL = totpSetupTTL

// enrollmentChallenge is the content of an enrollment_token. It shows that a
// user gave the right first factor to one application. Like mfaChallenge, it
// is sealed and not stored, and it stops working if the password changes or
// once the user has a confirmed MFA record.
type enrollmentChallenge struct {
	TenantID string `json:"t"`
	UserID   string `json:"u"`
	Password string `json:"p"`
	Expires  int64  `json:"e"`
	// External and OPAQUE mark the first step, as in mfaChallenge.
	External bool `json:"x,omitempty"`
	OPAQUE   bool `json:"o,omitempty"`
	// grants are what openEnrollmentToken checked. They are not sealed.
	grants *grants
}

func (ch *enrollmentChallenge) firstFactor() firstFactor { return sealedFactor(ch.External, ch.OPAQUE) }

// requireEnrollment returns the error that asks for enrolment, with an
// enrollment_token for u at app, marked with the first step f. The caller
// has just checked f. Without the MFA key nobody can enrol, so the answer is
// ErrMFAUnavailable.
func (s *Service) requireEnrollment(app *domain.Application, u *domain.User, f firstFactor) error {
	if s.vault == nil {
		return domain.ErrMFAUnavailable
	}
	raw, err := json.Marshal(enrollmentChallenge{TenantID: u.TenantID, UserID: u.ID,
		Password: s.vault.MAC(macPassword, u.ID, u.PasswordHash), Expires: s.now().Add(EnrollmentTokenTTL).UnixMilli(),
		External: f == externalFactor, OPAQUE: f == opaqueFactor})
	if err != nil {
		return err
	}
	e := *domain.ErrMFAEnrollmentRequired
	e.Details = map[string]string{"enrollment_token": s.vault.Seal(sealEnrollment, app.ID, raw),
		"expires_in": itoa(int(EnrollmentTokenTTL.Seconds()))}
	return &e
}

// openEnrollmentToken checks an enrollment_token for app and returns its user
// and its content. It uses nothing up. Every reason to refuse the token is
// ErrInvalidEnrollmentToken: a bad seal or another application, expired,
// another tenant, a user who is gone or not active, a password changed
// since, or a user who has a confirmed MFA record. That makes the token
// single use, since completeEnrollment confirms the record with a
// compare-and-swap, so that of two confirmations only one wins. A token is not
// refused because the tenant's rule was turned off meanwhile.
func (s *Service) openEnrollmentToken(ctx context.Context, app *domain.Application, token string, m Meta) (*domain.User, *enrollmentChallenge, error) {
	if s.vault == nil {
		return nil, nil, domain.ErrMFAUnavailable
	}
	raw, err := s.vault.Open(sealEnrollment, app.ID, token)
	if err != nil {
		return nil, nil, domain.ErrInvalidEnrollmentToken
	}
	var ch enrollmentChallenge
	if err := json.Unmarshal(raw, &ch); err != nil {
		return nil, nil, domain.ErrInvalidEnrollmentToken
	}
	// The seal binds the application, and so its tenant, already; this
	// checks that the content agrees.
	if ch.TenantID != app.TenantID || s.now().UnixMilli() >= ch.Expires {
		return nil, nil, domain.ErrInvalidEnrollmentToken
	}
	u, err := s.store.GetUser(ctx, ch.TenantID, ch.UserID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil, domain.ErrInvalidEnrollmentToken
	}
	if err != nil {
		return nil, nil, err
	}
	if u.Status != domain.StatusActive || !security.ConstantTimeEqual(ch.Password, s.vault.MAC(macPassword, u.ID, u.PasswordHash)) {
		return nil, nil, domain.ErrInvalidEnrollmentToken
	}
	rec, err := s.activeMFA(ctx, u.TenantID, u.ID)
	if err != nil {
		return nil, nil, err
	}
	if rec != nil {
		return nil, nil, domain.ErrInvalidEnrollmentToken
	}
	// Before MFA is turned on: the recovery codes are answered only by a
	// sign-in that finishes.
	if ch.grants, err = s.checkTokenFits(ctx, app, u, []string{ch.firstFactor().authMethod(), domain.AuthTOTP}, nil, m); err != nil {
		return nil, nil, err
	}
	return u, &ch, nil
}

// BeginMFAEnrollment starts setting up an authenticator app for the user an
// enrollment_token names, as BeginTOTP does for a signed-in user. Calling it
// again replaces the unconfirmed secret. It opens no session.
func (s *Service) BeginMFAEnrollment(ctx context.Context, app *domain.Application, enrollmentToken string) (*TOTPSetup, error) {
	u, _, err := s.openEnrollmentToken(ctx, app, enrollmentToken, Meta{})
	if err != nil {
		return nil, err
	}
	setup, err := s.startTOTP(ctx, u)
	if errors.Is(err, domain.ErrMFAAlreadyEnabled) {
		// Confirmed since the token was checked.
		return nil, domain.ErrInvalidEnrollmentToken
	}
	return setup, err
}

// completeEnrollment finishes enrolment at sign-in: it checks the
// enrollment_token and the first code of the authenticator app that
// BeginMFAEnrollment set up, turns MFA on as ConfirmTOTP does, and finishes
// the second step with method totp. m then carries the recovery codes, for
// the sign-in's answer. With passwordOnly, as single sign-on asks, a token
// whose first step was not the password is refused with errSSOFirstStep
// before the code is looked at.
//
// Wrong codes are not counted, as in ConfirmTOTP: whoever holds the token can
// read the secret anyway. Confirming is a compare-and-swap on the record, so
// of several requests with one token only one succeeds; the others get
// mfa_busy, or invalid_enrollment_token once MFA is on.
func (s *Service) completeEnrollment(ctx context.Context, app *domain.Application, token, code string, m Meta, passwordOnly bool) (*domain.User, Meta, error) {
	u, ch, err := s.openEnrollmentToken(ctx, app, token, m)
	if err != nil {
		return nil, m, err
	}
	first := ch.firstFactor()
	m.grants = ch.grants
	if passwordOnly && first != passwordFactor {
		return nil, m, errSSOFirstStep
	}
	now := s.now()
	rec, err := s.store.GetMFA(ctx, u.TenantID, u.ID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, m, domain.ErrMFANotStarted
	}
	if err != nil {
		return nil, m, err
	}
	if rec.ConfirmedAt != nil {
		return nil, m, domain.ErrInvalidEnrollmentToken
	}
	if !now.Before(rec.CreatedAt.Add(totpSetupTTL)) {
		return nil, m, domain.ErrMFANotStarted
	}
	secret, err := s.vault.Open(sealTOTP, mfaOwner(rec), rec.TOTPSecret)
	if err != nil {
		return nil, m, fmt.Errorf("mfa: the new secret cannot be decrypted; check that every instance has the same CHABI_MFA_KEY: %w", err)
	}
	step, ok := security.MatchTOTP(secret, code, now)
	if !ok {
		return nil, m, domain.ErrInvalidMFACode
	}
	if err := s.prepareView(ctx, u, &m); err != nil {
		return nil, m, err
	}
	codes, hashes := s.newRecoveryCodes(rec)
	rec.ConfirmedAt, rec.LastStep, rec.RecoveryHashes = &now, step, hashes
	if err := s.store.UpdateMFA(ctx, rec); err != nil {
		return nil, m, busy(err)
	}
	m.ActorType, m.ActorID = "user", u.ID
	s.audit(ctx, u.TenantID, "user.mfa.enabled", m, u.ID, nil)
	// MFA is on now. The sessions and shared sign-ins the user had were
	// opened without it; this sign-in's are opened after this. As in
	// ConfirmTOTP, a failure here is logged and does not stop the sign-in;
	// a shared sign-in left over is refused by its security stamp.
	bg := context.WithoutCancel(ctx)
	_ = s.endUserSSO(bg, u.TenantID, u.ID, "mfa_enabled", m) // logged and audited
	if _, err := s.store.RevokeUserSessions(bg, u.TenantID, u.ID, "", now); err != nil {
		s.log.Error("other sessions not ended after MFA was turned on", "user_id", u.ID, "error", err)
	}
	s.notifyMFA(ctx, u, "turned on")
	u, m, err = s.secondStepDone(ctx, u, rec, m, first, domain.AuthTOTP)
	if err != nil {
		return nil, m, err
	}
	m.recoveryCodes = codes
	return u, m, nil
}
