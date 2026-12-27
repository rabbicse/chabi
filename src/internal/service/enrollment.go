package service

import (
	"context"
	"encoding/json"
	"errors"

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
// since, or a user who has a confirmed MFA record (which also makes the token
// single use: confirming is a compare-and-swap on the record). A token is not
// refused because the tenant's rule was turned off meanwhile.
func (s *Service) openEnrollmentToken(ctx context.Context, app *domain.Application, token string) (*domain.User, *enrollmentChallenge, error) {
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
	return u, &ch, nil
}

// BeginMFAEnrollment starts setting up an authenticator app for the user an
// enrollment_token names, as BeginTOTP does for a signed-in user. Calling it
// again replaces the unconfirmed secret. It opens no session.
func (s *Service) BeginMFAEnrollment(ctx context.Context, app *domain.Application, enrollmentToken string, m Meta) (*TOTPSetup, error) {
	u, _, err := s.openEnrollmentToken(ctx, app, enrollmentToken)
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
