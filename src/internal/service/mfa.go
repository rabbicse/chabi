package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/mailer"
	"github.com/rabbicse/chabi/src/internal/security"
)

// Multi-factor authentication (MFA): an authenticator app (TOTP, RFC 6238),
// with recovery codes for when it is lost.
//
// For a user with MFA, the password alone never opens a session. It only gets
// an mfa_token, which a second request exchanges together with a code. Every
// sign-in path must either ask for that code or refuse the user. If Chabi
// cannot read the user's MFA record or check a code, sign-in fails.

const (
	// MFATokenTTL is how long a user has to enter a code after the password.
	MFATokenTTL = 5 * time.Minute

	totpSetupTTL      = 10 * time.Minute
	recoveryCodeCount = 10
	maxMFALock        = 24 * time.Hour
	// mfaAttempts limits how often a change is tried again because another
	// request changed the record first.
	mfaAttempts = 10

	sealTOTP      = "totp secret"
	sealChallenge = "mfa token"
	// sealEnrollment is the enrollment_token's own label, so that it can
	// never be opened as an mfa_token, nor an mfa_token as one.
	sealEnrollment = "mfa enrollment token"
	macRecovery    = "recovery code"
	macPassword    = "password"
)

// MFAStatus is what users can see about their own MFA.
type MFAStatus struct {
	Enabled           bool       `json:"enabled"`
	EnabledAt         *time.Time `json:"enabled_at,omitempty"`
	RecoveryCodesLeft int        `json:"recovery_codes_left"`
	// WebAuthnCredentials counts the live security keys (0 while WebAuthn
	// is off).
	WebAuthnCredentials int `json:"webauthn_credentials"`
}

// TOTPSetup holds the new secret. It is shown only once.
type TOTPSetup struct {
	Secret    string `json:"secret"`
	URI       string `json:"otpauth_uri"`
	ExpiresIn int64  `json:"expires_in"`
}

// mfaChallenge is the content of an mfa_token. It shows that a user gave the
// right password to one application. The token itself is not stored: it is
// encrypted, and it stops working if the password or MFA setup changes.
//
// It works once. Number orders it among the user's tokens, and a second step
// that succeeds with it raises the MFA record's TokensSpentThrough to Number
// in the same write that uses up the code (or clears the guesses, for a
// security key). From then on the record refuses it, and every token of the
// user with the same or a lower number. A wrong code or key spends nothing.
type mfaChallenge struct {
	TenantID string `json:"t"`
	UserID   string `json:"u"`
	MFAID    string `json:"m"`
	Password string `json:"p"`
	Expires  int64  `json:"e"`
	// Number is the issue time in Unix nanoseconds (from the clock, which
	// steps in milliseconds), or one more than the record's
	// TokensSpentThrough if that is higher, so a token issued after a sign-in
	// finished is never already spent, even if this instance's clock is
	// behind the one that finished it. A token without it is from a version
	// that did not have it and is refused.
	Number int64 `json:"n"`
	// External marks a first step at a social provider rather than the
	// password, so the second step does not reset the count of wrong
	// passwords either. Tokens without it are a password's.
	External bool `json:"x,omitempty"`
	// OPAQUE marks a first step with OPAQUE, which single sign-on does not
	// accept.
	OPAQUE bool `json:"o,omitempty"`
	// grants are what openMFAToken checked. They are not sealed.
	grants *grants
}

func (ch *mfaChallenge) firstFactor() firstFactor { return sealedFactor(ch.External, ch.OPAQUE) }

// sealedFactor is the first step a sealed token marks: a social provider
// (external), OPAQUE, or else the password.
func sealedFactor(external, opaque bool) firstFactor {
	switch {
	case external:
		return externalFactor
	case opaque:
		return opaqueFactor
	}
	return passwordFactor
}

func mfaOwner(m *domain.MFA) string { return m.TenantID + "/" + m.UserID + "/" + m.ID }

// activeMFA returns the user's MFA record, or nil if MFA is not turned on. If
// it returns an error, the caller must not sign the user in.
func (s *Service) activeMFA(ctx context.Context, tenantID, userID string) (*domain.MFA, error) {
	rec, err := s.store.GetMFA(ctx, tenantID, userID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if rec.ConfirmedAt == nil {
		return nil, nil
	}
	return rec, nil
}

// requireMFA returns the error that asks for the second step. The caller has
// just checked the password. Its details say "webauthn": "true" when the user
// can use a key with this application: a verifier is wired, the application
// has a relying party and the user has a live key for its RP ID.
func (s *Service) requireMFA(ctx context.Context, app *domain.Application, u *domain.User, rec *domain.MFA, f firstFactor) error {
	if s.vault == nil {
		return errors.New("mfa: a user with MFA cannot sign in because CHABI_MFA_KEY is not set")
	}
	raw, err := json.Marshal(mfaChallenge{TenantID: u.TenantID, UserID: u.ID, MFAID: rec.ID,
		Password: s.vault.MAC(macPassword, u.ID, u.PasswordHash), Expires: s.now().Add(MFATokenTTL).UnixMilli(),
		Number:   max(s.now().UnixNano(), rec.TokensSpentThrough+1),
		External: f == externalFactor, OPAQUE: f == opaqueFactor})
	if err != nil {
		return err
	}
	e := *domain.ErrMFARequired
	e.Details = map[string]string{"mfa_token": s.vault.Seal(sealChallenge, app.ID, raw),
		"expires_in": itoa(int(MFATokenTTL.Seconds()))}
	keys, err := s.loginKeys(ctx, app, rec)
	if err != nil {
		// The hint is a convenience; the password step must not fail for it.
		s.log.Error("security keys not listed for the mfa_required hint", "user_id", u.ID, "error", err)
	}
	if len(keys) > 0 {
		e.Details["webauthn"] = "true"
	}
	return &e
}

// openMFAToken checks an mfa_token and returns its user, their MFA record and
// its content. It uses nothing up and counts nothing. It refuses a token
// that is already spent, but only the write that finishes the second step
// (useMFACode or spendMFAToken) decides, since another request may spend it
// after this check.
func (s *Service) openMFAToken(ctx context.Context, app *domain.Application, token string, m Meta) (*domain.User, *domain.MFA, *mfaChallenge, error) {
	if s.vault == nil {
		return nil, nil, nil, domain.ErrMFAUnavailable
	}
	raw, err := s.vault.Open(sealChallenge, app.ID, token)
	if err != nil {
		return nil, nil, nil, domain.ErrInvalidMFAToken
	}
	var ch mfaChallenge
	if err := json.Unmarshal(raw, &ch); err != nil {
		return nil, nil, nil, domain.ErrInvalidMFAToken
	}
	if ch.TenantID != app.TenantID || s.now().UnixMilli() >= ch.Expires {
		return nil, nil, nil, domain.ErrInvalidMFAToken
	}
	u, err := s.store.GetUser(ctx, ch.TenantID, ch.UserID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil, nil, domain.ErrInvalidMFAToken
	}
	if err != nil {
		return nil, nil, nil, err
	}
	if u.Status != domain.StatusActive || !security.ConstantTimeEqual(ch.Password, s.vault.MAC(macPassword, u.ID, u.PasswordHash)) {
		return nil, nil, nil, domain.ErrInvalidMFAToken
	}
	rec, err := s.activeMFA(ctx, u.TenantID, u.ID)
	if err != nil {
		return nil, nil, nil, err
	}
	// The mark is never below 0, so this also refuses a token without a
	// number (from a version before tokens were single use).
	if rec == nil || rec.ID != ch.MFAID || ch.Number <= rec.TokensSpentThrough {
		return nil, nil, nil, domain.ErrInvalidMFAToken
	}
	// Before a code is used: the user's grants may have grown since the
	// first step.
	if ch.grants, err = s.checkTokenFits(ctx, app, u, []string{ch.firstFactor().authMethod(), domain.AuthWebAuthn}, nil, m); err != nil {
		return nil, nil, nil, err
	}
	return u, rec, &ch, nil
}

// completeMFA checks both the mfa_token and the code, and uses up the code.
func (s *Service) completeMFA(ctx context.Context, app *domain.Application, token, code string, m Meta) (*domain.User, Meta, error) {
	return s.completeMFAStep(ctx, app, token, code, m, false)
}

// completeMFAStep is completeMFA. With passwordOnly, as single sign-on asks,
// it refuses an mfa_token whose first step was not the password checked
// directly (a social or OPAQUE sign-in) with errSSOFirstStep, before the code
// is checked or used.
func (s *Service) completeMFAStep(ctx context.Context, app *domain.Application, token, code string, m Meta, passwordOnly bool) (*domain.User, Meta, error) {
	u, rec, ch, err := s.openMFAToken(ctx, app, token, m)
	if err != nil {
		return nil, m, err
	}
	first := ch.firstFactor()
	if passwordOnly && first != passwordFactor {
		return nil, m, errSSOFirstStep
	}
	m.ActorType, m.ActorID = "user", u.ID
	m.grants = ch.grants
	if err := s.prepareView(ctx, u, &m); err != nil {
		return nil, m, err
	}
	kind, err := s.useMFACodeFor(ctx, rec, code, ch.Number, m, s.store.UpdateMFA)
	if err != nil {
		return nil, m, err
	}
	return s.secondStepDone(ctx, u, rec, m, first, kind)
}

// secondStepDone finishes a sign-in whose second step, with a code or a
// security key, has just succeeded on the MFA record rec: it records the
// sign-in time and, if the first step was the password, clears the count of
// wrong passwords. It notes rec in m, so that remember_device can remember
// the device whichever way the step was done, and notes the two steps
// (second is domain.AuthTOTP, domain.AuthRecovery or domain.AuthWebAuthn)
// for the session.
func (s *Service) secondStepDone(ctx context.Context, u *domain.User, rec *domain.MFA, m Meta, first firstFactor, second string) (*domain.User, Meta, error) {
	if err := s.recordSignIn(ctx, u, first, s.now()); err != nil {
		return nil, m, err
	}
	m.mfaID = rec.ID
	m.authMethods = []string{first.authMethod(), second}
	return u, m, nil
}

// LoginMFA is the second step of Login.
func (s *Service) LoginMFA(ctx context.Context, app *domain.Application, mfaToken, code string, m Meta) (*Tokens, *UserView, error) {
	// Before anything of this step is spent.
	if err := s.checkIssuance(app, m); err != nil {
		return nil, nil, err
	}
	m.answersUser = true
	u, m, err := s.completeMFA(ctx, app, mfaToken, code, m)
	if err != nil {
		return nil, nil, err
	}
	return s.signIn(ctx, app, u, m)
}

// AuthorizeWithMFA is the second step of AuthorizeWithPassword. The request
// and the origin are checked again because they can differ from the first
// step's.
func (s *Service) AuthorizeWithMFA(ctx context.Context, req AuthorizeRequest, mfaToken, code, origin string, m Meta) (*Authorization, error) {
	return s.authorize(ctx, req, origin, func(app *domain.Application) (*domain.User, Meta, error) {
		return s.completeMFA(ctx, app, mfaToken, code, m)
	})
}

// LoginSecondStep is the second step of Login: an mfa_token with either a
// code (LoginMFA) or a security key's answer to a challenge from
// BeginWebAuthnLogin, or an enrollment_token with the first code of the
// authenticator app set up with it (completeEnrollment). It refuses input
// that mixes them or carries a first step's fields. Input without WebAuthn,
// enrollment or first-step fields goes to LoginMFA unchanged, so a missing
// mfa_token stays invalid_mfa_token. While WebAuthn (or social sign-in) is
// off, input with any WebAuthn (or external) field is not found, as if the
// fields did not exist. A passkey field is always refused: a passkey is a
// first step.
func (s *Service) LoginSecondStep(ctx context.Context, app *domain.Application, in SignInInput, m Meta) (*Tokens, *UserView, error) {
	// Before anything of this step is spent.
	if err := s.checkIssuance(app, m); err != nil {
		return nil, nil, err
	}
	m.answersUser = true
	// A passkey sign-in finishes at its own route, never here.
	if in.passkey() {
		if !s.passkeys {
			return nil, nil, domain.ErrNotFound
		}
		return nil, nil, errMixedSecondStep
	}
	// A social sign-in finishes at its own route, never here.
	if in.external() {
		if s.socialVault == nil {
			return nil, nil, domain.ErrNotFound
		}
		return nil, nil, errMixedSecondStep
	}
	if in.webAuthn() {
		if err := s.checkWebAuthnInput(in); err != nil {
			if errors.Is(err, errMixedWebAuthn) {
				err = errMixedSecondStep
			}
			return nil, nil, err
		}
		u, m, err := s.completeWebAuthn(ctx, app, in.MFAToken, in.WebAuthnChallengeID, in.WebAuthnCredential, m)
		if err != nil {
			return nil, nil, err
		}
		return s.signIn(ctx, app, u, m)
	}
	if in.Email != "" || in.Password != "" || in.OPAQUELoginID != "" || len(in.KE3) > 0 {
		return nil, nil, errMixedSecondStep
	}
	if in.EnrollmentToken != "" {
		if in.MFAToken != "" {
			return nil, nil, errMixedSecondStep
		}
		u, m, err := s.completeEnrollment(ctx, app, in.EnrollmentToken, in.MFACode, m, false)
		if err != nil {
			return nil, nil, err
		}
		return s.signIn(ctx, app, u, m)
	}
	return s.LoginMFA(ctx, app, in.MFAToken, in.MFACode, m)
}

// SignInInput is what an application sends to sign a user in: either an email
// and password or, for the second step, an mfa_token and a code.
type SignInInput struct {
	Email, Password   string
	MFAToken, MFACode string
	// EnrollmentToken finishes enrolment at sign-in in place of MFAToken,
	// with MFACode the first code of the authenticator app that
	// BeginMFAEnrollment set up.
	EnrollmentToken string
	// OPAQUELoginID and KE3 finish an OPAQUE sign-in in place of the email
	// and password.
	OPAQUELoginID string
	KE3           []byte
	// WebAuthnChallengeID and WebAuthnCredential finish the second step with
	// a security key in place of MFACode, together with MFAToken.
	WebAuthnChallengeID string
	WebAuthnCredential  []byte
	// ExternalState and ExternalCode finish a social sign-in started with
	// StartExternalAuthorize, in place of every other field: the state from
	// the start and the code the provider sent back.
	ExternalState, ExternalCode string
	// PasskeyChallengeID and PasskeyCredential finish a passkey sign-in
	// started with BeginPasskeyLogin, in place of every other field.
	PasskeyChallengeID string
	PasskeyCredential  []byte
}

func (in SignInInput) webAuthn() bool {
	return in.WebAuthnChallengeID != "" || len(in.WebAuthnCredential) > 0
}

func (in SignInInput) passkey() bool {
	return in.PasskeyChallengeID != "" || len(in.PasskeyCredential) > 0
}

func (in SignInInput) external() bool { return in.ExternalState != "" || in.ExternalCode != "" }

var (
	errMixedOPAQUE = domain.E(domain.KindInvalid, "invalid_input",
		"send opaque_login_id and ke3 together, without email, password, mfa_token or mfa_code")
	errMixedSteps = domain.E(domain.KindInvalid, "invalid_request",
		"send either email and password, or mfa_token (or enrollment_token) and mfa_code, but not both")
	errMixedWebAuthn = domain.E(domain.KindInvalid, "invalid_request",
		"send mfa_token, webauthn_challenge_id and webauthn_credential together, without mfa_code, email, password or OPAQUE fields")
	errMixedExternal = domain.E(domain.KindInvalid, "invalid_request",
		"send external_state and external_code together, without email, password, mfa_token, mfa_code, OPAQUE or WebAuthn fields")
	errMixedPasskey = domain.E(domain.KindInvalid, "invalid_request",
		"send passkey_challenge_id and passkey_credential together, without any other sign-in field")
	// errMixedSecondStep is LoginSecondStep's: its callers have no first-step
	// fields to send.
	errMixedSecondStep = domain.E(domain.KindInvalid, "invalid_request",
		"send mfa_token with mfa_code or with webauthn_challenge_id and webauthn_credential, or enrollment_token with mfa_code, and nothing else")
)

// checkWebAuthnInput refuses WebAuthn fields while WebAuthn is off, and input
// that does not have exactly an mfa_token and both WebAuthn fields.
func (s *Service) checkWebAuthnInput(in SignInInput) error {
	if s.webauthn == nil {
		return domain.ErrNotFound
	}
	if in.MFAToken == "" || in.WebAuthnChallengeID == "" || len(in.WebAuthnCredential) == 0 || in.MFACode != "" ||
		in.EnrollmentToken != "" || in.Email != "" || in.Password != "" || in.OPAQUELoginID != "" || len(in.KE3) > 0 || in.passkey() {
		return errMixedWebAuthn
	}
	return nil
}

// AuthorizeUser runs the step of the authorization request that in is for:
// AuthorizeWithPassword, AuthorizeWithOPAQUE, AuthorizeWithMFA,
// AuthorizeWithWebAuthn, AuthorizeWithExternal or AuthorizeWithPasskey, or
// the second step with an enrollment_token (completeEnrollment). It
// refuses input that mixes them. While OPAQUE, WebAuthn, passkeys or social
// sign-in is off, input with any of its fields is not found, as if the fields
// did not exist.
func (s *Service) AuthorizeUser(ctx context.Context, req AuthorizeRequest, in SignInInput, origin string, m Meta) (*Authorization, error) {
	if in.passkey() {
		if !s.passkeys {
			return nil, domain.ErrNotFound
		}
		if in.PasskeyChallengeID == "" || len(in.PasskeyCredential) == 0 || in.Email != "" || in.Password != "" ||
			in.MFAToken != "" || in.MFACode != "" || in.EnrollmentToken != "" || in.OPAQUELoginID != "" || len(in.KE3) > 0 ||
			in.webAuthn() || in.external() {
			return nil, errMixedPasskey
		}
		return s.AuthorizeWithPasskey(ctx, req, in.PasskeyChallengeID, in.PasskeyCredential, origin, m)
	}
	if in.external() {
		if s.socialVault == nil {
			return nil, domain.ErrNotFound
		}
		if in.ExternalState == "" || in.ExternalCode == "" || in.Email != "" || in.Password != "" ||
			in.MFAToken != "" || in.MFACode != "" || in.EnrollmentToken != "" || in.OPAQUELoginID != "" || len(in.KE3) > 0 ||
			in.webAuthn() || in.passkey() {
			return nil, errMixedExternal
		}
		return s.AuthorizeWithExternal(ctx, req, in.ExternalState, in.ExternalCode, origin, m)
	}
	if in.webAuthn() {
		if err := s.checkWebAuthnInput(in); err != nil {
			return nil, err
		}
		return s.AuthorizeWithWebAuthn(ctx, req, in.MFAToken, in.WebAuthnChallengeID, in.WebAuthnCredential, origin, m)
	}
	if in.OPAQUELoginID != "" || len(in.KE3) > 0 {
		if s.opaque == nil {
			return nil, domain.ErrNotFound
		}
		if in.OPAQUELoginID == "" || len(in.KE3) == 0 || in.Email != "" || in.Password != "" || in.MFAToken != "" || in.MFACode != "" ||
			in.EnrollmentToken != "" {
			return nil, errMixedOPAQUE
		}
		return s.AuthorizeWithOPAQUE(ctx, req, in.OPAQUELoginID, in.KE3, origin, m)
	}
	if in.EnrollmentToken != "" {
		if in.MFAToken != "" || in.Email != "" || in.Password != "" {
			return nil, errMixedSteps
		}
		return s.authorize(ctx, req, origin, func(app *domain.Application) (*domain.User, Meta, error) {
			return s.completeEnrollment(ctx, app, in.EnrollmentToken, in.MFACode, m, false)
		})
	}
	if in.MFAToken == "" && in.MFACode == "" {
		return s.AuthorizeWithPassword(ctx, req, in.Email, in.Password, origin, m)
	}
	if in.MFAToken == "" || in.Email != "" || in.Password != "" {
		return nil, errMixedSteps
	}
	return s.AuthorizeWithMFA(ctx, req, in.MFAToken, in.MFACode, origin, m)
}

// changeMFA applies a change to the current record and saves it. If another
// request changed the record first, it reads it again and applies the change
// to that. It stops if the record is gone, was replaced or is not confirmed.
func (s *Service) changeMFA(ctx context.Context, rec *domain.MFA, apply func(*domain.MFA) error,
	save func(context.Context, *domain.MFA) error) error {
	id := rec.ID
	for range mfaAttempts {
		cur, err := s.activeMFA(ctx, rec.TenantID, rec.UserID)
		if err != nil {
			return err
		}
		if cur == nil || cur.ID != id {
			return domain.ErrMFANotEnabled
		}
		if err := apply(cur); err != nil {
			return err
		}
		if err := save(ctx, cur); !errors.Is(err, domain.ErrConflict) {
			return err
		}
	}
	return domain.ErrMFABusy
}

// useMFACode checks a code and, if it is right, uses it up in the same write
// that save makes. save must be UpdateMFA or DeleteMFA. It is for a code that
// confirms a change, with no mfa_token; useMFACodeFor is the second step of a
// sign-in.
//
// The guess is counted before it is checked. Counting afterwards would let
// requests sent at the same moment all be checked before any was counted.
func (s *Service) useMFACode(ctx context.Context, rec *domain.MFA, code string, m Meta,
	save func(context.Context, *domain.MFA) error) error {
	_, err := s.useMFACodeFor(ctx, rec, code, noMFAToken, m, save)
	return err
}

// noMFAToken is useMFACodeFor's token for a code with no mfa_token. It is not
// 0, so that a token without a number (0) that got this far is still checked,
// and refused, by the write.
const noMFAToken int64 = -1

// useMFACodeFor is useMFACode for the second step with the mfa_token whose
// Number is token, or noMFAToken for none. The write that uses up the code
// also spends the token, and refuses with invalid_mfa_token if it is already
// spent, so of several requests with one token and different right codes only
// one succeeds. A wrong code spends nothing. kind says which code matched:
// domain.AuthTOTP or domain.AuthRecovery ("" with an error).
func (s *Service) useMFACodeFor(ctx context.Context, rec *domain.MFA, code string, token int64, m Meta,
	save func(context.Context, *domain.MFA) error) (kind string, err error) {
	if s.vault == nil {
		return "", domain.ErrMFAUnavailable
	}
	// Check the key first, so a wrong one does not use up the user's guesses.
	secret, err := s.vault.Open(sealTOTP, mfaOwner(rec), rec.TOTPSecret)
	if err != nil {
		return "", errors.New("mfa: the stored secret cannot be decrypted; check CHABI_MFA_KEY")
	}

	locked, err := s.countMFAGuess(ctx, rec)
	if err != nil {
		return "", err
	}

	recovery := false
	err = s.changeMFA(ctx, rec, func(cur *domain.MFA) error {
		recovery = false
		if token != noMFAToken && token <= cur.TokensSpentThrough {
			return domain.ErrInvalidMFAToken
		}
		if step, ok := security.MatchTOTP(secret, code, s.now()); ok && step > cur.LastStep {
			cur.LastStep = step
		} else if i := s.matchRecoveryCode(cur, code); i >= 0 {
			cur.RecoveryHashes = slices.Delete(slices.Clone(cur.RecoveryHashes), i, i+1)
			recovery = true
		} else {
			return domain.ErrInvalidMFACode
		}
		cur.Failures, cur.LockedUntil = 0, nil
		if token != noMFAToken {
			cur.TokensSpentThrough = token
		}
		return nil
	}, save)
	if errors.Is(err, domain.ErrInvalidMFACode) {
		s.mfaGuessFailed(ctx, rec, locked, m)
	}
	if err != nil {
		return "", err
	}
	if recovery {
		s.audit(ctx, rec.TenantID, "user.mfa.recovery_code_used", m, rec.UserID, nil)
		return domain.AuthRecovery, nil
	}
	return domain.AuthTOTP, nil
}

// countMFAGuess counts a guess at the second step (a code or a key) on the
// MFA record, before it is checked, and locks the record at every nth guess
// in a row, n being the tenant's threshold. It refuses with account_locked
// while the record is locked, without counting. locked reports whether this
// guess locked it.
func (s *Service) countMFAGuess(ctx context.Context, rec *domain.MFA) (locked bool, err error) {
	p, err := s.tenantPolicy(ctx, rec.TenantID)
	if err != nil {
		return false, err
	}
	err = s.changeMFA(ctx, rec, func(cur *domain.MFA) error {
		now := s.now()
		if cur.LockedUntil != nil && now.Before(*cur.LockedUntil) {
			return lockedError(*cur.LockedUntil, now)
		}
		cur.Failures++
		cur.LockedUntil, locked = nil, false
		if cur.Failures%p.MaxFailedLogins == 0 {
			until := now.Add(s.mfaLock(p, cur.Failures/p.MaxFailedLogins))
			cur.LockedUntil, locked = &until, true
		}
		return nil
	}, s.store.UpdateMFA)
	return locked, err
}

// spendMFAToken clears the count of guesses after a right one (a security
// key's answer) and, in the same write, spends the mfa_token whose Number is
// token. It refuses with invalid_mfa_token if another request spent it first.
func (s *Service) spendMFAToken(ctx context.Context, rec *domain.MFA, token int64) error {
	return s.changeMFA(ctx, rec, func(cur *domain.MFA) error {
		if token <= cur.TokensSpentThrough {
			return domain.ErrInvalidMFAToken
		}
		cur.Failures, cur.LockedUntil, cur.TokensSpentThrough = 0, nil, token
		return nil
	}, s.store.UpdateMFA)
}

// mfaGuessFailed audits a counted guess that was wrong, a code or a security
// key's answer, and the lock it set. A lock also forgets the user's
// remembered devices.
func (s *Service) mfaGuessFailed(ctx context.Context, rec *domain.MFA, locked bool, m Meta) {
	s.audit(ctx, rec.TenantID, "user.mfa.failed", m, rec.UserID, nil)
	if locked {
		s.audit(ctx, rec.TenantID, "user.mfa.locked", m, rec.UserID, nil)
		s.forgetDevices(ctx, rec.TenantID, rec.UserID, "mfa_locked", m)
	}
}

// mfaLock returns how long the nth lock in a row lasts under p. The first
// lasts p's lockout and each is twice as long as the one before, up to a
// day, or p's lockout if that is longer. This limits how many codes someone
// who knows the password can try over time.
func (s *Service) mfaLock(p policy, n int) time.Duration {
	limit := max(maxMFALock, p.Lockout)
	d := p.Lockout
	for ; n > 1 && d < limit; n-- {
		d *= 2
	}
	return min(d, limit)
}

func lockedError(until, now time.Time) error {
	e := *domain.ErrAccountLocked
	e.Details = map[string]string{"retry_after_seconds": itoa(int(until.Sub(now).Seconds()) + 1)}
	return &e
}

func (s *Service) recoveryHash(rec *domain.MFA, normalized string) string {
	return s.vault.MAC(macRecovery, mfaOwner(rec), normalized)
}

// matchRecoveryCode returns the position of the matching hash, or -1.
func (s *Service) matchRecoveryCode(rec *domain.MFA, code string) int {
	norm, ok := security.NormalizeRecoveryCode(code)
	if !ok {
		return -1
	}
	hash, found := s.recoveryHash(rec, norm), -1
	for i, h := range rec.RecoveryHashes {
		if security.ConstantTimeEqual(h, hash) {
			found = i
		}
	}
	return found
}

// newRecoveryCodes returns the codes to show the user, and the hashes to store.
func (s *Service) newRecoveryCodes(rec *domain.MFA) (codes, hashes []string) {
	for range recoveryCodeCount {
		code := security.NewRecoveryCode()
		norm, _ := security.NormalizeRecoveryCode(code)
		codes, hashes = append(codes, code), append(hashes, s.recoveryHash(rec, norm))
	}
	return codes, hashes
}

// MFAStatus reports on the caller's own MFA.
func (s *Service) MFAStatus(ctx context.Context, p *Principal) (*MFAStatus, error) {
	rec, err := s.activeMFA(ctx, p.TenantID, p.UserID)
	if err != nil || rec == nil {
		return &MFAStatus{}, err
	}
	st := &MFAStatus{Enabled: true, EnabledAt: rec.ConfirmedAt, RecoveryCodesLeft: len(rec.RecoveryHashes)}
	if s.webauthn != nil {
		live, keys, err := s.liveKeys(ctx, p.TenantID, p.UserID)
		if err != nil {
			return nil, err
		}
		if live != nil && live.ID == rec.ID {
			st.WebAuthnCredentials = len(keys)
		}
	}
	return st, nil
}

// confirmPassword checks the caller's password again before a password or MFA
// change, so a stolen access token is not enough. Wrong guesses count towards
// the same lock as sign-in.
//
// A user without a password (an OPAQUE record, or none, as after a social
// sign-up) has no password to send, so for them the password is ignored, and the caller's session must instead have
// signed in within RecentSignIn.
func (s *Service) confirmPassword(ctx context.Context, p *Principal, password string, m Meta) (*domain.User, error) {
	u, err := s.store.GetUser(ctx, p.TenantID, p.UserID)
	if err != nil {
		return nil, err
	}
	if hasNoPassword(u) {
		if err := s.recentSignIn(ctx, p); err != nil {
			return nil, err
		}
		return u, nil
	}
	if _, err := s.checkPassword(ctx, u, password, p.ClientID, m); err != nil {
		return nil, err
	}
	return u, s.store.ClearLoginFailures(ctx, u.TenantID, u.ID, nil)
}

// BeginTOTP creates a new secret. MFA stays off until ConfirmTOTP gets a code
// made with it. Starting again replaces the earlier secret.
func (s *Service) BeginTOTP(ctx context.Context, p *Principal, password string, m Meta) (*TOTPSetup, error) {
	if s.vault == nil {
		return nil, domain.ErrMFAUnavailable
	}
	u, err := s.confirmPassword(ctx, p, password, m)
	if err != nil {
		return nil, err
	}
	return s.startTOTP(ctx, u)
}

// startTOTP creates a new, unconfirmed secret for u, replacing an earlier
// unconfirmed one. It refuses with ErrMFAAlreadyEnabled if u has MFA. The
// caller has checked that s.vault is set and that the caller may act for u.
func (s *Service) startTOTP(ctx context.Context, u *domain.User) (*TOTPSetup, error) {
	tenant, err := s.store.GetTenant(ctx, u.TenantID)
	if err != nil {
		return nil, err
	}
	old, err := s.store.GetMFA(ctx, u.TenantID, u.ID)
	switch {
	case errors.Is(err, domain.ErrNotFound):
	case err != nil:
		return nil, err
	case old.ConfirmedAt != nil:
		return nil, domain.ErrMFAAlreadyEnabled
	default:
		// This deletes nothing if the record has just been confirmed.
		if err := s.store.DeleteMFA(ctx, old); err != nil {
			return nil, busy(err)
		}
	}
	secret := security.NewTOTPSecret()
	rec := &domain.MFA{ID: security.NewID(), UserID: u.ID, TenantID: u.TenantID, CreatedAt: s.now()}
	rec.TOTPSecret = s.vault.Seal(sealTOTP, mfaOwner(rec), secret)
	if err := s.store.CreateMFA(ctx, rec); err != nil {
		return nil, busy(err)
	}
	return &TOTPSetup{Secret: security.EncodeTOTPSecret(secret), URI: security.TOTPURI(secret, tenant.Name, u.Email),
		ExpiresIn: int64(totpSetupTTL.Seconds())}, nil
}

// busy reports a conflict as ErrMFABusy: another request changed the record.
func busy(err error) error {
	if errors.Is(err, domain.ErrConflict) {
		return domain.ErrMFABusy
	}
	return err
}

// ConfirmTOTP turns MFA on and returns the recovery codes, which are shown only
// once. It ends the user's shared sign-ins and other sessions because they
// opened with only a password. The caller's session is kept (see keepSession).
func (s *Service) ConfirmTOTP(ctx context.Context, p *Principal, code string, m Meta) ([]string, error) {
	if s.vault == nil {
		return nil, domain.ErrMFAUnavailable
	}
	now := s.now()
	rec, err := s.store.GetMFA(ctx, p.TenantID, p.UserID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, domain.ErrMFANotStarted
	}
	if err != nil {
		return nil, err
	}
	if rec.ConfirmedAt != nil {
		return nil, domain.ErrMFAAlreadyEnabled
	}
	if !now.Before(rec.CreatedAt.Add(totpSetupTTL)) {
		return nil, domain.ErrMFANotStarted
	}
	secret, err := s.vault.Open(sealTOTP, mfaOwner(rec), rec.TOTPSecret)
	if err != nil {
		return nil, fmt.Errorf("mfa: the new secret cannot be decrypted; check that every instance has the same CHABI_MFA_KEY: %w", err)
	}
	// Guesses are not limited here: whoever started setup already has the secret.
	step, ok := security.MatchTOTP(secret, code, now)
	if !ok {
		return nil, domain.ErrInvalidMFACode
	}
	u, err := s.store.GetUser(ctx, p.TenantID, p.UserID)
	if err != nil {
		return nil, err
	}
	codes, hashes := s.newRecoveryCodes(rec)
	rec.ConfirmedAt, rec.LastStep, rec.RecoveryHashes = &now, step, hashes
	if err := s.store.UpdateMFA(ctx, rec); err != nil {
		return nil, busy(err)
	}
	s.audit(ctx, u.TenantID, "user.mfa.enabled", m, u.ID, nil)
	// MFA is on now, and this is the only chance to show the codes. If this
	// fails or the request is cancelled, still return them. A shared sign-in
	// left over is refused by its security stamp.
	bg := context.WithoutCancel(ctx)
	keep, err := s.keepSession(bg, p, m)
	if err != nil {
		s.log.Error("the session that turned MFA on was not checked", "user_id", u.ID, "error", err)
	}
	_ = s.endUserSSO(bg, u.TenantID, u.ID, "mfa_enabled", m) // logged and audited
	if _, err := s.store.RevokeUserSessions(bg, u.TenantID, u.ID, keptID(p, keep), now); err != nil {
		s.log.Error("other sessions not ended after MFA was turned on", "user_id", u.ID, "error", err)
	}
	s.notifyMFA(ctx, u, "turned on")
	return codes, nil
}

// notifyMFA tells the user about a change, in case someone else made it.
func (s *Service) notifyMFA(ctx context.Context, u *domain.User, change string) {
	s.deliver(ctx, mailer.Message{To: u.Email, Subject: "Two-step sign-in was " + change,
		Body: "Two-step sign-in was " + change + " for your account.\n\n" +
			"If this was not you, reset your password and contact support.\n"})
}

// confirmMFA checks the caller's password and finds their MFA record.
func (s *Service) confirmMFA(ctx context.Context, p *Principal, password string, m Meta) (*domain.User, *domain.MFA, error) {
	u, err := s.confirmPassword(ctx, p, password, m)
	if err != nil {
		return nil, nil, err
	}
	rec, err := s.activeMFA(ctx, u.TenantID, u.ID)
	if err != nil {
		return nil, nil, err
	}
	if rec == nil {
		return nil, nil, domain.ErrMFANotEnabled
	}
	return u, rec, nil
}

// RegenerateRecoveryCodes replaces all of the recovery codes. It needs the
// password and a code.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, p *Principal, password, code string, m Meta) ([]string, error) {
	u, rec, err := s.confirmMFA(ctx, p, password, m)
	if err != nil {
		return nil, err
	}
	var codes []string
	if err := s.useMFACode(ctx, rec, code, m, func(ctx context.Context, cur *domain.MFA) error {
		codes, cur.RecoveryHashes = s.newRecoveryCodes(cur)
		return s.store.UpdateMFA(ctx, cur)
	}); err != nil {
		return nil, err
	}
	s.audit(ctx, u.TenantID, "user.mfa.recovery_codes_replaced", m, u.ID, nil)
	return codes, nil
}

// DisableMFA turns MFA off. It needs the password and a code. It ends the
// user's shared sign-ins and the sessions opened from them, except the
// caller's (see keepSession); sessions opened normally are kept. While the
// tenant's MFA rule covers the user it is refused, before the password or
// the code is checked or counted.
func (s *Service) DisableMFA(ctx context.Context, p *Principal, password, code string, m Meta) error {
	if covered, err := s.mfaRuleCoversUser(ctx, p.TenantID, p.UserID); err != nil {
		return err
	} else if covered {
		return domain.ErrMFARequiredByPolicy
	}
	u, rec, err := s.confirmMFA(ctx, p, password, m)
	if err != nil {
		return err
	}
	if err := s.useMFACode(ctx, rec, code, m, s.store.DeleteMFA); err != nil {
		return err
	}
	_, keepErr := s.keepSession(ctx, p, m)
	ssoErr := s.endUserSSO(ctx, u.TenantID, u.ID, "mfa_disabled", m)
	s.audit(ctx, u.TenantID, "user.mfa.disabled", m, u.ID, nil)
	s.forgetDevices(ctx, u.TenantID, u.ID, "mfa_disabled", m)
	s.notifyMFA(ctx, u, "turned off")
	return firstError(keepErr, ssoErr)
}

// ResetUserMFA lets an administrator turn MFA off for a user who has lost both
// their authenticator app and recovery codes. Check who is asking first. It
// ends the user's shared sign-ins and the sessions opened from them.
func (s *Service) ResetUserMFA(ctx context.Context, tenantID, userID string, m Meta) error {
	u, err := s.store.GetUser(ctx, tenantID, userID)
	if err != nil {
		return err
	}
	rec, err := s.activeMFA(ctx, tenantID, userID)
	if err != nil {
		return err
	}
	if rec == nil {
		return domain.ErrMFANotEnabled
	}
	if err := s.changeMFA(ctx, rec, func(*domain.MFA) error { return nil }, s.store.DeleteMFA); err != nil {
		return err
	}
	ssoErr := s.endUserSSO(ctx, tenantID, userID, "mfa_reset", m)
	s.audit(ctx, tenantID, "user.mfa.reset", m, userID, nil)
	s.forgetDevices(ctx, tenantID, userID, "mfa_reset", m)
	s.notifyMFA(ctx, u, "turned off")
	return ssoErr
}

// unlockMFA clears the count of wrong codes.
func (s *Service) unlockMFA(ctx context.Context, tenantID, userID string) error {
	rec, err := s.activeMFA(ctx, tenantID, userID)
	if err != nil || rec == nil {
		return err
	}
	err = s.changeMFA(ctx, rec, func(cur *domain.MFA) error {
		cur.Failures, cur.LockedUntil = 0, nil
		return nil
	}, s.store.UpdateMFA)
	if errors.Is(err, domain.ErrMFANotEnabled) {
		return nil // turned off in the meantime, so nothing is locked
	}
	return err
}

// authorize checks an authorization request, then signs the user in with
// authenticate and returns a code.
func (s *Service) authorize(ctx context.Context, req AuthorizeRequest, origin string,
	authenticate func(*domain.Application) (*domain.User, Meta, error)) (*Authorization, error) {
	app, err := s.checkAuthorizeRequest(ctx, &req, origin)
	if err != nil {
		return nil, err
	}
	u, m, err := authenticate(app)
	if err != nil {
		return nil, err
	}
	// No code for a session whose tokens could not be issued.
	if _, err := s.checkTokenFits(ctx, app, u, m.authMethods, m.grants, m); err != nil {
		return nil, err
	}
	m, sess, device, err := s.openOnDevice(ctx, app, u, m)
	if err != nil {
		return nil, err
	}
	code, err := s.issueCode(ctx, app, req, u, sess, m)
	if err != nil {
		return nil, err
	}
	target, err := s.RedirectURL(req, url.Values{"code": {code}})
	if err != nil {
		return nil, err
	}
	return &Authorization{Code: code, State: req.State, RedirectURI: req.RedirectURI, RedirectTo: target,
		ExpiresIn: int64(AuthorizationCodeTTL.Seconds()), Issuer: s.opt.Issuer, Device: device, RecoveryCodes: m.recoveryCodes}, nil
}

// defaultResponseType sets response_type to code when the request has none.
func defaultResponseType(req *AuthorizeRequest) {
	if req.ResponseType == "" {
		req.ResponseType = "code"
	}
}

// checkAuthorizeRequest checks an authorization request before anyone signs
// in: the application and redirect URI, the browser's origin and the request
// itself. It sets the default response_type in req.
func (s *Service) checkAuthorizeRequest(ctx context.Context, req *AuthorizeRequest, origin string) (*domain.Application, error) {
	defaultResponseType(req)
	app, err := s.AuthorizeClient(ctx, *req)
	if errors.Is(err, domain.ErrInvalidClient) {
		// Not a failed authentication (nothing secret was presented): the
		// client_id simply does not name a usable application.
		return nil, domain.E(domain.KindInvalid, "invalid_client", "client_id does not name an active application")
	}
	if err != nil {
		return nil, err
	}
	if origin != "" && !containsString(app.AllowedOrigins, origin) {
		return nil, domain.ErrOriginNotAllowed
	}
	if code, desc := ValidateAuthorizeRequest(*req); code != "" {
		return nil, domain.E(domain.KindInvalid, code, desc)
	}
	return app, nil
}
