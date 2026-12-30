package service

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"
	"unicode/utf8"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/fido"
	"github.com/rabbicse/chabi/src/internal/mailer"
	"github.com/rabbicse/chabi/src/internal/security"
)

// Security keys (WebAuthn) as a second factor. A key belongs to the user's
// MFA record: it is added with the password and a code, and it counts only
// while that record is the user's active, confirmed one (liveKeys).
//
// Challenges, options, responses, public keys and registration IDs must never
// be logged or audited.

const (
	// WebAuthnChallengeTTL is how long a registration or sign-in challenge lasts.
	WebAuthnChallengeTTL = 5 * time.Minute

	maxWebAuthnKeys       = 10
	maxWebAuthnKeyName    = 64
	maxWebAuthnCredential = 64 << 10
	webAuthnChallengeLen  = 32
	webAuthnTimeoutMillis = int(WebAuthnChallengeTTL / time.Millisecond)
)

// WebAuthnRegistration is the answer to the first step of adding a key.
type WebAuthnRegistration struct {
	// RegistrationID names this registration in the second step. Only its
	// hash is stored.
	RegistrationID string
	PublicKey      fido.CreationOptions
	ExpiresIn      int
}

// WebAuthnKey is what users can see about one of their keys.
type WebAuthnKey struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	BackedUp   bool       `json:"backed_up"`
}

func webAuthnKey(c *domain.WebAuthnCredential) WebAuthnKey {
	return WebAuthnKey{ID: c.ID, Name: c.Name, CreatedAt: c.CreatedAt, LastUsedAt: c.LastUsedAt, BackedUp: c.BackupState}
}

// liveKeys returns the user's active MFA record and its keys, for every RP
// ID. Without MFA it returns nil and no keys. This is the one place that
// decides which keys count: only those of the active, confirmed record. A
// backend may still hold keys of a record that is gone (MongoDB deletes them
// after the record, and ignores a failure there), so the MFA ID is checked
// again here.
func (s *Service) liveKeys(ctx context.Context, tenantID, userID string) (*domain.MFA, []*domain.WebAuthnCredential, error) {
	rec, err := s.activeMFA(ctx, tenantID, userID)
	if err != nil || rec == nil {
		return nil, nil, err
	}
	all, err := s.store.ListWebAuthnCredentials(ctx, tenantID, userID, rec.ID)
	if err != nil {
		return nil, nil, err
	}
	keys := all[:0:0]
	for _, k := range all {
		if k.TenantID == tenantID && k.UserID == userID && k.MFAID == rec.ID {
			keys = append(keys, k)
		}
	}
	return rec, keys, nil
}

// webAuthnApp returns the caller's application and its relying party. An
// application without one (or a caller without an application in this
// tenant) is ErrWebAuthnNotConfigured.
func (s *Service) webAuthnApp(ctx context.Context, p *Principal) (*domain.Application, fido.RP, error) {
	app, err := s.store.GetApplicationByClientID(ctx, p.ClientID)
	if errors.Is(err, domain.ErrNotFound) || (err == nil && app.TenantID != p.TenantID) {
		return nil, fido.RP{}, domain.ErrWebAuthnNotConfigured
	}
	if err != nil {
		return nil, fido.RP{}, err
	}
	rp, err := relyingParty(app)
	return app, rp, err
}

// relyingParty returns the application's relying party, or
// ErrWebAuthnNotConfigured if it has none.
func relyingParty(app *domain.Application) (fido.RP, error) {
	if app.WebAuthnRPID == "" || len(app.WebAuthnOrigins) == 0 {
		return fido.RP{}, domain.ErrWebAuthnNotConfigured
	}
	return fido.RP{ID: app.WebAuthnRPID, Origins: app.WebAuthnOrigins}, nil
}

// BeginWebAuthnRegistration is the first step of adding a key. It needs the
// password (or, for an OPAQUE user, a recent sign-in) and an MFA code, which
// it uses up.
func (s *Service) BeginWebAuthnRegistration(ctx context.Context, p *Principal, password, code string, m Meta) (*WebAuthnRegistration, error) {
	if s.webauthn == nil {
		return nil, domain.ErrNotFound
	}
	app, rp, err := s.webAuthnApp(ctx, p)
	if err != nil {
		return nil, err
	}
	u, rec, err := s.confirmMFA(ctx, p, password, m)
	if err != nil {
		return nil, err
	}
	live, keys, err := s.liveKeys(ctx, u.TenantID, u.ID)
	if err != nil {
		return nil, err
	}
	if live == nil || live.ID != rec.ID {
		return nil, domain.ErrMFANotEnabled // turned off or replaced in the meantime
	}
	// Checked before the code is used, so a refused start costs no code.
	if len(keys) >= maxWebAuthnKeys {
		return nil, domain.ErrTooManyWebAuthnCredentials
	}
	if err := s.useMFACode(ctx, rec, code, m, s.store.UpdateMFA); err != nil {
		return nil, err
	}
	tenant, err := s.store.GetTenant(ctx, u.TenantID)
	if err != nil {
		return nil, err
	}

	raw := security.RandomBytes(webAuthnChallengeLen)
	registrationID := security.NewToken("wrg_")
	if err := s.store.CreateWebAuthnChallenge(ctx, &domain.WebAuthnChallenge{
		ID: security.HashToken(registrationID), TenantID: u.TenantID, UserID: u.ID, ApplicationID: app.ID,
		MFAID: rec.ID, Kind: domain.WebAuthnRegister, Challenge: raw, ExpiresAt: s.now().Add(WebAuthnChallengeTTL),
	}); err != nil {
		return nil, err
	}

	var opts fido.CreationOptions
	opts.RP.ID, opts.RP.Name = rp.ID, tenant.Name
	opts.User.ID, opts.User.Name, opts.User.DisplayName = b64url([]byte(u.ID)), u.Email, u.Name
	if opts.User.DisplayName == "" {
		opts.User.DisplayName = u.Email
	}
	opts.Challenge = b64url(raw)
	for _, alg := range fido.Algorithms {
		opts.PubKeyCredParams = append(opts.PubKeyCredParams, struct {
			Type string `json:"type"`
			Alg  int    `json:"alg"`
		}{"public-key", alg})
	}
	opts.Timeout = webAuthnTimeoutMillis
	opts.ExcludeCredentials = descriptors(keys, rp.ID)
	opts.AuthenticatorSelection.ResidentKey = "preferred"
	opts.AuthenticatorSelection.UserVerification = "preferred"
	opts.Attestation = "none"
	return &WebAuthnRegistration{RegistrationID: registrationID, PublicKey: opts,
		ExpiresIn: int(WebAuthnChallengeTTL.Seconds())}, nil
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// descriptors names the keys registered for rpID, never nil.
func descriptors(keys []*domain.WebAuthnCredential, rpID string) []fido.CredentialDescriptor {
	out := []fido.CredentialDescriptor{}
	for _, k := range keys {
		if k.RPID == rpID {
			out = append(out, fido.CredentialDescriptor{Type: "public-key", ID: b64url(k.CredentialID), Transports: k.Transports})
		}
	}
	return out
}

// validKeyName trims a key's name and checks it is 1–64 characters.
func validKeyName(name string) (string, error) {
	name, err := validateDisplayName("name", name, true)
	if err != nil {
		return "", err
	}
	if utf8.RuneCountInString(name) > maxWebAuthnKeyName {
		return "", domain.Invalid("name", "must be at most 64 characters")
	}
	return name, nil
}

// jsonObject reports whether b is one JSON object of a sensible size.
func jsonObject(b []byte) bool {
	b = bytes.TrimSpace(b)
	return len(b) <= maxWebAuthnCredential && len(b) > 0 && b[0] == '{' && json.Valid(b)
}

// ConfirmWebAuthnRegistration is the second step of adding a key. The
// registration is used up whatever the outcome, unless the name or the shape
// of the credential is wrong, which is refused first so the user can correct it.
func (s *Service) ConfirmWebAuthnRegistration(ctx context.Context, p *Principal, registrationID, name string, credential []byte, m Meta) (*WebAuthnKey, error) {
	if s.webauthn == nil {
		return nil, domain.ErrNotFound
	}
	name, err := validKeyName(name)
	if err != nil {
		return nil, err
	}
	if !jsonObject(credential) {
		return nil, domain.ErrInvalidWebAuthnRegistration
	}
	now := s.now()
	ch, err := s.store.ConsumeWebAuthnChallenge(ctx, security.HashToken(registrationID), now)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, domain.ErrInvalidWebAuthnRegistration
	}
	if err != nil {
		return nil, err
	}
	app, err := s.store.GetApplicationByClientID(ctx, p.ClientID)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return nil, err
	}
	rec, keys, err := s.liveKeys(ctx, p.TenantID, p.UserID)
	if err != nil {
		return nil, err
	}
	// The registration belongs to one user, application and MFA record.
	if ch.Kind != domain.WebAuthnRegister || ch.TenantID != p.TenantID || ch.UserID != p.UserID || p.UserID == "" ||
		app == nil || ch.ApplicationID != app.ID || rec == nil || ch.MFAID != rec.ID {
		return nil, domain.ErrInvalidWebAuthnRegistration
	}
	rp, err := relyingParty(app)
	if err != nil {
		return nil, err
	}
	if len(keys) >= maxWebAuthnKeys {
		return nil, domain.ErrTooManyWebAuthnCredentials
	}
	u, err := s.store.GetUser(ctx, p.TenantID, p.UserID)
	if err != nil {
		return nil, err
	}
	cred, err := s.webauthn.VerifyRegistration(rp, ch.Challenge, []byte(u.ID), credential)
	if err != nil {
		return nil, domain.ErrInvalidWebAuthnRegistration
	}
	// A credential is either a security key or a passkey, never both.
	taken, err := s.store.PasskeyCredentialExists(ctx, rp.ID, cred.ID)
	if err != nil {
		return nil, err
	}
	if taken {
		return nil, domain.ErrWebAuthnCredentialExists
	}
	key := &domain.WebAuthnCredential{
		ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID, MFAID: rec.ID, RPID: rp.ID,
		CredentialID: cred.ID, PublicKey: cred.PublicKey, AAGUID: cred.AAGUID, SignCount: cred.SignCount,
		Transports: cred.Transports, BackupEligible: cred.BackupEligible, BackupState: cred.BackupState,
		Name: name, CreatedAt: now,
	}
	switch err := s.store.CreateWebAuthnCredential(ctx, key); {
	case errors.Is(err, domain.ErrConflict):
		return nil, domain.ErrWebAuthnCredentialExists
	case errors.Is(err, domain.ErrNotFound):
		return nil, domain.ErrMFANotEnabled // turned off since the check above
	case err != nil:
		return nil, err
	}
	s.audit(ctx, u.TenantID, "user.mfa.webauthn_added", m, u.ID, map[string]string{"key_id": key.ID})
	s.notifyWebAuthn(ctx, u, "added")
	out := webAuthnKey(key)
	return &out, nil
}

// ListWebAuthnKeys returns the caller's keys, for every RP ID. Without MFA
// there are none.
func (s *Service) ListWebAuthnKeys(ctx context.Context, p *Principal) ([]WebAuthnKey, error) {
	if s.webauthn == nil {
		return nil, domain.ErrNotFound
	}
	_, keys, err := s.liveKeys(ctx, p.TenantID, p.UserID)
	if err != nil {
		return nil, err
	}
	out := make([]WebAuthnKey, 0, len(keys))
	for _, k := range keys {
		out = append(out, webAuthnKey(k))
	}
	return out, nil
}

// RemoveWebAuthnKey removes one of the caller's keys. It needs the password
// (or, for an OPAQUE user, a recent sign-in).
func (s *Service) RemoveWebAuthnKey(ctx context.Context, p *Principal, id, password string, m Meta) error {
	if s.webauthn == nil {
		return domain.ErrNotFound
	}
	u, err := s.confirmPassword(ctx, p, password, m)
	if err != nil {
		return err
	}
	if err := s.store.DeleteWebAuthnCredential(ctx, u.TenantID, u.ID, id); err != nil {
		return err
	}
	s.audit(ctx, u.TenantID, "user.mfa.webauthn_removed", m, u.ID, map[string]string{"key_id": id})
	s.notifyWebAuthn(ctx, u, "removed")
	return nil
}

// notifyWebAuthn tells the user a key was added or removed, in case someone
// else did it.
func (s *Service) notifyWebAuthn(ctx context.Context, u *domain.User, change string) {
	s.deliver(ctx, mailer.Message{To: u.Email, Subject: "A security key was " + change,
		Body: "A security key was " + change + " for two-step sign-in to your account.\n\n" +
			"If this was not you, reset your password and contact support.\n"})
}

// WebAuthnStart is the answer to the first part of signing in with a key.
type WebAuthnStart struct {
	ChallengeID string
	PublicKey   fido.RequestOptions
	ExpiresIn   int
}

// loginKeys returns the user's live keys for the application's RP ID: the
// keys a sign-in to app may use. It returns none while WebAuthn is off, when
// the application has no relying party, or when rec is no longer the user's
// active MFA record.
func (s *Service) loginKeys(ctx context.Context, app *domain.Application, rec *domain.MFA) ([]*domain.WebAuthnCredential, error) {
	if s.webauthn == nil {
		return nil, nil
	}
	rp, err := relyingParty(app)
	if err != nil {
		return nil, nil
	}
	live, keys, err := s.liveKeys(ctx, rec.TenantID, rec.UserID)
	if err != nil || live == nil || live.ID != rec.ID {
		return nil, err
	}
	var out []*domain.WebAuthnCredential
	for _, k := range keys {
		if k.RPID == rp.ID {
			out = append(out, k)
		}
	}
	return out, nil
}

// BeginWebAuthnLogin starts the second step of a sign-in with a key. It
// checks the mfa_token as the code step does, but uses nothing up and counts
// nothing. The challenge it creates works once, for this user, application
// and MFA record, within WebAuthnChallengeTTL.
func (s *Service) BeginWebAuthnLogin(ctx context.Context, app *domain.Application, mfaToken string, m Meta) (*WebAuthnStart, error) {
	if s.webauthn == nil {
		return nil, domain.ErrNotFound
	}
	u, rec, _, err := s.openMFAToken(ctx, app, mfaToken, m)
	if err != nil {
		return nil, err
	}
	rp, err := relyingParty(app)
	if err != nil {
		return nil, err
	}
	now := s.now()
	if rec.LockedUntil != nil && now.Before(*rec.LockedUntil) {
		return nil, lockedError(*rec.LockedUntil, now)
	}
	keys, err := s.loginKeys(ctx, app, rec)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, domain.ErrWebAuthnNotAvailable
	}

	raw := security.RandomBytes(webAuthnChallengeLen)
	challengeID := security.NewToken("wch_")
	if err := s.store.CreateWebAuthnChallenge(ctx, &domain.WebAuthnChallenge{
		ID: security.HashToken(challengeID), TenantID: u.TenantID, UserID: u.ID, ApplicationID: app.ID,
		MFAID: rec.ID, Kind: domain.WebAuthnLogin, Challenge: raw, ExpiresAt: now.Add(WebAuthnChallengeTTL),
	}); err != nil {
		return nil, err
	}
	return &WebAuthnStart{ChallengeID: challengeID, ExpiresIn: int(WebAuthnChallengeTTL.Seconds()),
		PublicKey: fido.RequestOptions{Challenge: b64url(raw), RPID: rp.ID, AllowCredentials: descriptors(keys, rp.ID),
			UserVerification: "preferred", Timeout: webAuthnTimeoutMillis}}, nil
}

// completeWebAuthn checks the mfa_token and a key's answer to a challenge
// from BeginWebAuthnLogin, in this order, which must not change:
//
//  1. open the mfa_token (as completeMFA);
//  2. make the view for the answer, if the caller wants one (prepareView),
//     so that a failed read uses nothing up;
//  3. use up the challenge, which must be this user's, application's and
//     MFA record's, for signing in;
//  4. count a guess on the MFA record, as a code does (same count, same lock);
//  5. find the key among the user's live keys for the application's RP ID;
//  6. verify the answer;
//  7. apply the sign count rule;
//  8. clear the count of guesses and spend the mfa_token, in one write that
//     fails if another request spent it first;
//  9. record the use, if the sign count has not moved since step 5;
//  10. clear the count of wrong passwords, if the first step was the
//     password (secondStepDone).
//
// The guess is counted before it is checked, so answers sent at the same
// moment cannot all be checked before any is counted. Every failure from step
// 3 on is the same invalid_webauthn_credential, so an answer does not tell
// whose key, which RP ID or which check it failed.
func (s *Service) completeWebAuthn(ctx context.Context, app *domain.Application, mfaToken, challengeID string, credential []byte, m Meta) (*domain.User, Meta, error) {
	if s.webauthn == nil {
		return nil, m, domain.ErrNotFound
	}
	u, rec, token, err := s.openMFAToken(ctx, app, mfaToken, m)
	if err != nil {
		return nil, m, err
	}
	first := token.firstFactor()
	m.ActorType, m.ActorID = "user", u.ID
	m.grants = token.grants
	if err := s.prepareView(ctx, u, &m); err != nil {
		return nil, m, err
	}

	ch, err := s.store.ConsumeWebAuthnChallenge(ctx, security.HashToken(challengeID), s.now())
	if errors.Is(err, domain.ErrNotFound) {
		return nil, m, domain.ErrInvalidWebAuthnCredential
	}
	if err != nil {
		return nil, m, err
	}
	if ch.Kind != domain.WebAuthnLogin || ch.TenantID != u.TenantID || ch.UserID != u.ID ||
		ch.ApplicationID != app.ID || ch.MFAID != rec.ID {
		return nil, m, domain.ErrInvalidWebAuthnCredential
	}
	rp, err := relyingParty(app)
	if err != nil {
		return nil, m, err
	}

	locked, err := s.countMFAGuess(ctx, rec)
	if err != nil {
		return nil, m, err
	}
	failed := func() (*domain.User, Meta, error) {
		s.mfaGuessFailed(ctx, rec, locked, m)
		return nil, m, domain.ErrInvalidWebAuthnCredential
	}

	key, err := s.findLoginKey(ctx, app, rec, credential)
	if err != nil {
		return nil, m, err
	}
	if key == nil {
		return failed()
	}
	count, _, err := s.webauthn.VerifyAssertion(rp, ch.Challenge, fido.Credential{
		ID: key.CredentialID, PublicKey: key.PublicKey, AAGUID: key.AAGUID, SignCount: key.SignCount,
		Transports: key.Transports, BackupEligible: key.BackupEligible, BackupState: key.BackupState,
	}, credential)
	if err != nil {
		return failed()
	}
	// Synced passkeys always report 0, so 0 after 0 is fine. Otherwise the
	// count must go up, or there may be a copy of the key.
	if (key.SignCount != 0 || count != 0) && count <= key.SignCount {
		s.audit(ctx, u.TenantID, "user.mfa.webauthn_clone_suspected", m, u.ID, map[string]string{"key_id": key.ID})
		return failed()
	}

	if err := s.spendMFAToken(ctx, rec, token.Number); err != nil {
		return nil, m, err
	}
	switch err := s.store.UseWebAuthnCredential(ctx, u.TenantID, u.ID, key.ID, key.SignCount, count, s.now()); {
	case errors.Is(err, domain.ErrConflict), errors.Is(err, domain.ErrNotFound):
		// Another sign-in used the key since it was read, or it was removed.
		s.mfaGuessFailed(ctx, rec, false, m)
		return nil, m, domain.ErrInvalidWebAuthnCredential
	case err != nil:
		return nil, m, err
	}
	return s.secondStepDone(ctx, u, rec, m, first, domain.AuthWebAuthn)
}

// findLoginKey returns the key a response names, if it is one of the user's
// live keys for the application's RP ID, or nil.
func (s *Service) findLoginKey(ctx context.Context, app *domain.Application, rec *domain.MFA, credential []byte) (*domain.WebAuthnCredential, error) {
	if !jsonObject(credential) {
		return nil, nil
	}
	id, err := fido.ResponseID(credential)
	if err != nil {
		return nil, nil
	}
	keys, err := s.loginKeys(ctx, app, rec)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if bytes.Equal(k.CredentialID, id) {
			return k, nil
		}
	}
	return nil, nil
}

// AuthorizeWithWebAuthn is AuthorizeWithMFA with a key's answer to a
// challenge from BeginWebAuthnLogin in place of a code. The request and the
// origin are checked before anything is used up.
func (s *Service) AuthorizeWithWebAuthn(ctx context.Context, req AuthorizeRequest, mfaToken, challengeID string, credential []byte, origin string, m Meta) (*Authorization, error) {
	return s.authorize(ctx, req, origin, func(app *domain.Application) (*domain.User, Meta, error) {
		return s.completeWebAuthn(ctx, app, mfaToken, challengeID, credential, m)
	})
}
