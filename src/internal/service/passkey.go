package service

import (
	"bytes"
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/fido"
	"github.com/rabbicse/chabi/src/internal/mailer"
	"github.com/rabbicse/chabi/src/internal/security"
)

// Passkeys (new, not independently reviewed): discoverable WebAuthn
// credentials that belong to the user, not to an MFA record. This file adds,
// lists and removes them, and signs in with one. A passkey is added with the password (or, for a user
// without one, a recent sign-in) and, when MFA is on, an MFA code.
//
// Challenges, options, responses, public keys, credential IDs, user handles
// and registration IDs must never be logged or audited.

const (
	maxPasskeys      = 10
	passkeyHandleLen = 32
)

// PasskeyRegistration is the answer to the first step of adding a passkey.
type PasskeyRegistration struct {
	// RegistrationID names this registration in the second step. Only its
	// hash is stored.
	RegistrationID string
	PublicKey      fido.CreationOptions
	ExpiresIn      int
}

// PasskeyView is what users can see about one of their passkeys.
type PasskeyView struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	BackedUp   bool       `json:"backed_up"`
}

func passkeyView(k *domain.Passkey) PasskeyView {
	return PasskeyView{ID: k.ID, Name: k.Name, CreatedAt: k.CreatedAt, LastUsedAt: k.LastUsedAt, BackedUp: k.BackupState}
}

// passkeyHandle returns the user's passkey handle, shared by all their
// passkeys, or nil if they have none yet.
func passkeyHandle(keys []*domain.Passkey) []byte {
	for _, k := range keys {
		if len(k.UserHandle) > 0 {
			return k.UserHandle
		}
	}
	return nil
}

// passkeyDescriptors names the passkeys registered for rpID, never nil.
func passkeyDescriptors(keys []*domain.Passkey, rpID string) []fido.CredentialDescriptor {
	out := []fido.CredentialDescriptor{}
	for _, k := range keys {
		if k.RPID == rpID {
			out = append(out, fido.CredentialDescriptor{Type: "public-key", ID: b64url(k.CredentialID), Transports: k.Transports})
		}
	}
	return out
}

// BeginPasskeyRegistration is the first step of adding a passkey. It needs the
// password (or, for a user without one, a recent sign-in) and, if MFA is on,
// an MFA code, which it uses up.
func (s *Service) BeginPasskeyRegistration(ctx context.Context, p *Principal, password, code string, m Meta) (*PasskeyRegistration, error) {
	if !s.passkeys {
		return nil, domain.ErrNotFound
	}
	app, rp, err := s.webAuthnApp(ctx, p)
	if err != nil {
		return nil, err
	}
	u, err := s.confirmPassword(ctx, p, password, m)
	if err != nil {
		return nil, err
	}
	keys, err := s.store.ListPasskeys(ctx, u.TenantID, u.ID)
	if err != nil {
		return nil, err
	}
	// Checked before the code is used, so a refused start costs no code.
	if len(keys) >= maxPasskeys {
		return nil, domain.ErrTooManyPasskeys
	}
	rec, err := s.activeMFA(ctx, u.TenantID, u.ID)
	if err != nil {
		return nil, err
	}
	if rec != nil {
		if err := s.useMFACode(ctx, rec, code, m, s.store.UpdateMFA); err != nil {
			return nil, err
		}
	}
	tenant, err := s.store.GetTenant(ctx, u.TenantID)
	if err != nil {
		return nil, err
	}

	// One random handle per user, made at their first passkey. It is not the
	// user ID, which MFA keys use, so a passkey never replaces an MFA key on
	// the authenticator.
	handle := passkeyHandle(keys)
	if handle == nil {
		handle = security.RandomBytes(passkeyHandleLen)
	}
	raw := security.RandomBytes(webAuthnChallengeLen)
	registrationID := security.NewToken("prg_")
	if err := s.store.CreateWebAuthnChallenge(ctx, &domain.WebAuthnChallenge{
		ID: security.HashToken(registrationID), TenantID: u.TenantID, UserID: u.ID, ApplicationID: app.ID,
		MFAID: "", Kind: domain.PasskeyRegister, Challenge: raw, UserHandle: handle,
		ExpiresAt: s.now().Add(WebAuthnChallengeTTL),
	}); err != nil {
		return nil, err
	}

	var opts fido.CreationOptions
	opts.RP.ID, opts.RP.Name = rp.ID, tenant.Name
	opts.User.ID, opts.User.Name, opts.User.DisplayName = b64url(handle), u.Email, u.Name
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
	opts.ExcludeCredentials = passkeyDescriptors(keys, rp.ID)
	opts.AuthenticatorSelection.ResidentKey = "required"
	opts.AuthenticatorSelection.UserVerification = "required"
	opts.Attestation = "none"
	opts.Extensions = &struct {
		CredProps bool `json:"credProps"`
	}{CredProps: true}
	return &PasskeyRegistration{RegistrationID: registrationID, PublicKey: opts,
		ExpiresIn: int(WebAuthnChallengeTTL.Seconds())}, nil
}

// ConfirmPasskeyRegistration is the second step of adding a passkey. The
// registration is used up whatever the outcome, unless the name or the shape
// of the credential is wrong, which is refused first so the user can correct it.
func (s *Service) ConfirmPasskeyRegistration(ctx context.Context, p *Principal, registrationID, name string, credential []byte, m Meta) (*PasskeyView, error) {
	if !s.passkeys {
		return nil, domain.ErrNotFound
	}
	name, err := validKeyName(name)
	if err != nil {
		return nil, err
	}
	if !jsonObject(credential) {
		return nil, domain.ErrInvalidPasskeyRegistration
	}
	now := s.now()
	ch, err := s.store.ConsumeWebAuthnChallenge(ctx, security.HashToken(registrationID), now)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, domain.ErrInvalidPasskeyRegistration
	}
	if err != nil {
		return nil, err
	}
	app, err := s.store.GetApplicationByClientID(ctx, p.ClientID)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return nil, err
	}
	// The registration belongs to one user and application.
	if ch.Kind != domain.PasskeyRegister || ch.TenantID != p.TenantID || ch.UserID != p.UserID || p.UserID == "" ||
		app == nil || ch.ApplicationID != app.ID || len(ch.UserHandle) == 0 {
		return nil, domain.ErrInvalidPasskeyRegistration
	}
	rp, err := relyingParty(app)
	if err != nil {
		return nil, err
	}
	u, err := s.store.GetUser(ctx, p.TenantID, p.UserID)
	if err != nil {
		return nil, err
	}
	keys, err := s.store.ListPasskeys(ctx, u.TenantID, u.ID)
	if err != nil {
		return nil, err
	}
	if len(keys) >= maxPasskeys {
		return nil, domain.ErrTooManyPasskeys
	}
	// Another registration may have made the user's handle since this one
	// began; every passkey of a user shares one.
	if h := passkeyHandle(keys); h != nil && string(h) != string(ch.UserHandle) {
		return nil, domain.ErrInvalidPasskeyRegistration
	}
	cred, err := s.webauthn.VerifyRegistration(rp, ch.Challenge, ch.UserHandle, credential)
	if err != nil || !cred.UserVerified {
		return nil, domain.ErrInvalidPasskeyRegistration
	}
	// credProps comes from the client and is not signed: it can only refuse
	// a passkey the authenticator says it did not keep, not prove one is kept.
	if rk, reported := fido.ReportedDiscoverable(credential); reported && !rk {
		return nil, domain.ErrPasskeyNotDiscoverable
	}
	exists, err := s.store.WebAuthnCredentialExists(ctx, rp.ID, cred.ID)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, domain.ErrPasskeyExists
	}
	k := &domain.Passkey{
		ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID, RPID: rp.ID,
		CredentialID: cred.ID, PublicKey: cred.PublicKey, AAGUID: cred.AAGUID, UserHandle: ch.UserHandle,
		SignCount: cred.SignCount, Transports: cred.Transports,
		BackupEligible: cred.BackupEligible, BackupState: cred.BackupState,
		Name: name, CreatedAt: now,
	}
	switch err := s.store.CreatePasskey(ctx, k); {
	case errors.Is(err, domain.ErrConflict):
		return nil, domain.ErrPasskeyExists
	case errors.Is(err, domain.ErrNotFound):
		return nil, domain.ErrInvalidPasskeyRegistration
	case err != nil:
		return nil, err
	}
	s.audit(ctx, u.TenantID, "user.passkey.added", m, u.ID, map[string]string{"passkey_id": k.ID})
	s.notifyPasskey(ctx, u, "added")
	out := passkeyView(k)
	return &out, nil
}

// ListMyPasskeys returns the caller's passkeys, for every RP ID.
func (s *Service) ListMyPasskeys(ctx context.Context, p *Principal) ([]PasskeyView, error) {
	if !s.passkeys {
		return nil, domain.ErrNotFound
	}
	return s.listPasskeys(ctx, p.TenantID, p.UserID)
}

// ListUserPasskeys returns a user's passkeys, for an administrator.
func (s *Service) ListUserPasskeys(ctx context.Context, tenantID, userID string) ([]PasskeyView, error) {
	if !s.passkeys {
		return nil, domain.ErrNotFound
	}
	if _, err := s.store.GetUser(ctx, tenantID, userID); err != nil {
		return nil, err
	}
	return s.listPasskeys(ctx, tenantID, userID)
}

func (s *Service) listPasskeys(ctx context.Context, tenantID, userID string) ([]PasskeyView, error) {
	keys, err := s.store.ListPasskeys(ctx, tenantID, userID)
	if err != nil {
		return nil, err
	}
	out := make([]PasskeyView, 0, len(keys))
	for _, k := range keys {
		out = append(out, passkeyView(k))
	}
	return out, nil
}

// RemoveMyPasskey removes one of the caller's passkeys. It needs the password
// (or, for a user without one, a recent sign-in).
func (s *Service) RemoveMyPasskey(ctx context.Context, p *Principal, id, password string, m Meta) error {
	if !s.passkeys {
		return domain.ErrNotFound
	}
	u, err := s.confirmPassword(ctx, p, password, m)
	if err != nil {
		return err
	}
	return s.removePasskey(ctx, u, id, m)
}

// RemoveUserPasskey removes one of a user's passkeys, for an administrator.
func (s *Service) RemoveUserPasskey(ctx context.Context, tenantID, userID, id string, m Meta) error {
	if !s.passkeys {
		return domain.ErrNotFound
	}
	u, err := s.store.GetUser(ctx, tenantID, userID)
	if err != nil {
		return err
	}
	return s.removePasskey(ctx, u, id, m)
}

func (s *Service) removePasskey(ctx context.Context, u *domain.User, id string, m Meta) error {
	if err := s.store.DeletePasskey(ctx, u.TenantID, u.ID, id); err != nil {
		return err
	}
	s.audit(ctx, u.TenantID, "user.passkey.removed", m, u.ID, map[string]string{"passkey_id": id})
	s.notifyPasskey(ctx, u, "removed")
	return nil
}

// removeAllPasskeys deletes every passkey of u, whether or not passkeys are
// switched on, and audits it when there were any. Metadata is fixed: the reason
// and the count, never an ID. No email is sent: the reset that calls it has
// already said so.
func (s *Service) removeAllPasskeys(ctx context.Context, u *domain.User, reason string, m Meta) error {
	n, err := s.store.DeleteUserPasskeys(ctx, u.TenantID, u.ID)
	if err != nil {
		s.log.Error("passkeys not removed", "user_id", u.ID, "reason", reason, "error", err)
		return err
	}
	if n > 0 {
		s.audit(ctx, u.TenantID, "user.passkey.removed", m, u.ID, map[string]string{"reason": reason, "count": strconv.Itoa(n)})
	}
	return nil
}

// notifyPasskey tells the user a passkey was added or removed, in case someone
// else did it. A password reset removes every passkey, so its advice is complete.
func (s *Service) notifyPasskey(ctx context.Context, u *domain.User, change string) {
	s.deliver(ctx, mailer.Message{To: u.Email, Subject: "A passkey was " + change,
		Body: "A passkey was " + change + " for signing in to your account.\n\n" +
			"If this was not you, reset your password and contact support.\n"})
}

// PasskeyStart is the answer to the first step of signing in with a passkey.
type PasskeyStart struct {
	// ChallengeID names this sign-in in the second step. Only its hash is
	// stored.
	ChallengeID string
	PublicKey   fido.RequestOptions
	ExpiresIn   int
}

// BeginPasskeyLogin is the first step of signing in with a passkey. It takes
// no identifier and reads and changes no user: the authenticator offers the
// passkeys it holds for the relying party.
func (s *Service) BeginPasskeyLogin(ctx context.Context, app *domain.Application, m Meta) (*PasskeyStart, error) {
	if !s.passkeys {
		return nil, domain.ErrNotFound
	}
	rp, err := relyingParty(app)
	if err != nil {
		return nil, err
	}
	raw := security.RandomBytes(webAuthnChallengeLen)
	challengeID := security.NewToken("pch_")
	if err := s.store.CreateWebAuthnChallenge(ctx, &domain.WebAuthnChallenge{
		ID: security.HashToken(challengeID), TenantID: app.TenantID, ApplicationID: app.ID,
		Kind: domain.PasskeyLogin, Challenge: raw, ExpiresAt: s.now().Add(WebAuthnChallengeTTL),
	}); err != nil {
		return nil, err
	}
	return &PasskeyStart{ChallengeID: challengeID, ExpiresIn: int(WebAuthnChallengeTTL.Seconds()),
		PublicKey: fido.RequestOptions{Challenge: b64url(raw), RPID: rp.ID,
			AllowCredentials: []fido.CredentialDescriptor{}, UserVerification: "required",
			Timeout: webAuthnTimeoutMillis}}, nil
}

// FinishPasskeyLogin is the second step of signing in with a passkey. A passkey
// is a first step that satisfies MFA: a user with MFA signs in without a code.
func (s *Service) FinishPasskeyLogin(ctx context.Context, app *domain.Application, challengeID string, credential []byte, m Meta) (*Tokens, *UserView, error) {
	if !s.passkeys {
		return nil, nil, domain.ErrNotFound
	}
	// Before anything of this step is spent.
	if err := s.checkIssuance(app, m); err != nil {
		return nil, nil, err
	}
	m.answersUser = true
	u, m, err := s.verifyPasskey(ctx, app, challengeID, credential, m)
	if err != nil {
		return nil, nil, err
	}
	return s.signIn(ctx, app, u, m)
}

// AuthorizeWithPasskey is AuthorizeWithPassword with a passkey in place of the
// email and password. A passkey satisfies MFA, so a user with MFA gets a code
// without one. The request and the origin are checked before the challenge is
// used up.
func (s *Service) AuthorizeWithPasskey(ctx context.Context, req AuthorizeRequest, challengeID string, credential []byte, origin string, m Meta) (*Authorization, error) {
	return s.authorize(ctx, req, origin, func(app *domain.Application) (*domain.User, Meta, error) {
		return s.verifyPasskey(ctx, app, challengeID, credential, m)
	})
}

// passkeyFailed audits a refused passkey sign-in with one of a fixed set of
// reasons, naming the user only when the passkey is known, and returns
// ErrInvalidPasskey whatever the reason. No failure counts against the user or
// their MFA record: anyone can name any credential, so counting would let a
// stranger lock the user out.
func (s *Service) passkeyFailed(ctx context.Context, app *domain.Application, m Meta, userID, reason string) error {
	s.audit(ctx, app.TenantID, "user.passkey.login_failed", m, userID, map[string]string{"reason": reason, "client_id": app.ClientID})
	return domain.ErrInvalidPasskey
}

// verifyPasskey checks a passkey sign-in and returns the user, who has passed
// the status, e-mail and password-lock rules. The answers of every refusal are
// alike; the audit tells them apart.
func (s *Service) verifyPasskey(ctx context.Context, app *domain.Application, challengeID string, credential []byte, m Meta) (*domain.User, Meta, error) {
	if !s.passkeys {
		return nil, m, domain.ErrNotFound
	}
	rp, err := relyingParty(app)
	if err != nil {
		return nil, m, err
	}
	now := s.now()
	ch, err := s.store.ConsumeWebAuthnChallenge(ctx, security.HashToken(challengeID), now)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return nil, m, err
	}
	if err != nil || ch.Kind != domain.PasskeyLogin || ch.TenantID != app.TenantID || ch.ApplicationID != app.ID {
		return nil, m, s.passkeyFailed(ctx, app, m, "", "challenge_invalid")
	}
	if !jsonObject(credential) {
		return nil, m, s.passkeyFailed(ctx, app, m, "", "bad_response")
	}
	id, err := fido.ResponseID(credential)
	if err != nil {
		return nil, m, s.passkeyFailed(ctx, app, m, "", "bad_response")
	}
	k, err := s.store.GetPasskeyByCredential(ctx, app.TenantID, rp.ID, id)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, m, s.passkeyFailed(ctx, app, m, "", "unknown_credential")
	}
	if err != nil {
		return nil, m, err
	}
	a, err := s.webauthn.VerifyPasskey(rp, ch.Challenge, fido.Credential{ID: k.CredentialID, PublicKey: k.PublicKey,
		AAGUID: k.AAGUID, SignCount: k.SignCount, Transports: k.Transports,
		BackupEligible: k.BackupEligible, BackupState: k.BackupState}, credential)
	switch {
	case err != nil:
		return nil, m, s.passkeyFailed(ctx, app, m, k.UserID, "bad_response")
	case !a.UserVerified:
		return nil, m, s.passkeyFailed(ctx, app, m, k.UserID, "not_verified")
	// The signature does not cover the handle, so it is only a consistency check.
	case len(a.UserHandle) > 0 && !bytes.Equal(a.UserHandle, k.UserHandle):
		return nil, m, s.passkeyFailed(ctx, app, m, k.UserID, "bad_response")
	// BE is fixed for the life of a credential.
	case a.BackupEligible != k.BackupEligible:
		return nil, m, s.passkeyFailed(ctx, app, m, k.UserID, "bad_response")
	}
	// A counter that never moves is allowed (many authenticators keep none);
	// one that moves must keep rising.
	if (k.SignCount != 0 || a.SignCount != 0) && a.SignCount <= k.SignCount {
		s.audit(ctx, app.TenantID, "user.passkey.clone_suspected", m, k.UserID, map[string]string{"passkey_id": k.ID})
		return nil, m, s.passkeyFailed(ctx, app, m, k.UserID, "clone_suspected")
	}
	// Atomic on the old count: of two answers to one challenge, or two
	// challenges answered at once with the same count, one wins.
	if err := s.store.UsePasskey(ctx, k.TenantID, k.UserID, k.ID, k.SignCount, a.SignCount, a.BackupState, now); err != nil {
		if errors.Is(err, domain.ErrConflict) || errors.Is(err, domain.ErrNotFound) {
			return nil, m, s.passkeyFailed(ctx, app, m, k.UserID, "bad_response")
		}
		return nil, m, err
	}
	u, err := s.store.GetUser(ctx, k.TenantID, k.UserID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, m, s.passkeyFailed(ctx, app, m, k.UserID, "user_missing")
	}
	if err != nil {
		return nil, m, err
	}
	m.ActorType, m.ActorID = "user", u.ID
	// Only the password lock applies: a lock on MFA codes guards the codes,
	// and a passkey is not a code.
	if err := s.checkLock(ctx, u, app.ClientID, m); err != nil {
		return nil, m, err
	}
	m.method = "passkey"
	return s.afterFirstFactor(ctx, app, u, m, passkeyFactor)
}
