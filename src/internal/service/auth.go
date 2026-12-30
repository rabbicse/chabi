package service

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/mailer"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/jwt"
)

// Tokens is what a successful sign-in or refresh returns. TokenType is
// TokenTypeDPoP when the access token is bound to the key of the request's
// proof, and TokenTypeBearer otherwise.
type Tokens struct {
	AccessToken      string `json:"access_token"`
	TokenType        string `json:"token_type"`
	ExpiresIn        int64  `json:"expires_in"`
	RefreshToken     string `json:"refresh_token,omitempty"`
	RefreshExpiresIn int64  `json:"refresh_expires_in,omitempty"`
	SessionID        string `json:"session_id,omitempty"`
	// IDToken is set by the authorization code flow when the openid scope was requested.
	IDToken string `json:"id_token,omitempty"`
	// Device is set by a sign-in: the device its session is on.
	Device *DeviceGrant `json:"device,omitempty"`
	// RecoveryCodes is set only by a sign-in that finished enrolment: the
	// new recovery codes, shown this once.
	RecoveryCodes []string `json:"recovery_codes,omitempty"`
}

// Principal is an authenticated caller of Chabi's own API.
type Principal struct {
	Root        bool
	UserID      string
	TenantID    string
	SessionID   string
	ClientID    string
	Roles       []string
	Permissions []string
}

// CanManage reports whether the principal may administer the tenant.
func (p *Principal) CanManage(tenantID string) bool {
	if p.Root {
		return true
	}
	if p.TenantID != tenantID {
		return false
	}
	for _, perm := range p.Permissions {
		if perm == domain.PermissionAdmin {
			return true
		}
	}
	return false
}

// Introspection is the live state of a token as seen by Chabi.
type Introspection struct {
	Active      bool     `json:"active"`
	Subject     string   `json:"sub,omitempty"`
	TenantID    string   `json:"tid,omitempty"`
	ClientID    string   `json:"client_id,omitempty"`
	SessionID   string   `json:"sid,omitempty"`
	Email       string   `json:"email,omitempty"`
	Roles       []string `json:"roles,omitempty"`
	Permissions []string `json:"permissions,omitempty"`
	Issuer      string   `json:"iss,omitempty"`
	ExpiresAt   int64    `json:"exp,omitempty"`
	IssuedAt    int64    `json:"iat,omitempty"`
	// The members below are set only on an active answer. Audience is
	// always a JSON array.
	Audience  []string `json:"aud,omitempty"`
	NotBefore int64    `json:"nbf,omitempty"`
	TokenID   string   `json:"jti,omitempty"`
	TokenType string   `json:"token_type,omitempty"`
	// AMR and AuthTime are how and when the user signed in, read from the
	// stored session (not the token). A client-credentials token has neither.
	AMR      []string `json:"amr,omitempty"`
	AuthTime int64    `json:"auth_time,omitempty"`
	// Scope is the permissions of a client-credentials token as they stand
	// now, joined by spaces. A user's token has none.
	Scope string `json:"scope,omitempty"`
	// Confirmation names the key the token is bound to (DPoP). Introspection
	// does not ask for a proof: whoever received the token with a request must
	// check that request's proof against it.
	Confirmation *jwt.Confirmation `json:"cnf,omitempty"`
}

// AuthenticateClient identifies the calling application. Confidential
// applications must present their secret; public ones are identified by
// client_id alone and, when called from a browser, by an allowed Origin.
func (s *Service) AuthenticateClient(ctx context.Context, clientID, secret, origin string, requireConfidential bool) (*domain.Application, error) {
	if clientID == "" {
		return nil, domain.ErrInvalidClient
	}
	app, err := s.lookup.GetApplicationByClientID(ctx, clientID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, domain.ErrInvalidClient
	}
	if err != nil {
		return nil, err
	}
	if app.Status != domain.StatusActive {
		return nil, domain.ErrInvalidClient
	}
	if ok, err := tenantActive(ctx, s.lookup, app.TenantID); err != nil {
		return nil, err
	} else if !ok {
		return nil, domain.ErrInvalidClient
	}
	if app.Type == domain.AppConfidential {
		if secret == "" || !security.ConstantTimeEqual(security.HashToken(secret), app.ClientSecretHash) {
			return nil, domain.ErrInvalidClient
		}
		return app, nil
	}
	if requireConfidential {
		return nil, domain.E(domain.KindUnauthenticated, "invalid_client", "this operation requires a confidential application")
	}
	if origin != "" && !containsString(app.AllowedOrigins, origin) {
		return nil, domain.ErrOriginNotAllowed
	}
	return app, nil
}

// AuthenticateSSOClient checks the sign-in application of single sign-on. It
// refuses any browser call (origin is the Origin header, empty for other
// callers) before reading anything, and reads the database, never the shared
// cache, so that a rotated secret or a disabled application stops working at
// once. A public application is always refused.
func (s *Service) AuthenticateSSOClient(ctx context.Context, clientID, secret, origin string) (*domain.Application, error) {
	if origin != "" {
		return nil, domain.ErrOriginNotAllowed
	}
	if clientID == "" || secret == "" {
		return nil, domain.ErrInvalidClient
	}
	app, err := s.store.GetApplicationByClientID(ctx, clientID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, domain.ErrInvalidClient
	}
	if err != nil {
		return nil, err
	}
	if app.Status != domain.StatusActive || app.Type != domain.AppConfidential {
		return nil, domain.ErrInvalidClient
	}
	if ok, err := tenantActive(ctx, s.store, app.TenantID); err != nil {
		return nil, err
	} else if !ok {
		return nil, domain.ErrInvalidClient
	}
	if !security.ConstantTimeEqual(security.HashToken(secret), app.ClientSecretHash) {
		return nil, domain.ErrInvalidClient
	}
	return app, nil
}

// tenantActive takes the source to read: s.lookup when an application signs
// in, or s.store when a change must apply at once, such as to users' tokens.
func tenantActive(ctx context.Context, from store.Lookup, tenantID string) (bool, error) {
	t, err := from.GetTenant(ctx, tenantID)
	if errors.Is(err, domain.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return t.Status == domain.StatusActive, nil
}

type RegisterInput struct {
	Email    string
	Password string
	Name     string
	// Fields are the values of the tenant's fields, as JSON by name.
	Fields map[string]json.RawMessage
}

// Register creates a user in the application's tenant.
// It is refused with ErrSignUpClosed, whatever the input, if the tenant has
// closed sign-up.
//
// When email verification is required, registering an address that already
// has an account answers exactly like a new registration, so its answer does
// not say who has an account (a sign-in with the same password afterwards
// still does). The owner of the address is told by email instead, and the
// returned user is a placeholder that is never stored. Without required
// verification the caller learns of the conflict (ErrEmailTaken): an
// unverified address proves nothing about its owner, so there is no inbox to
// move the answer to.
func (s *Service) Register(ctx context.Context, app *domain.Application, in RegisterInput, m Meta) (*UserView, error) {
	if err := s.checkSignUpOpen(ctx, app.TenantID); err != nil {
		return nil, err
	}
	n, err := s.checkNewUser(ctx, app.TenantID, in, editorUser)
	if err != nil {
		return nil, err
	}
	// One reading of the clock for both answers, before the email is looked up.
	u := s.newUser(security.NewID(), app.TenantID, n)
	err = s.insertUser(ctx, u)
	if errors.Is(err, domain.ErrEmailTaken) && s.opt.RequireEmailVerification {
		return s.registerTaken(ctx, app, u, n, m)
	}
	if err != nil {
		return nil, err
	}
	s.registered(ctx, app, u, n, m)
	return userViewFrom(u, n.fields.declared)
}

// registered audits a sign-up and sends the verification email.
func (s *Service) registered(ctx context.Context, app *domain.Application, u *domain.User, n *newUser, m Meta) {
	m.ActorType, m.ActorID = "user", u.ID
	s.audit(ctx, u.TenantID, "user.registered", m, u.ID,
		auditFields(map[string]string{"client_id": app.ClientID}, n.fields.names(n.values)))
	s.sendVerification(ctx, u)
}

// registerTaken handles a registration for an address that has an account.
// The input was fully validated (and the password hashed, or the OPAQUE
// upload checked) before the conflict was found, so the work done matches a
// real sign-up. u is the user that could not be stored, made from n. The answer
// is made from it, with the values that were sent and the times it already had:
// a time read here, after the lookup and the audit event, would lie later in the
// request than that of a new user. The values of the account's owner are neither
// read nor changed.
func (s *Service) registerTaken(ctx context.Context, app *domain.Application, u *domain.User, n *newUser, m Meta) (*UserView, error) {
	existing, err := s.store.GetUserByEmail(ctx, app.TenantID, u.Email)
	if err != nil {
		return nil, err
	}
	switch {
	case existing.Status != domain.StatusActive:
		// Suspended accounts get nothing; the response is still the same.
	case !existing.EmailVerified:
		s.sendVerification(ctx, existing)
	default:
		body := "Someone tried to create an account with this email address, but you already have one.\n\n" +
			"If it was you, sign in instead, or reset your password if you have forgotten it.\n" +
			"If it was not you, you can ignore this email; nothing has changed.\n"
		s.deliver(ctx, mailer.Message{To: existing.Email, Subject: "You already have an account", Body: body})
	}
	s.audit(ctx, app.TenantID, "user.register.duplicate", m, existing.ID, map[string]string{"client_id": app.ClientID})
	return userViewFrom(&domain.User{ID: security.NewID(), TenantID: u.TenantID, Email: u.Email, Name: u.Name,
		Status: u.Status, CreatedAt: u.CreatedAt, UpdatedAt: u.CreatedAt, Fields: u.Fields}, n.fields.declared)
}

// newUser is what a new user is made of, already checked.
type newUser struct {
	email, name string
	hash        string // the password hash, or an OPAQUE record's marker; "" for none
	verified    bool
	values      map[string]json.RawMessage // by the ID of the field
	fields      *fieldSet                  // what values were checked against
}

// checkNewUser checks everything about a new user with a password, in the order
// name, email, password, fields, and hashes the password. Nothing is looked up
// about the address, so an error does not tell whether it has an account.
func (s *Service) checkNewUser(ctx context.Context, tenantID string, in RegisterInput, by fieldEditor) (*newUser, error) {
	email, name, err := checkEmailAndName(in.Email, in.Name)
	if err != nil {
		return nil, err
	}
	p, err := s.tenantPolicy(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if err := s.validatePassword(in.Password, email, p.PasswordMinLength); err != nil {
		return nil, err
	}
	fields, values, err := s.checkFields(ctx, tenantID, in.Fields, by, by == editorUser)
	if err != nil {
		return nil, err
	}
	hash, err := s.hasher.Hash(in.Password)
	if err != nil {
		return nil, err
	}
	return &newUser{email: email, name: name, hash: hash, values: values, fields: fields}, nil
}

// checkEmailAndName checks the email and name of a new user, as every way of
// signing up does.
func checkEmailAndName(rawEmail, rawName string) (email, name string, err error) {
	if name, err = validateDisplayName("name", rawName, false); err != nil {
		return "", "", err
	}
	if email, err = normalizeEmail(rawEmail); err != nil {
		return "", "", err
	}
	return email, name, nil
}

// newUser is n as a new user with the given ID, created now. It stores nothing.
// Sign-up calls it before the address is looked up, for a new address and a
// taken one alike.
func (s *Service) newUser(id, tenantID string, n *newUser) *domain.User {
	now := s.now()
	return &domain.User{ID: id, TenantID: tenantID, Email: n.email, Name: n.name, PasswordHash: n.hash,
		Status: domain.StatusActive, EmailVerified: n.verified, CreatedAt: now, UpdatedAt: now, Fields: n.values}
}

// createUser stores n as a new user with the given ID.
func (s *Service) createUser(ctx context.Context, id, tenantID string, n *newUser) (*domain.User, error) {
	u := s.newUser(id, tenantID, n)
	if err := s.insertUser(ctx, u); err != nil {
		return nil, err
	}
	return u, nil
}

// insertUser stores a new user. Any conflict, of the email or the ID, is
// ErrEmailTaken.
func (s *Service) insertUser(ctx context.Context, u *domain.User) error {
	err := s.store.CreateUser(ctx, u)
	if errors.Is(err, domain.ErrConflict) {
		return domain.ErrEmailTaken
	}
	return err
}

// Login verifies credentials and opens a session. For a user with MFA, it
// returns ErrMFARequired instead, and LoginMFA finishes the sign-in.
func (s *Service) Login(ctx context.Context, app *domain.Application, rawEmail, password string, m Meta) (*Tokens, *UserView, error) {
	// Before the password: with a bad proof a right and a wrong one must not
	// be answered differently.
	if err := s.checkIssuance(app, m); err != nil {
		return nil, nil, err
	}
	m.answersUser = true
	u, m, err := s.verifyCredentials(ctx, app, rawEmail, password, m)
	if err != nil {
		return nil, nil, err
	}
	return s.signIn(ctx, app, u, m)
}

// signIn opens a session for a user who has completed every sign-in step.
func (s *Service) signIn(ctx context.Context, app *domain.Application, u *domain.User, m Meta) (*Tokens, *UserView, error) {
	// Before the proof is recorded: a sign-in refused for its size writes
	// nothing but its audit event.
	g, err := s.checkTokenFits(ctx, app, u, m.authMethods, m.grants, m)
	if err != nil {
		return nil, nil, err
	}
	// The step that completed the sign-in has made the view already, before it
	// recorded anything, unless its caller did not set answersUser.
	view := m.view
	if view == nil {
		if view, err = s.userView(ctx, u); err != nil {
			return nil, nil, err
		}
	}
	// Before a session is opened. The entry points have already refused a
	// proof that is missing or does not verify, so what is left is mostly a
	// replayed one, found after the sign-in steps were passed and spent: it is
	// audited as a failed sign-in.
	if _, err := s.issuanceKey(ctx, app, m, ""); err != nil {
		if errors.Is(err, domain.ErrInvalidDPoPProof) {
			s.audit(ctx, u.TenantID, "user.login.failed", m, u.ID, map[string]string{"reason": "dpop_proof", "client_id": app.ClientID})
		}
		return nil, nil, err
	}
	m, sess, device, err := s.openOnDevice(ctx, app, u, m)
	if err != nil {
		return nil, nil, err
	}
	view.signedIn(u) // a sign-in that skipped MFA is recorded only now
	tokens, err := s.issueTokens(ctx, app, u, sess, m, "", g)
	if err != nil {
		return nil, nil, err
	}
	tokens.Device, tokens.RecoveryCodes = device, m.recoveryCodes
	md := map[string]string{"session_id": sess.ID, "client_id": app.ClientID}
	if m.method != "" {
		md["method"] = m.method
	}
	s.audit(ctx, u.TenantID, "user.login.succeeded", m, u.ID, s.bindingMetadata(ctx, md, m, tokens))
	return tokens, view, nil
}

// verifyCredentials is the first step of every password sign-in: lockout,
// timing equalisation, status, verification and MFA rules all live here, so
// direct login and the authorization request share them. For a user with MFA,
// it returns ErrMFARequired instead of the user.
func (s *Service) verifyCredentials(ctx context.Context, app *domain.Application, rawEmail, password string, m Meta) (*domain.User, Meta, error) {
	email, err := normalizeEmail(rawEmail)
	if err != nil {
		email = ""
	}
	var u *domain.User
	if email != "" {
		u, err = s.store.GetUserByEmail(ctx, app.TenantID, email)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return nil, m, err
		}
	}
	if u == nil {
		s.hasher.Verify(password, s.dummyHash)
		s.audit(ctx, app.TenantID, "user.login.failed", m, "", map[string]string{"reason": "unknown_user", "client_id": app.ClientID})
		return nil, m, domain.ErrInvalidCredentials
	}
	m.ActorType, m.ActorID = "user", u.ID

	rehash, err := s.checkPassword(ctx, u, password, app.ClientID, m)
	if err != nil {
		return nil, m, err
	}
	// The new hash is stored before the MFA step, because the mfa_token is
	// bound to the hash.
	if rehash {
		if h, err := s.hasher.Hash(password); err == nil {
			// Best effort, on the user as read: if the user changed meanwhile
			// (store.ErrStale), the rehash is skipped and waits for the next
			// sign-in; it never overwrites the change. The sign-in goes on
			// with the hash that is stored.
			oldHash, read := u.PasswordHash, u.UpdatedAt
			u.PasswordHash, u.UpdatedAt = h, s.touch(read)
			if err := s.store.UpdateUser(ctx, u, read); err != nil {
				u.PasswordHash, u.UpdatedAt = oldHash, read
				if !errors.Is(err, store.ErrStale) {
					s.log.Warn("password rehash not stored", "user_id", u.ID, "error", err)
				}
			}
		}
	}
	return s.afterFirstFactor(ctx, app, u, m, passwordFactor)
}

// firstFactor is what the first step of a sign-in proved.
type firstFactor int

const (
	// passwordFactor is the password, checked directly.
	passwordFactor firstFactor = iota
	// externalFactor is an account at a social provider. It says nothing
	// about the password, so it must never reset the count of wrong ones:
	// whoever holds the provider account could otherwise guess passwords
	// without ever reaching the lock.
	externalFactor
	// opaqueFactor is the password, proved by OPAQUE. It counts as the
	// password everywhere except single sign-on, which accepts only
	// passwordFactor.
	opaqueFactor
	// passkeyFactor is a passkey alone: a signature by a key the user holds,
	// with the user verified by the authenticator. It says nothing about the
	// password, so like externalFactor it never resets the count of wrong
	// ones; and it satisfies MFA by itself.
	passkeyFactor
)

// clearsPasswordCount reports whether a sign-in with this first step resets
// the count of wrong passwords.
func (f firstFactor) clearsPasswordCount() bool { return f == passwordFactor || f == opaqueFactor }

// satisfiesMFA reports whether this first step already proves more than one
// factor, so the MFA step is not asked for (and no device is remembered).
func (f firstFactor) satisfiesMFA() bool { return f == passkeyFactor }

// recordSignIn records a completed sign-in at now. After the password it
// also clears the count of wrong passwords and the lock; after another first
// step it leaves them as they are.
func (s *Service) recordSignIn(ctx context.Context, u *domain.User, f firstFactor, now time.Time) error {
	if f.clearsPasswordCount() {
		if err := s.store.ClearLoginFailures(ctx, u.TenantID, u.ID, &now); err != nil {
			return err
		}
		u.LockedUntil = nil
	} else if err := s.store.RecordLogin(ctx, u.TenantID, u.ID, now); err != nil {
		return err
	}
	u.LastLoginAt = &now
	return nil
}

// firstFactorPassed clears the count of wrong passwords after a first step f
// that resets it, when a second step is still to come. The last sign-in time
// stays as it is.
func (s *Service) firstFactorPassed(ctx context.Context, u *domain.User, f firstFactor) error {
	if !f.clearsPasswordCount() {
		return nil
	}
	if err := s.store.ClearLoginFailures(ctx, u.TenantID, u.ID, nil); err != nil {
		return err
	}
	u.LockedUntil = nil
	return nil
}

// afterFirstFactor finishes the first step of a sign-in once the user has
// proved it with f: it applies the status, verification and MFA rules and,
// after the password, clears the count of wrong passwords. For a user with
// MFA, it returns ErrMFARequired instead of the user; for a user without MFA
// whom the tenant's rule covers, ErrMFAEnrollmentRequired.
func (s *Service) afterFirstFactor(ctx context.Context, app *domain.Application, u *domain.User, m Meta, f firstFactor) (*domain.User, Meta, error) {
	now := s.now()
	// Status is only revealed to callers who proved knowledge of the password.
	if u.Status != domain.StatusActive {
		return nil, m, domain.ErrAccountDisabled
	}
	if s.opt.RequireEmailVerification && !u.EmailVerified {
		return nil, m, domain.ErrEmailNotVerified
	}
	// fits refuses a sign-in whose token could not be issued, before it asks
	// for a second step or records anything. The password was right, so the
	// count of wrong ones is cleared as for any other right one.
	fits := func(methods ...string) error {
		g, err := s.checkTokenFits(ctx, app, u, methods, nil, m)
		if errors.Is(err, domain.ErrTokenTooLarge) {
			if cerr := s.firstFactorPassed(ctx, u, f); cerr != nil {
				return cerr
			}
		}
		m.grants = g
		return err
	}
	// A passkey is a possession factor with user verification, so it
	// satisfies MFA: no mfa_token, no trusted-device skip and no remembered
	// device (m.mfaID stays empty). Only the password lock was checked.
	if f.satisfiesMFA() {
		if err := fits(f.authMethod()); err != nil {
			return nil, m, err
		}
		if err := s.prepareView(ctx, u, &m); err != nil {
			return nil, m, err
		}
		if err := s.recordSignIn(ctx, u, f, now); err != nil {
			return nil, m, err
		}
		m.authMethods = []string{f.authMethod()}
		return u, m, nil
	}
	mfa, err := s.activeMFA(ctx, u.TenantID, u.ID)
	if err != nil {
		return nil, m, err
	}
	if mfa != nil {
		// The longest the session's methods can become.
		if err := fits(f.authMethod(), domain.AuthWebAuthn); err != nil {
			return nil, m, err
		}
		// Before the count is reset: the skip completes the sign-in.
		device := s.trustedDevice(ctx, app, u, mfa, m)
		if device != "" {
			if err := s.prepareView(ctx, u, &m); err != nil {
				return nil, m, err
			}
		}
		// After the password, this resets only the count of wrong
		// passwords. Wrong codes have their own count, which a password
		// cannot reset. They have not signed in yet, so the last sign-in
		// time stays the same.
		if err := s.firstFactorPassed(ctx, u, f); err != nil {
			return nil, m, err
		}
		if device == "" {
			return nil, m, s.requireMFA(ctx, app, u, mfa, f)
		}
		// The skip holds only if the session opens on that device, so it
		// is recorded, with the sign-in, by openOnDevice, which needs the
		// first factor to know whether to clear the wrong-password count.
		m.skippedOn, m.loginPending, m.pendingFactor = device, true, f
		// The skip satisfies the second step, but no second factor was
		// checked in this sign-in.
		m.authMethods = []string{f.authMethod(), domain.AuthRemembered}
		return u, m, nil
	}
	// No MFA, but the tenant requires it: the user enrols before anything
	// opens. As above, the first step resets the count of wrong passwords
	// but is not a sign-in.
	covered, err := s.mfaRuleCovers(ctx, u)
	if err != nil {
		return nil, m, err
	}
	methods := []string{f.authMethod()}
	if covered {
		methods = append(methods, domain.AuthTOTP)
	}
	if err := fits(methods...); err != nil {
		return nil, m, err
	}
	if covered {
		if err := s.firstFactorPassed(ctx, u, f); err != nil {
			return nil, m, err
		}
		return nil, m, s.requireEnrollment(app, u, f)
	}
	if err := s.prepareView(ctx, u, &m); err != nil {
		return nil, m, err
	}
	if err := s.recordSignIn(ctx, u, f, now); err != nil {
		return nil, m, err
	}
	m.authMethods = []string{f.authMethod()}
	return u, m, nil
}

// checkPassword checks an existing user's password, and counts wrong ones
// towards a lock. It does not reset the count when the password is right.
// rehash means the stored hash should be updated to the current settings.
//
// No password matches a user who has none (hasNoPassword: an OPAQUE record
// or no password at all, as after a social sign-up); the dummy hash is checked instead, so the answer
// takes as long as for any other wrong password.
func (s *Service) checkPassword(ctx context.Context, u *domain.User, password, clientID string, m Meta) (rehash bool, err error) {
	if err := s.checkLock(ctx, u, clientID, m); err != nil {
		return false, err
	}
	ok := false
	if hasNoPassword(u) {
		s.hasher.Verify(password, s.dummyHash)
	} else {
		ok, rehash = s.hasher.Verify(password, u.PasswordHash)
	}
	if ok {
		return rehash, nil
	}
	return false, s.countFailedLogin(ctx, u, clientID, m)
}

// checkLock refuses a locked user before their password is looked at, and
// starts counting from zero again once a lock has run out. Every way of
// proving the password calls it first: a password sign-in before checking
// the password, an OPAQUE sign-in at its start, before ke2 is given out (the
// finish does not check the lock again), and an OPAQUE switch or reset at its
// start, before the registration response is given out.
func (s *Service) checkLock(ctx context.Context, u *domain.User, clientID string, m Meta) error {
	now := s.now()
	if u.LockedUntil == nil {
		return nil
	}
	if now.Before(*u.LockedUntil) {
		s.audit(ctx, u.TenantID, "user.login.failed", m, u.ID, map[string]string{"reason": "locked", "client_id": clientID})
		return lockedError(*u.LockedUntil, now)
	}
	// The lock has run out: start counting from zero again.
	return s.store.ClearLoginFailures(ctx, u.TenantID, u.ID, nil)
}

// countFailedLogin counts a wrong password towards a lock, locks the user at
// the tenant's threshold, and returns ErrInvalidCredentials.
func (s *Service) countFailedLogin(ctx context.Context, u *domain.User, clientID string, m Meta) error {
	if err := s.countAttempt(ctx, u, m, map[string]string{"reason": "bad_password", "client_id": clientID}); err != nil {
		return err
	}
	return domain.ErrInvalidCredentials
}

// countAttempt counts an attempt to prove the password towards a lock, and
// locks the user at the tenant's threshold, for the tenant's lockout. If
// failed is not nil, the attempt is audited as user.login.failed with that
// metadata. The attempt is counted before the tenant is read, so a read that
// fails gives no free guesses.
func (s *Service) countAttempt(ctx context.Context, u *domain.User, m Meta, failed map[string]string) error {
	now := s.now()
	n, err := s.store.IncrementFailedLogins(ctx, u.TenantID, u.ID)
	if err != nil {
		return err
	}
	if failed != nil {
		s.audit(ctx, u.TenantID, "user.login.failed", m, u.ID, failed)
	}
	p, err := s.tenantPolicy(ctx, u.TenantID)
	if err != nil {
		return err
	}
	if n >= p.MaxFailedLogins {
		if err := s.store.LockUser(ctx, u.TenantID, u.ID, now.Add(p.Lockout)); err != nil {
			return err
		}
		s.audit(ctx, u.TenantID, "user.locked", m, u.ID, map[string]string{"failed_attempts": itoa(n)})
		s.forgetDevices(ctx, u.TenantID, u.ID, "locked", m)
	}
	return nil
}

func (s *Service) openSession(ctx context.Context, app *domain.Application, u *domain.User, m Meta) (*domain.Session, error) {
	now := s.now()
	sess := &domain.Session{ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID, ApplicationID: app.ID,
		IP: m.IP, UserAgent: truncate(m.UserAgent, 256), CreatedAt: now, LastUsedAt: now, AuthTime: now,
		ExpiresAt: now.Add(time.Duration(app.RefreshTokenTTL) * time.Second), DeviceID: m.deviceID,
		AuthMethods: m.authMethods}
	return sess, s.store.CreateSession(ctx, sess)
}

// issueTokens mints an access token plus a fresh refresh token for the
// session. Its auth_time and amr come from the session as stored, so they are
// those of the sign-in however often the session is refreshed. With a proof
// both are bound to its key (issuanceKey, to which boundTo is passed); the
// refresh token only for a public application. g is what checkTokenFits read,
// or nil to read the user's grants now.
func (s *Service) issueTokens(ctx context.Context, app *domain.Application, u *domain.User, sess *domain.Session, m Meta, boundTo string, g *grants) (*Tokens, error) {
	now := s.now()
	jkt, err := s.issuanceKey(ctx, app, m, boundTo)
	if err != nil {
		return nil, err
	}
	if g == nil {
		if g, err = s.grantsOf(ctx, app, u); err != nil {
			return nil, err
		}
	}
	cnf, tokenType := binding(jkt)
	access, err := s.signToken(s.keys.Signer(s.opt.AccessTokenAlg), s.accessClaims(app, u, sess, g, cnf, now))
	if err != nil {
		return nil, err
	}
	refresh := security.NewToken("chr_")
	rt := &domain.RefreshToken{ID: security.NewID(), SessionID: sess.ID,
		TokenHash: security.HashToken(refresh), CreatedAt: now, ExpiresAt: sess.ExpiresAt}
	// A confidential application's secret already ties its refresh tokens to
	// it, and it may change keys (RFC 9449 section 5).
	if app.Type == domain.AppPublic {
		rt.DPoPJKT = jkt
	}
	if err := s.store.CreateRefreshToken(ctx, rt); err != nil {
		return nil, err
	}
	return &Tokens{AccessToken: access, TokenType: tokenType, ExpiresIn: app.AccessTokenTTL,
		RefreshToken: refresh, RefreshExpiresIn: int64(sess.ExpiresAt.Sub(now).Seconds()), SessionID: sess.ID}, nil
}

// rolesOf is what the user may do now: the names of the roles assigned to them
// or to a group they are in, each once, and the permissions of those roles.
// A user's tokens, Chabi's own API, introspection, the profile and the MFA rule
// for administrators get their answer here.
func (s *Service) rolesOf(ctx context.Context, tenantID, userID string) (roles, perms []string, err error) {
	list, err := s.store.ListEffectiveUserRoles(ctx, tenantID, userID)
	if err != nil {
		return nil, nil, err
	}
	set := map[string]bool{}
	for _, r := range list {
		roles = append(roles, r.Role.Name)
		for _, p := range r.Role.Permissions {
			set[p] = true
		}
	}
	for p := range set {
		perms = append(perms, p)
	}
	sort.Strings(roles)
	sort.Strings(perms)
	return roles, perms, nil
}

// Refresh rotates a refresh token. Each token works once; presenting one a
// second time means it leaked, so the whole session is revoked.
func (s *Service) Refresh(ctx context.Context, app *domain.Application, refreshToken string, m Meta) (*Tokens, error) {
	if refreshToken == "" {
		return nil, domain.ErrInvalidRefreshToken
	}
	now := s.now()
	hash := security.HashToken(refreshToken)
	// What refuses a token that is still good does so before it is spent. A
	// token that is not reaches the checks after consuming, whatever the proof,
	// so that a used one still revokes its session. That is why the proof is
	// not looked at before the token is read.
	live, liveSess, err := s.liveRefreshToken(ctx, app, hash, now)
	if err != nil {
		return nil, err
	}
	var g *grants
	if live != nil {
		// A session that no longer meets the tenant's MFA rule keeps its
		// token, so that turning the rule off brings it back. The check after
		// consuming stays, for a rule changed in between.
		if errors.Is(s.checkSessionPolicy(ctx, liveSess), errPolicyUnmet) {
			return nil, domain.ErrInvalidRefreshToken
		}
		// A bound token without a proof of its key is refused, before anything
		// is said about its user.
		if err := s.checkIssuanceKey(app, m, live.DPoPJKT); err != nil {
			return nil, err
		}
		// So is one whose access token would be too long, or whose user, roles or
		// fields cannot be read: it works again once that is over, for example
		// when the user's roles are reduced. The size is not checked again after
		// consuming: the token is made from the grants checked here.
		if g, err = s.refreshGrants(ctx, app, liveSess, m); err != nil {
			return nil, err
		}
		// The proof is recorded last: only for a good token, so that a junk
		// one writes nothing, and a replayed proof spends none.
		if _, err := s.issuanceKey(ctx, app, m, live.DPoPJKT); err != nil {
			return nil, err
		}
	}
	t, reused, err := s.store.ConsumeRefreshToken(ctx, hash, now)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, domain.ErrInvalidRefreshToken
	}
	if err != nil {
		return nil, err
	}
	sess, err := s.store.GetSession(ctx, t.SessionID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, domain.ErrInvalidRefreshToken
	}
	if err != nil {
		return nil, err
	}
	if sess.ApplicationID != app.ID {
		return nil, domain.ErrInvalidRefreshToken
	}
	m.ActorType, m.ActorID = "user", sess.UserID
	if reused {
		if err := s.store.RevokeSession(ctx, sess.ID, now); err != nil {
			return nil, err
		}
		s.audit(ctx, sess.TenantID, "token.reuse_detected", m, sess.UserID, map[string]string{"session_id": sess.ID})
		return nil, domain.ErrRefreshTokenReused
	}
	if !now.Before(t.ExpiresAt) || !sess.Active(now) {
		return nil, domain.ErrInvalidRefreshToken
	}
	if err := s.checkSSOLink(ctx, sess); errors.Is(err, errSSOEnded) {
		return nil, domain.ErrInvalidRefreshToken
	} else if err != nil {
		return nil, err
	}
	if err := s.checkSessionPolicy(ctx, sess); errors.Is(err, errPolicyUnmet) {
		return nil, domain.ErrInvalidRefreshToken
	} else if err != nil {
		return nil, err
	}
	u, err := s.store.GetUser(ctx, sess.TenantID, sess.UserID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, domain.ErrInvalidRefreshToken
	}
	if err != nil {
		return nil, err
	}
	if u.Status != domain.StatusActive {
		_ = s.store.RevokeSession(ctx, sess.ID, now)
		return nil, domain.ErrAccountDisabled
	}
	sess.LastUsedAt, sess.ExpiresAt = now, now.Add(time.Duration(app.RefreshTokenTTL)*time.Second)
	if err := s.store.TouchSession(ctx, sess.ID, sess.LastUsedAt, sess.ExpiresAt); err != nil {
		return nil, err
	}
	s.touchSessionDevice(ctx, app, sess, m)
	tokens, err := s.issueTokens(ctx, app, u, sess, m, t.DPoPJKT, g)
	if err != nil {
		s.auditRefusal(ctx, app, u, m, err) // only when g is nil
		return nil, err
	}
	s.audit(ctx, sess.TenantID, "token.refreshed", m, sess.UserID,
		s.bindingMetadata(ctx, map[string]string{"session_id": sess.ID}, m, tokens))
	return tokens, nil
}

// liveRefreshToken returns the token and session when hash names an unused,
// unexpired refresh token of a live session of app, and nils when it does not.
// It only reads. A read error is returned: a token that could not be read may
// be bound to a key, and must not be spent without that check.
func (s *Service) liveRefreshToken(ctx context.Context, app *domain.Application, hash string, now time.Time) (*domain.RefreshToken, *domain.Session, error) {
	t, err := s.store.GetRefreshTokenByHash(ctx, hash)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil, nil
	}
	if err != nil || t.UsedAt != nil || !now.Before(t.ExpiresAt) {
		return nil, nil, err
	}
	sess, err := s.store.GetSession(ctx, t.SessionID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil, nil
	}
	if err != nil || sess.ApplicationID != app.ID || !sess.Active(now) {
		return nil, nil, err
	}
	return t, sess, nil
}

// refreshGrants refuses a refresh of the live session sess if its user's
// access token would be too long. It changes nothing, but audits that refusal.
// A failed read of the user, their roles or their fields is an error too, so
// that it does not cost the token; one of the shared sign-in is not. For
// anything else Refresh goes on exactly as it would without it. The grants are
// those it checked, or nil.
func (s *Service) refreshGrants(ctx context.Context, app *domain.Application, sess *domain.Session, m Meta) (*grants, error) {
	u, err := s.store.GetUser(ctx, sess.TenantID, sess.UserID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if u.Status != domain.StatusActive {
		return nil, nil
	}
	// A session whose shared sign-in has ended is unusable whatever its size:
	// Refresh answers that itself.
	if s.checkSSOLink(ctx, sess) != nil {
		return nil, nil
	}
	return s.checkTokenFits(ctx, app, u, sess.AuthMethods, nil, m)
}

// Logout revokes the session a refresh token belongs to. It always succeeds,
// so it cannot be used to probe which tokens exist.
func (s *Service) Logout(ctx context.Context, app *domain.Application, refreshToken string, m Meta) error {
	t, err := s.store.GetRefreshTokenByHash(ctx, security.HashToken(refreshToken))
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	sess, err := s.store.GetSession(ctx, t.SessionID)
	if errors.Is(err, domain.ErrNotFound) || (err == nil && sess.ApplicationID != app.ID) {
		return nil
	}
	if err != nil {
		return err
	}
	return s.revokeSession(ctx, sess, m, "user.logout")
}

// LogoutSession revokes the session behind the caller's access token.
func (s *Service) LogoutSession(ctx context.Context, p *Principal, m Meta) error {
	sess, err := s.store.GetSession(ctx, p.SessionID)
	if err != nil {
		return err
	}
	return s.revokeSession(ctx, sess, m, "user.logout")
}

func (s *Service) revokeSession(ctx context.Context, sess *domain.Session, m Meta, event string) error {
	if sess.RevokedAt != nil {
		return nil
	}
	if err := s.store.RevokeSession(ctx, sess.ID, s.now()); err != nil {
		return err
	}
	if m.ActorType == "" {
		m.ActorType, m.ActorID = "user", sess.UserID
	}
	s.audit(ctx, sess.TenantID, event, m, sess.UserID, map[string]string{"session_id": sess.ID})
	return nil
}

func (s *Service) verifyJWT(token string) (*jwt.Claims, error) {
	c, err := jwt.Verify(token, s.keys.PublicKey, jwt.Validation{Issuer: s.opt.Issuer, Now: s.opt.Clock})
	if err != nil {
		return nil, err
	}
	if c.IsIDToken() {
		return nil, errors.New("an ID token is not an access token")
	}
	return c, nil
}

// liveUser checks everything a signature cannot: that the session, user and
// tenant behind the claims are all still in good standing. It returns the
// user and the session as stored.
func (s *Service) liveUser(ctx context.Context, c *jwt.Claims) (*domain.User, *domain.Session, bool, error) {
	if c.SessionID == "" || c.TenantID == "" {
		return nil, nil, false, nil
	}
	sess, err := s.store.GetSession(ctx, c.SessionID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, false, err
	}
	if !sess.Active(s.now()) || sess.UserID != c.Subject || sess.TenantID != c.TenantID {
		return nil, nil, false, nil
	}
	if err := s.checkSSOLink(ctx, sess); errors.Is(err, errSSOEnded) {
		return nil, nil, false, nil
	} else if err != nil {
		return nil, nil, false, err
	}
	if err := s.checkSessionPolicy(ctx, sess); errors.Is(err, errPolicyUnmet) {
		return nil, nil, false, nil
	} else if err != nil {
		return nil, nil, false, err
	}
	u, err := s.store.GetUser(ctx, c.TenantID, c.Subject)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, false, err
	}
	if u.Status != domain.StatusActive {
		return nil, nil, false, nil
	}
	ok, err := tenantActive(ctx, s.store, c.TenantID)
	return u, sess, ok, err
}

// AuthenticateRequest resolves an access token into a Principal for Chabi's own
// API. Roles and permissions are read from the store, not the token, so
// revoking a session or a role takes effect immediately here. m carries the
// request's DPoP proof: a token bound to a key works only with it.
func (s *Service) AuthenticateRequest(ctx context.Context, accessToken string, m Meta) (*Principal, error) {
	c, err := s.verifyJWT(accessToken)
	if err != nil {
		return nil, domain.ErrInvalidToken
	}
	u, _, ok, err := s.liveUser(ctx, c)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, domain.ErrInvalidToken
	}
	roles, perms, err := s.rolesOf(ctx, u.TenantID, u.ID)
	if err != nil {
		return nil, err
	}
	// Last, so that a proof is spent only on a call that is accepted.
	if err := s.checkBinding(ctx, c, accessToken, m); err != nil {
		return nil, err
	}
	return &Principal{UserID: u.ID, TenantID: u.TenantID, SessionID: c.SessionID, ClientID: c.ClientID, Roles: roles, Permissions: perms}, nil
}

// Authenticate is AuthenticateRequest without a request: it refuses every
// token that is bound to a key.
func (s *Service) Authenticate(ctx context.Context, accessToken string) (*Principal, error) {
	return s.AuthenticateRequest(ctx, accessToken, Meta{})
}

// Introspect reports the live state of an access token to a confidential
// application of the same tenant. Any failure yields {"active": false}.
func (s *Service) Introspect(ctx context.Context, app *domain.Application, token string) (*Introspection, error) {
	inactive := &Introspection{Active: false}
	c, err := s.verifyJWT(token)
	if err != nil || c.TenantID != app.TenantID {
		return inactive, nil
	}
	out := &Introspection{Active: true, Subject: c.Subject, TenantID: c.TenantID, ClientID: c.ClientID,
		SessionID: c.SessionID, Issuer: c.Issuer, ExpiresAt: c.ExpiresAt, IssuedAt: c.IssuedAt,
		Audience: []string(c.Audience), NotBefore: c.NotBefore, TokenID: c.ID}
	out.Confirmation, out.TokenType = binding(boundKey(c))
	if c.SessionID == "" {
		// Client-credentials token: valid while its application and tenant are.
		owner, err := s.store.GetApplicationByClientID(ctx, c.ClientID)
		if errors.Is(err, domain.ErrNotFound) {
			return inactive, nil
		}
		if err != nil {
			return nil, err
		}
		if owner.Status != domain.StatusActive || owner.TenantID != app.TenantID || c.Subject != owner.ClientID {
			return inactive, nil
		}
		// The application asking may have been identified from a cached copy of
		// its tenant, so the status is read from the store here.
		if ok, err := tenantActive(ctx, s.store, owner.TenantID); err != nil {
			return nil, err
		} else if !ok {
			return inactive, nil
		}
		// The token says what it was given; what it may do now is only the
		// part of that which the application still holds.
		roles, perms, err := s.machineAuthority(ctx, owner.TenantID, owner.ID)
		if err != nil {
			return nil, err
		}
		out.Roles, out.Permissions = intersect(c.Roles, roles), intersect(c.Permissions, perms)
		out.Scope = strings.Join(out.Permissions, " ")
		return out, nil
	}
	u, sess, ok, err := s.liveUser(ctx, c)
	if err != nil {
		return nil, err
	}
	if !ok {
		return inactive, nil
	}
	out.Email = u.Email
	out.AMR, out.AuthTime = amrOf(sess.AuthMethods), authTimeOf(sess).Unix()
	if out.Roles, out.Permissions, err = s.rolesOf(ctx, u.TenantID, u.ID); err != nil {
		return nil, err
	}
	return out, nil
}

// ClientCredentials is ClientCredentialsGrant with no scope parameter, for a
// caller that has no use for the granted scope.
func (s *Service) ClientCredentials(ctx context.Context, app *domain.Application, m Meta) (*Tokens, error) {
	tok, _, err := s.ClientCredentialsGrant(ctx, app, "", m)
	return tok, err
}

// ---- email verification & password recovery ----

func link(template, token string) string {
	if template == "" {
		return ""
	}
	return strings.ReplaceAll(template, "{token}", token)
}

func (s *Service) newVerificationToken(ctx context.Context, u *domain.User, purpose, prefix string, ttl time.Duration) (string, error) {
	now := s.now()
	token := security.NewToken(prefix)
	err := s.store.CreateVerificationToken(ctx, &domain.VerificationToken{ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID,
		Purpose: purpose, TokenHash: security.HashToken(token), CreatedAt: now, ExpiresAt: now.Add(ttl)})
	return token, err
}

func (s *Service) sendVerification(ctx context.Context, u *domain.User) {
	token, err := s.newVerificationToken(ctx, u, domain.PurposeEmailVerification, "chv_", s.opt.EmailTokenTTL)
	if err != nil {
		s.log.Error("verification token not created", "user_id", u.ID, "error", err)
		return
	}
	body := "Confirm your email address with this verification token:\n\n" + token + "\n"
	if l := link(s.opt.EmailVerificationURL, token); l != "" {
		body = "Confirm your email address by opening this link:\n\n" + l + "\n"
	}
	s.deliver(ctx, mailer.Message{To: u.Email, Subject: "Verify your email address", Body: body})
}

// RequestEmailVerification re-sends the verification email. It reports
// success whether or not the address has an account.
func (s *Service) RequestEmailVerification(ctx context.Context, app *domain.Application, rawEmail string) error {
	email, err := normalizeEmail(rawEmail)
	if err != nil {
		return err
	}
	u, err := s.store.GetUserByEmail(ctx, app.TenantID, email)
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !u.EmailVerified && u.Status == domain.StatusActive {
		s.sendVerification(ctx, u)
	}
	return nil
}

// ConfirmEmail marks the address verified. The token is single use.
func (s *Service) ConfirmEmail(ctx context.Context, token string, m Meta) error {
	t, err := s.store.ConsumeVerificationToken(ctx, security.HashToken(token), domain.PurposeEmailVerification, s.now())
	if errors.Is(err, domain.ErrNotFound) {
		return domain.ErrInvalidVerification
	}
	if err != nil {
		return err
	}
	var u *domain.User
	err = writeCAS(false, func() (err error) {
		if u, err = s.store.GetUser(ctx, t.TenantID, t.UserID); err != nil {
			return domain.ErrInvalidVerification
		}
		read := u.UpdatedAt
		u.EmailVerified, u.UpdatedAt = true, s.touch(read)
		return s.store.UpdateUser(ctx, u, read)
	})
	if err != nil {
		return err
	}
	m.ActorType, m.ActorID = "user", u.ID
	s.audit(ctx, u.TenantID, "user.email.verified", m, u.ID, nil)
	return nil
}

// ForgotPassword emails a reset token. It reports success whether or not the
// address has an account.
func (s *Service) ForgotPassword(ctx context.Context, app *domain.Application, rawEmail string, m Meta) error {
	email, err := normalizeEmail(rawEmail)
	if err != nil {
		return err
	}
	u, err := s.store.GetUserByEmail(ctx, app.TenantID, email)
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if u.Status != domain.StatusActive {
		return nil
	}
	token, err := s.newVerificationToken(ctx, u, domain.PurposePasswordReset, "chp_", s.opt.ResetTokenTTL)
	if err != nil {
		return err
	}
	body := "Reset your password with this token:\n\n" + token + "\n"
	if l := link(s.opt.PasswordResetURL, token); l != "" {
		body = "Reset your password by opening this link:\n\n" + l + "\n"
	}
	keys, err := s.store.ListPasskeys(ctx, u.TenantID, u.ID)
	if err != nil {
		return err
	}
	// The wording reflects the passkeys the user has when the email is sent.
	if len(keys) > 0 {
		body += "\nResetting your password removes every passkey on your account. You can add new ones after you sign in.\n"
	}
	ids, err := s.store.ListExternalIdentities(ctx, u.TenantID, u.ID)
	if err != nil {
		return err
	}
	if len(ids) > 0 {
		body += "\nResetting your password unlinks the accounts you sign in with at other providers. " +
			"You can link them again after you sign in.\n"
	}
	body += "\nIf you did not ask for this, you can ignore this email.\n"
	s.deliver(ctx, mailer.Message{To: u.Email, Subject: "Reset your password", Body: body})
	m.ActorType, m.ActorID = "user", u.ID
	s.audit(ctx, u.TenantID, "user.password.reset_requested", m, u.ID, nil)
	return nil
}

// removeForReset removes what must not outlive a password reset: every passkey
// and every linked provider account.
func (s *Service) removeForReset(ctx context.Context, u *domain.User, m Meta) error {
	if err := s.removeAllPasskeys(ctx, u, "password_reset", m); err != nil {
		return err
	}
	return s.removeAllLinks(ctx, u, "password_reset", m)
}

// ResetPassword sets a new password from a reset token and signs the user out everywhere.
func (s *Service) ResetPassword(ctx context.Context, token, newPassword string, m Meta) error {
	// Validate before consuming so a rejected password does not burn the
	// token. The token names the tenant whose minimum applies.
	now := s.now()
	hash := security.HashToken(token)
	pending, err := s.store.GetVerificationToken(ctx, hash, domain.PurposePasswordReset, now)
	if errors.Is(err, domain.ErrNotFound) {
		return domain.ErrInvalidVerification
	}
	if err != nil {
		return err
	}
	p, err := s.tenantPolicy(ctx, pending.TenantID)
	if err != nil {
		return err
	}
	if err := s.validatePassword(newPassword, "", p.PasswordMinLength); err != nil {
		return err
	}
	t, err := s.store.ConsumeVerificationToken(ctx, hash, domain.PurposePasswordReset, now)
	if errors.Is(err, domain.ErrNotFound) {
		return domain.ErrInvalidVerification
	}
	if err != nil {
		return err
	}
	u, err := s.store.GetUser(ctx, t.TenantID, t.UserID)
	if err != nil {
		return domain.ErrInvalidVerification
	}
	m.ActorType, m.ActorID = "user", u.ID
	// A reset is how a user takes an account back, so no passkey and
	// no linked provider account outlives it. This comes first and fails closed:
	// if they cannot be removed the password stays as it was and the user asks
	// for a new reset. They have no backstop like the security stamp, so they
	// must not be left live next to a new password.
	if err := s.removeForReset(ctx, u, m); err != nil {
		return err
	}
	// setPassword reads the tenant's policy a second time. That is on
	// purpose: the read above checked the password before the token was
	// spent; this one checks it, with the user's email, as the password is
	// written, against the policy as it is now.
	if err := s.setPassword(ctx, u, newPassword, true); err != nil {
		return err
	}
	// Shared sign-ins end before the sessions, so that none opens a new one
	// after. If that fails, the security stamp still refuses them.
	ssoErr := s.endUserSSO(ctx, u.TenantID, u.ID, "password_reset", m)
	if _, err := s.store.RevokeUserSessions(ctx, u.TenantID, u.ID, "", now); err != nil {
		return err
	}
	// A second sweep, after the sessions end: a passkey or link added from a
	// session that was open during the reset is gone too. (One already
	// in flight can still finish after this; that is a known limit.)
	if err := s.removeForReset(ctx, u, m); err != nil {
		return err
	}
	if err := s.store.ClearLoginFailures(ctx, u.TenantID, u.ID, nil); err != nil {
		return err
	}
	s.audit(ctx, u.TenantID, "user.password.reset", m, u.ID, nil)
	s.forgetDevices(ctx, u.TenantID, u.ID, "password_reset", m)
	return ssoErr
}

func (s *Service) setPassword(ctx context.Context, u *domain.User, password string, markVerified bool) error {
	p, err := s.tenantPolicy(ctx, u.TenantID)
	if err != nil {
		return err
	}
	if err := s.validatePassword(password, u.Email, p.PasswordMinLength); err != nil {
		return err
	}
	hash, err := s.hasher.Hash(password)
	if err != nil {
		return err
	}
	return s.passwordCAS(ctx, u, func(u *domain.User, read time.Time) error {
		if err := s.validatePassword(password, u.Email, p.PasswordMinLength); err != nil {
			return err
		}
		u.PasswordHash, u.UpdatedAt = hash, s.touch(read)
		if markVerified {
			// Completing a reset proves control of the mailbox.
			u.EmailVerified = true
		}
		return s.store.UpdateUser(ctx, u, read)
	})
}

// ChangePassword changes the caller's password, ends their shared sign-ins and
// revokes their other sessions. The caller's session is kept (see keepSession).
// Wrong passwords count towards the same lock as at sign-in, so a stolen access
// token cannot be used to keep guessing.
func (s *Service) ChangePassword(ctx context.Context, p *Principal, current, next string, m Meta) error {
	u, err := s.confirmPassword(ctx, p, current, m)
	if errors.Is(err, domain.ErrInvalidCredentials) {
		return domain.E(domain.KindUnauthenticated, "invalid_credentials", "current password is incorrect")
	}
	if err != nil {
		return err
	}
	if err := s.setPassword(ctx, u, next, false); err != nil {
		return err
	}
	keep, keepErr := s.keepSession(ctx, p, m)
	ssoErr := s.endUserSSO(ctx, u.TenantID, u.ID, "password_changed", m)
	if _, err := s.store.RevokeUserSessions(ctx, u.TenantID, u.ID, keptID(p, keep), s.now()); err != nil {
		return err
	}
	s.audit(ctx, u.TenantID, "user.password.changed", m, u.ID, nil)
	s.forgetDevices(ctx, u.TenantID, u.ID, "password_changed", m)
	return firstError(keepErr, ssoErr)
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// hasNoPassword reports a user with no password to check: one whose password
// is an OPAQUE record (domain.OPAQUEHashPrefix) or who never set one, as after
// signing up with a social provider.
func hasNoPassword(u *domain.User) bool {
	return u.PasswordHash == "" || strings.HasPrefix(u.PasswordHash, domain.OPAQUEHashPrefix)
}
