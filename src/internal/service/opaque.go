package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/security"
)

// OPAQUE sign-in (RFC 9807): the client proves it knows the password without
// sending it. It takes two requests. OPAQUELoginStart answers the client's
// ke1 with ke2 and stores, sealed, the client MAC that the proof must match;
// OPAQUELoginFinish checks the client's ke3 against it.
//
// The credential identifier is tenant_id:user_id, for every registration and
// sign-in, so an email change keeps the record, and the OPRF key, which ke2
// shows the effect of, stays the same through every registration of the
// user. Each registration still gets a new random record ID: a record counts
// only while the user's password hash is its marker (OPAQUERecord.PasswordHash),
// and setting a password any other way retires it. An email without a record
// that counts gets a fake answer that looks like a real one and can never
// succeed: for an existing user, the fake for tenant_id:user_id, the
// credential ID a record of theirs has; for an unknown email, the fake for
// tenant_id:email.
//
// ke2 alone tells the client whether its password guess was right, so every
// start is a guess: it is what counts towards the lock, for every account,
// with a record or not, and a locked account gets no ke2. The finish only
// checks the proof; whatever is wrong with it costs the same for every user.
//
// Registering takes two requests too. The start picks a new record ID and
// answers the client's registration request for the credential ID
// tenant_id:user_id; the finish stores the record the client uploads.
// Nothing is stored between them: the registration_id is sealed and names its
// kind (sign-up, switch, reset or invitation) and its owner (the application,
// the user, or the reset or invitation token). Each registration_id can give
// its record ID to one user only: a switch's is its user's, a reset's is its
// token's, and a sign-up's and an invitation's name the ID of the user they
// create, which no other user can have. A new record ID gives the user a new
// password hash marker, which ends whatever the old one allowed (an mfa_token,
// a sign-in in progress). A switch finishes only while the user's password
// hash is still the one at its start, and the token of a reset or an invitation
// works once, so replaying any of them, even after a later registration, cannot
// bring an old marker back. A sign-up's registration_id works once too, and its
// use is stored (spendRegistration): the user it created would not show it, since
// for a taken email there is none.
//
// None of ke1, ke2, ke3, records, login IDs, registration IDs or sealed state
// may be logged or audited.

const (
	// OPAQUELoginTTL is how long a client has between the two sign-in requests.
	OPAQUELoginTTL = 2 * time.Minute
	// OPAQUERegistrationTTL is how long a client has between the two
	// registration requests.
	OPAQUERegistrationTTL = 5 * time.Minute
	// RecentSignIn is how recently a user without a password must have signed
	// in to do what would otherwise ask for the password.
	RecentSignIn = 5 * time.Minute

	sealOPAQUELogin        = "opaque-login"
	sealOPAQUERegistration = "opaque-registration"
	macRegistrationHash    = "opaque-registration-password"
	usedOPAQUERegistration = "opaque-registration-used"
)

var (
	errBadKE1 = domain.E(domain.KindInvalid, "invalid_input", "ke1 is not a valid OPAQUE message")

	errBadRegistrationRequest = domain.E(domain.KindInvalid, "invalid_input", "request is not a valid OPAQUE registration request")
	errBadRegistrationUpload  = domain.E(domain.KindInvalid, "invalid_input", "upload is not a valid OPAQUE registration record")
	errBadRegistrationID      = domain.E(domain.KindInvalid, "invalid_input", "registration_id is invalid or expired; start again")
)

// OPAQUEEnabled reports whether OPAQUE sign-in is on (CHABI_OPAQUE_KEY is
// set). While it is off, every OPAQUE method returns ErrNotFound.
func (s *Service) OPAQUEEnabled() bool { return s.opaque != nil }

// OPAQUEStart is the answer to the first sign-in request.
type OPAQUEStart struct {
	// LoginID names this sign-in in the second request. Only its hash is stored.
	LoginID   string
	KE2       []byte
	ExpiresIn int
}

// OPAQUELoginStart is the first step of an OPAQUE sign-in.
func (s *Service) OPAQUELoginStart(ctx context.Context, app *domain.Application, rawEmail string, ke1 []byte, m Meta) (*OPAQUEStart, error) {
	if s.opaque == nil {
		return nil, domain.ErrNotFound
	}
	now := s.now()
	// User IDs are UUIDs, without '@' or ':', and emails have an '@' and
	// cannot contain ':' unquoted, so the three kinds of credential ID (user,
	// email, raw input) never meet.
	fakeID := app.TenantID + ":raw:" + rawEmail
	var u *domain.User
	if email, err := normalizeEmail(rawEmail); err == nil {
		fakeID = app.TenantID + ":" + email
		u, err = s.store.GetUserByEmail(ctx, app.TenantID, email)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return nil, err
		}
	}
	// An unknown email still looks up a record (of no user), so every email
	// costs the same store calls, except the count of attempts, which an
	// unknown email does not have (as at password sign-in). Timing is
	// equalised at the level of store calls only: the fake answer takes
	// slightly more CPU than a real one.
	userID := ""
	if u != nil {
		userID = u.ID
		// The fake OPRF key is the one the user's record will have.
		fakeID = credentialID(app.TenantID, u.ID)
	}
	rec, err := s.store.GetOPAQUERecord(ctx, app.TenantID, userID)
	if errors.Is(err, domain.ErrNotFound) || (err == nil && (u == nil || u.PasswordHash != rec.PasswordHash())) {
		rec, err = nil, nil // no record, or one retired by a password set another way
	}
	if err != nil {
		return nil, err
	}
	if u != nil {
		m.ActorType, m.ActorID = "user", u.ID
		if err := s.checkLock(ctx, u, app.ClientID, m); err != nil {
			return nil, err
		}
	}

	l := &domain.OPAQUELogin{TenantID: app.TenantID, UserID: userID, ApplicationID: app.ID, ExpiresAt: now.Add(OPAQUELoginTTL)}
	var ke2, mac []byte
	if rec != nil {
		ke2, mac, err = s.opaque.StartLogin([]byte(credentialID(app.TenantID, u.ID)), rec.Record, ke1)
		l.RecordID = rec.ID
	} else {
		ke2, mac, err = s.opaque.StartFakeLogin([]byte(fakeID), ke1)
	}
	if errors.Is(err, pake.ErrBadMessage) {
		return nil, errBadKE1
	}
	if err != nil {
		// Not the client's fault: ke1 was accepted, so the stored record or
		// the server's key is at fault.
		return nil, fmt.Errorf("opaque: sign-in cannot start: %w", err)
	}
	// ke2 lets the client test one password, so this counts as an attempt
	// now. A right proof at the finish clears the count. The attempt that
	// reaches the limit can still finish: the lock stops the next start.
	if u != nil {
		if err := s.countAttempt(ctx, u, m, nil); err != nil {
			return nil, err
		}
	}

	loginID := security.NewToken("chl_")
	l.ID = security.HashToken(loginID)
	l.State = s.opaqueVault.Seal(sealOPAQUELogin, l.ID, mac)
	if err := s.store.CreateOPAQUELogin(ctx, l); err != nil {
		return nil, err
	}
	return &OPAQUEStart{LoginID: loginID, KE2: ke2, ExpiresIn: int(OPAQUELoginTTL.Seconds())}, nil
}

// OPAQUELoginFinish is the second step of an OPAQUE sign-in. For a user with
// MFA, it returns ErrMFARequired, and LoginMFA finishes the sign-in.
func (s *Service) OPAQUELoginFinish(ctx context.Context, app *domain.Application, loginID string, ke3 []byte, m Meta) (*Tokens, *UserView, error) {
	if s.opaque == nil {
		return nil, nil, domain.ErrNotFound
	}
	// Before anything of this step is spent.
	if err := s.checkIssuance(app, m); err != nil {
		return nil, nil, err
	}
	m.answersUser = true
	u, m, err := s.verifyOPAQUE(ctx, app, loginID, ke3, m)
	if err != nil {
		return nil, nil, err
	}
	return s.signIn(ctx, app, u, m)
}

// AuthorizeWithOPAQUE is AuthorizeWithPassword with the second step of an
// OPAQUE sign-in, started for the same application, in place of the password.
func (s *Service) AuthorizeWithOPAQUE(ctx context.Context, req AuthorizeRequest, loginID string, ke3 []byte, origin string, m Meta) (*Authorization, error) {
	if s.opaque == nil {
		return nil, domain.ErrNotFound
	}
	return s.authorize(ctx, req, origin, func(app *domain.Application) (*domain.User, Meta, error) {
		return s.verifyOPAQUE(ctx, app, loginID, ke3, m)
	})
}

// verifyOPAQUE checks the proof of a sign-in in progress, then applies the
// same rules as verifyCredentials through afterFirstFactor. The attempt was
// counted, and the lock checked, at the start. Whatever is wrong with the
// sign-in itself (unknown, used, expired, another application's, a fake one,
// a wrong or malformed proof), the answer is ErrInvalidCredentials, and a
// wrong proof costs the same whether the user has a record or not.
func (s *Service) verifyOPAQUE(ctx context.Context, app *domain.Application, loginID string, ke3 []byte, m Meta) (*domain.User, Meta, error) {
	l, err := s.store.ConsumeOPAQUELogin(ctx, security.HashToken(loginID), s.now())
	if errors.Is(err, domain.ErrNotFound) {
		return nil, m, domain.ErrInvalidCredentials
	}
	if err != nil {
		return nil, m, err
	}
	if l.ApplicationID != app.ID || l.TenantID != app.TenantID {
		return nil, m, domain.ErrInvalidCredentials
	}
	mac, err := s.opaqueVault.Open(sealOPAQUELogin, l.ID, l.State)
	if err != nil {
		return nil, m, errors.New("opaque: the sign-in state cannot be decrypted; check that every instance has the same CHABI_OPAQUE_KEY")
	}
	proofErr := s.opaque.FinishLogin(ke3, mac)
	if proofErr != nil && !errors.Is(proofErr, pake.ErrAuthentication) && !errors.Is(proofErr, pake.ErrBadMessage) {
		return nil, m, fmt.Errorf("opaque: sign-in cannot finish: %w", proofErr)
	}
	if l.UserID != "" {
		m.ActorType, m.ActorID = "user", l.UserID
	}
	// A malformed proof is a wrong one. No proof for a fake record is right.
	if proofErr != nil || l.RecordID == "" {
		reason := "bad_password"
		if l.UserID == "" {
			reason = "unknown_user" // as at password sign-in
		}
		s.audit(ctx, app.TenantID, "user.login.failed", m, l.UserID, map[string]string{"reason": reason, "client_id": app.ClientID})
		return nil, m, domain.ErrInvalidCredentials
	}

	u, err := s.store.GetUser(ctx, l.TenantID, l.UserID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, m, domain.ErrInvalidCredentials
	}
	if err != nil {
		return nil, m, err
	}
	// The record the proof was made for must still be the user's password: a
	// new registration or a password set another way since the start retires it.
	if u.PasswordHash != domain.OPAQUEHashPrefix+l.RecordID {
		s.audit(ctx, u.TenantID, "user.login.failed", m, u.ID, map[string]string{"reason": "password_changed", "client_id": app.ClientID})
		return nil, m, domain.ErrInvalidCredentials
	}
	// The start counted an attempt, which the right proof undoes here: the
	// checks that follow may refuse the sign-in (a disabled user, an email
	// not verified yet) before afterFirstFactor would clear the count, and
	// right proofs must never lock a user.
	if err := s.store.ClearLoginFailures(ctx, u.TenantID, u.ID, nil); err != nil {
		return nil, m, err
	}
	return s.afterFirstFactor(ctx, app, u, m, opaqueFactor)
}

// recentSignIn requires that the caller's session was signed in to, with a
// password, an OPAQUE proof, a passkey or a shared sign-in, within
// RecentSignIn. A caller without a session (a client-credentials token) has
// not signed in: no session has the empty ID.
func (s *Service) recentSignIn(ctx context.Context, p *Principal) error {
	sess, err := s.store.GetSession(ctx, p.SessionID)
	if errors.Is(err, domain.ErrNotFound) {
		return domain.ErrRecentSignInRequired
	}
	if err != nil {
		return err
	}
	now := s.now()
	if sess.UserID != p.UserID || sess.TenantID != p.TenantID || !sess.Active(now) ||
		!now.Before(sess.AuthTime.Add(RecentSignIn)) {
		return domain.ErrRecentSignInRequired
	}
	return nil
}

// ---- registration ----

// OPAQUERegistration is the answer to the first registration request.
type OPAQUERegistration struct {
	// RegistrationID names this registration in the second request. It is
	// sealed, not stored.
	RegistrationID string
	Response       []byte
	ExpiresIn      int
}

// The kinds of registration. A registration_id is finished only by the
// method of its kind.
const (
	registerSignUp = "signup"
	registerSwitch = "switch"
	registerReset  = "reset"
	registerInvite = "invite"
)

// credentialID is the OPAQUE credential identifier of a user's record:
// tenant_id:user_id. It does not change when the user registers again.
func credentialID(tenantID, userID string) string { return tenantID + ":" + userID }

// resetOwner is the owner of a reset's registration_id: the reset token it
// was started with, which only the finish uses up. A registration_id started
// with one token cannot be finished with another, so one registration cannot
// give the same record ID to two users.
func resetOwner(token string) string { return "reset:" + security.HashToken(token) }

// opaqueRegistration is the content of a registration_id.
type opaqueRegistration struct {
	Kind     string `json:"k"`
	TenantID string `json:"t"`
	RecordID string `json:"r"`
	UserID   string `json:"u"` // the user the record is for: the new user's at sign-up
	// Password is a MAC of the user's password hash at the start (switch):
	// the finish requires it unchanged.
	Password string `json:"p,omitempty"`
	Email    string `json:"e,omitempty"` // sign-up
	Name     string `json:"n,omitempty"` // sign-up
	// InvitedName is the name sent with an invitation; nil keeps the invitation's.
	InvitedName *string `json:"i,omitempty"`
	AppID       string  `json:"a,omitempty"` // sign-up and reset
	// Fields are the values sent at sign-up or with an invitation, by the ID of
	// the field, and Cleared the IDs of those cleared with an invitation.
	Fields  map[string]json.RawMessage `json:"f,omitempty"`
	Cleared []string                   `json:"c,omitempty"`
	Expires int64                      `json:"x"` // Unix milliseconds
}

// startRegistration gives reg a new record ID and answers the client's
// request for the credential ID tenant_id:user_id, the one sign-in uses.
func (s *Service) startRegistration(reg opaqueRegistration, owner string, request []byte) (*OPAQUERegistration, error) {
	if reg.TenantID == "" || reg.UserID == "" {
		return nil, errors.New("opaque: a registration needs a tenant and a user")
	}
	reg.RecordID = security.NewID()
	reg.Expires = s.now().Add(OPAQUERegistrationTTL).UnixMilli()
	resp, err := s.opaque.RegistrationResponse([]byte(credentialID(reg.TenantID, reg.UserID)), request)
	if errors.Is(err, pake.ErrBadMessage) {
		return nil, errBadRegistrationRequest
	}
	if err != nil {
		return nil, fmt.Errorf("opaque: registration cannot start: %w", err)
	}
	// Unescaped, so that the values are sealed as they will be stored.
	raw, err := exactJSON(reg)
	if err != nil {
		return nil, err
	}
	return &OPAQUERegistration{RegistrationID: s.opaqueVault.Seal(sealOPAQUERegistration, owner, raw),
		Response: resp, ExpiresIn: int(OPAQUERegistrationTTL.Seconds())}, nil
}

// finishRegistration opens a registration_id of this kind sealed for owner,
// and checks the client's upload. It returns the record to store, with no
// user yet. Whatever is wrong with either is invalid_input.
func (s *Service) finishRegistration(kind, owner, registrationID string, upload []byte) (*opaqueRegistration, *domain.OPAQUERecord, error) {
	raw, err := s.opaqueVault.Open(sealOPAQUERegistration, owner, registrationID)
	if err != nil {
		return nil, nil, errBadRegistrationID
	}
	var reg opaqueRegistration
	if err := json.Unmarshal(raw, &reg); err != nil {
		return nil, nil, errBadRegistrationID
	}
	now := s.now()
	if reg.Kind != kind || reg.TenantID == "" || reg.UserID == "" || reg.RecordID == "" || now.UnixMilli() >= reg.Expires {
		return nil, nil, errBadRegistrationID
	}
	record, err := s.opaque.CheckRecord(upload)
	if errors.Is(err, pake.ErrBadMessage) {
		return nil, nil, errBadRegistrationUpload
	}
	if err != nil {
		return nil, nil, fmt.Errorf("opaque: registration cannot finish: %w", err)
	}
	return &reg, &domain.OPAQUERecord{ID: reg.RecordID, TenantID: reg.TenantID, UserID: reg.UserID,
		Suite: pake.Suite, Record: record, CreatedAt: now}, nil
}

// OPAQUESignUpInput is what a new user sends besides the OPAQUE messages.
type OPAQUESignUpInput struct {
	Email string
	Name  string
	// Fields are the values of the tenant's fields, as JSON by name.
	Fields map[string]json.RawMessage
}

// OPAQUESignUpStart is the first step of signing up with OPAQUE. The email,
// name and fields are checked here, as Register checks them; whether the email
// is taken is found at the finish. The password never reaches the server, so
// its policy is the application's to apply. If the tenant has closed
// sign-up, this step and the finish are refused with ErrSignUpClosed, so a
// sign-up started before that cannot end after it.
func (s *Service) OPAQUESignUpStart(ctx context.Context, app *domain.Application, in OPAQUESignUpInput, request []byte, m Meta) (*OPAQUERegistration, error) {
	if s.opaque == nil {
		return nil, domain.ErrNotFound
	}
	if err := s.checkSignUpOpen(ctx, app.TenantID); err != nil {
		return nil, err
	}
	email, name, err := checkEmailAndName(in.Email, in.Name)
	if err != nil {
		return nil, err
	}
	_, values, err := s.checkFields(ctx, app.TenantID, in.Fields, editorUser, true)
	if err != nil {
		return nil, err
	}
	return s.startRegistration(opaqueRegistration{Kind: registerSignUp, TenantID: app.TenantID, AppID: app.ID,
		UserID: security.NewID(), Email: email, Name: name, Fields: values}, app.ID, request)
}

// OPAQUESignUpFinish creates the user, started for the same application,
// with the uploaded record as their password. A taken email gets the answer
// Register gives. A value is dropped if its field was deleted since the start,
// or is now for administrators only. The registration_id works once, whatever
// the email: every finish after the first is refused with invalid_input (or,
// once the tenant has closed sign-up, ErrSignUpClosed), also after the user
// changed their email or was deleted. If the first one fails for an internal
// reason, the caller starts again.
//
// When email verification is required, a new email and a taken one get the
// same answer (see Register), so nothing in it, and nothing in what a second
// finish answers, may depend on which it was.
func (s *Service) OPAQUESignUpFinish(ctx context.Context, app *domain.Application, registrationID string, upload []byte, m Meta) (*UserView, error) {
	if s.opaque == nil {
		return nil, domain.ErrNotFound
	}
	if err := s.checkSignUpOpen(ctx, app.TenantID); err != nil {
		return nil, err
	}
	reg, rec, err := s.finishRegistration(registerSignUp, app.ID, registrationID, upload)
	if err != nil {
		return nil, err
	}
	if reg.TenantID != app.TenantID || reg.UserID == "" {
		return nil, errBadRegistrationID
	}
	// Read before the registration is used up, so that a read that fails costs
	// nothing. No field is refused here: the start checked them, and a value
	// that the user may not set any more is dropped.
	n := &newUser{email: reg.Email, name: reg.Name, hash: rec.PasswordHash(), fields: &fieldSet{}}
	if len(reg.Fields) > 0 {
		if n.fields, err = s.declaredFields(ctx, app.TenantID); err != nil {
			return nil, err
		}
		n.values = n.fields.userEditable(reg.Fields)
	}
	// Before the email is looked up: a taken one creates no user whose ID
	// could show that the registration_id was used.
	if err := s.spendRegistration(ctx, reg); err != nil {
		return nil, err
	}
	// One reading of the clock for both answers, before the email is looked up.
	u := s.newUser(reg.UserID, app.TenantID, n)
	err = s.insertUser(ctx, u)
	if errors.Is(err, domain.ErrEmailTaken) && s.opt.RequireEmailVerification {
		return s.registerTaken(ctx, app, u, n, m)
	}
	if err != nil {
		return nil, err
	}
	rec.UserID = u.ID
	if err := s.storeOPAQUERecord(ctx, u, rec); err != nil {
		// A user whose password hash names a record that was never stored
		// could never sign in, and would hold the email: deleted, also when
		// the user kept changing and the retries ran out (errKeptChanging),
		// since sign-up's own hash is still on it. Only a user whose
		// password another request has set meanwhile (errPasswordChanged)
		// can sign in with that password, so it is kept.
		if err == errPasswordChanged {
			return nil, err
		}
		if derr := s.store.DeleteUser(context.WithoutCancel(ctx), u.TenantID, u.ID); derr != nil {
			s.log.Error("user without an OPAQUE record not deleted", "user_id", u.ID, "error", derr)
		}
		return nil, err
	}
	s.registered(ctx, app, u, n, m)
	// Storing the record moved the user's updated_at on, which the
	// compare-and-swap needs. The answer does not say so: the placeholder for
	// a taken email has no such second write, and a later updated_at would
	// tell the caller that the email was new. A made-up delay in the
	// placeholder would not do, because the real one varies.
	answer := *u
	answer.UpdatedAt = answer.CreatedAt
	return userViewFrom(&answer, n.fields.declared)
}

// spendRegistration uses up the registration_id of a sign-up. Of several
// calls with one registration_id exactly one succeeds; the others get
// errBadRegistrationID.
//
// The use is kept with the used DPoP proofs, until the registration has
// expired. Its ID is a hash of the record ID, which is new for every start,
// and not of the registration_id, which can be spelt in more than one way
// (base64 decoders skip line breaks). A proof's ID is a hash of a key
// thumbprint of 43 characters, a line break and the jti; the text before the
// first line break here is shorter, so the two never meet.
func (s *Service) spendRegistration(ctx context.Context, reg *opaqueRegistration) error {
	id := security.HashToken(usedOPAQUERegistration + "\n" + reg.RecordID)
	err := s.store.UseDPoPProof(ctx, id, time.UnixMilli(reg.Expires))
	if errors.Is(err, domain.ErrConflict) {
		return errBadRegistrationID
	}
	return err
}

// storeOPAQUERecord stores rec as u's password, with the compare-and-swap
// and retry rule of passwordCAS.
func (s *Service) storeOPAQUERecord(ctx context.Context, u *domain.User, rec *domain.OPAQUERecord) error {
	return s.passwordCAS(ctx, u, func(u *domain.User, read time.Time) error {
		at := s.touch(read)
		if err := s.store.SetOPAQUERecord(ctx, rec, at, read); err != nil {
			return err
		}
		u.PasswordHash, u.UpdatedAt = rec.PasswordHash(), at
		return nil
	})
}

// signedInUser requires a user who signed in within RecentSignIn: the
// session stands in for the password that switching would otherwise ask for.
func (s *Service) signedInUser(ctx context.Context, p *Principal) error {
	if p.Root || p.UserID == "" {
		return domain.ErrRecentSignInRequired
	}
	return s.recentSignIn(ctx, p)
}

// OPAQUERegisterStart is the first step of registering a new OPAQUE record
// for the signed-in user, whether they had a password or a record before.
// It counts as an attempt, as a sign-in start does (see startUserRegistration).
func (s *Service) OPAQUERegisterStart(ctx context.Context, p *Principal, request []byte, m Meta) (*OPAQUERegistration, error) {
	if s.opaque == nil {
		return nil, domain.ErrNotFound
	}
	if err := s.signedInUser(ctx, p); err != nil {
		return nil, err
	}
	u, err := s.store.GetUser(ctx, p.TenantID, p.UserID)
	if err != nil {
		return nil, err
	}
	return s.startUserRegistration(ctx, u, p.ClientID, opaqueRegistration{Kind: registerSwitch, TenantID: p.TenantID,
		UserID: p.UserID, Password: s.registrationHashMAC(u)}, p.UserID, request, m)
}

// startUserRegistration is startRegistration for an existing user. The
// response holds the OPRF evaluation under the user's sign-in key, the one
// login/start uses, so with the masked response from one sign-in start it
// lets the client check a password guess. It is therefore a sign-in start as
// far as the lock goes: refused while the user is locked, with nothing
// answered or sealed, and counted as an attempt once answered. Finishing the
// registration clears the count.
func (s *Service) startUserRegistration(ctx context.Context, u *domain.User, clientID string, reg opaqueRegistration,
	owner string, request []byte, m Meta) (*OPAQUERegistration, error) {
	m.ActorType, m.ActorID = "user", u.ID
	if err := s.checkLock(ctx, u, clientID, m); err != nil {
		return nil, err
	}
	r, err := s.startRegistration(reg, owner, request)
	if err != nil {
		return nil, err
	}
	if err := s.countAttempt(ctx, u, m, nil); err != nil {
		return nil, err
	}
	return r, nil
}

// registrationHashMAC stands for the user's password hash in a switch's
// registration_id, without putting the hash itself in a token the client holds.
func (s *Service) registrationHashMAC(u *domain.User) string {
	return s.opaqueVault.MAC(macRegistrationHash, u.TenantID, u.ID, u.PasswordHash)
}

// OPAQUERegisterFinish stores the record, which replaces the user's password
// or earlier record, and ends the user's other sessions. The sign-in must
// still be recent.
func (s *Service) OPAQUERegisterFinish(ctx context.Context, p *Principal, registrationID string, upload []byte, m Meta) error {
	if s.opaque == nil {
		return domain.ErrNotFound
	}
	if err := s.signedInUser(ctx, p); err != nil {
		return err
	}
	reg, rec, err := s.finishRegistration(registerSwitch, p.UserID, registrationID, upload)
	if err != nil {
		return err
	}
	if reg.TenantID != p.TenantID || reg.UserID != p.UserID {
		return errBadRegistrationID
	}
	// The password hash must be the one at the start. Once this registration
	// or any other has finished, it is not, so a replay cannot bring back a
	// marker, and whatever it allowed (an mfa_token, a sign-in in progress).
	u, err := s.store.GetUser(ctx, p.TenantID, p.UserID)
	if err != nil {
		return err
	}
	if !security.ConstantTimeEqual(s.registrationHashMAC(u), reg.Password) {
		return errBadRegistrationID
	}
	now := s.now()
	if err := s.storeOPAQUERecord(ctx, u, rec); err != nil {
		return err
	}
	keep, keepErr := s.keepSession(ctx, p, m)
	ssoErr := s.endUserSSO(ctx, p.TenantID, p.UserID, "password_changed", m)
	if _, err := s.store.RevokeUserSessions(ctx, p.TenantID, p.UserID, keptID(p, keep), now); err != nil {
		return err
	}
	// The start counted an attempt; the record is the user's now.
	if err := s.store.ClearLoginFailures(ctx, p.TenantID, p.UserID, nil); err != nil {
		return err
	}
	s.audit(ctx, p.TenantID, "user.opaque.registered", m, p.UserID, nil)
	s.forgetDevices(ctx, p.TenantID, p.UserID, "password_changed", m)
	return firstError(keepErr, ssoErr)
}

// OPAQUEResetStart is the first step of a password reset with OPAQUE. The
// reset token is read, not used up (the finish does that), to answer for its
// user's credential ID; a token that is unknown, used, expired or of another
// tenant than the application's is invalid_verification_token. The
// registration_id is bound to the token and names its user and tenant. As
// the answer lets the client check a password guess, a locked user gets
// account_locked, and the start counts as an attempt (startUserRegistration);
// a reset with a plain password (ResetPassword) is not affected.
func (s *Service) OPAQUEResetStart(ctx context.Context, app *domain.Application, token string, request []byte, m Meta) (*OPAQUERegistration, error) {
	if s.opaque == nil {
		return nil, domain.ErrNotFound
	}
	t, err := s.store.GetVerificationToken(ctx, security.HashToken(token), domain.PurposePasswordReset, s.now())
	if errors.Is(err, domain.ErrNotFound) {
		return nil, domain.ErrInvalidVerification
	}
	if err != nil {
		return nil, err
	}
	if t.TenantID != app.TenantID {
		return nil, domain.ErrInvalidVerification
	}
	u, err := s.store.GetUser(ctx, t.TenantID, t.UserID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, domain.ErrInvalidVerification
	}
	if err != nil {
		return nil, err
	}
	return s.startUserRegistration(ctx, u, app.ClientID, opaqueRegistration{Kind: registerReset, TenantID: t.TenantID,
		UserID: t.UserID, AppID: app.ID}, resetOwner(token), request, m)
}

// OPAQUEResetFinish is ResetPassword with an OPAQUE record in place of the
// new password: the token is used up, the record stored, every session
// ended, the lock cleared and the email marked verified. The registration
// (which must have been started with this token) and the upload are checked
// before the token is used, so a bad one does not burn it. The token used up
// must be for the user and tenant the registration was started for, or it is
// refused (it cannot be otherwise, as the registration is bound to the
// token, but the record's credential ID depends on it).
func (s *Service) OPAQUEResetFinish(ctx context.Context, token, registrationID string, upload []byte, m Meta) error {
	if s.opaque == nil {
		return domain.ErrNotFound
	}
	reg, rec, err := s.finishRegistration(registerReset, resetOwner(token), registrationID, upload)
	if err != nil {
		return err
	}
	now := s.now()
	t, err := s.store.ConsumeVerificationToken(ctx, security.HashToken(token), domain.PurposePasswordReset, now)
	if errors.Is(err, domain.ErrNotFound) {
		return domain.ErrInvalidVerification
	}
	if err != nil {
		return err
	}
	if t.TenantID != reg.TenantID || t.UserID != reg.UserID {
		return domain.ErrInvalidVerification
	}
	// Using the token proves control of the mailbox. This comes first, so
	// that the last write of the password hash is the one that stores the
	// record with it.
	var u *domain.User
	err = writeCAS(false, func() (err error) {
		if u, err = s.store.GetUser(ctx, t.TenantID, t.UserID); err != nil {
			return domain.ErrInvalidVerification
		}
		if u.EmailVerified {
			return nil
		}
		read := u.UpdatedAt
		u.EmailVerified, u.UpdatedAt = true, s.touch(read)
		return s.store.UpdateUser(ctx, u, read)
	})
	if err != nil {
		return err
	}
	rec.UserID = u.ID
	m.ActorType, m.ActorID = "user", u.ID
	// Fails closed, before the record is stored: see ResetPassword.
	if err := s.removeForReset(ctx, u, m); err != nil {
		return err
	}
	if err := s.storeOPAQUERecord(ctx, u, rec); errors.Is(err, domain.ErrNotFound) {
		return domain.ErrInvalidVerification
	} else if err != nil {
		return err
	}
	ssoErr := s.endUserSSO(ctx, u.TenantID, u.ID, "password_reset", m)
	if _, err := s.store.RevokeUserSessions(ctx, u.TenantID, u.ID, "", now); err != nil {
		return err
	}
	// A second sweep, after the sessions end: see ResetPassword.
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
