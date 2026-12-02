package service

import (
	"context"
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
// The credential identifier is tenant_id:record_id, so an email change keeps
// the record. A record counts only while the user's password hash is its
// marker (OPAQUERecord.PasswordHash); setting a password any other way
// retires it. An email without a record that counts gets a fake answer that
// looks like a real one and can never succeed.
//
// ke2 alone tells the client whether its password guess was right, so every
// start is a guess: it is what counts towards the lock, for every account,
// with a record or not, and a locked account gets no ke2. The finish only
// checks the proof; whatever is wrong with it costs the same for every user.
//
// None of ke1, ke2, ke3, records, login IDs or sealed state may be logged or
// audited.

const (
	// OPAQUELoginTTL is how long a client has between the two sign-in requests.
	OPAQUELoginTTL = 2 * time.Minute
	// OPAQUERegistrationTTL is how long a client has between the two
	// registration requests.
	OPAQUERegistrationTTL = 5 * time.Minute
	// RecentSignIn is how recently a user without a password must have signed
	// in to do what would otherwise ask for the password.
	RecentSignIn = 5 * time.Minute

	sealOPAQUELogin = "opaque-login"
)

var errBadKE1 = domain.E(domain.KindInvalid, "invalid_input", "ke1 is not a valid OPAQUE message")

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
	// Record IDs are UUIDs and emails cannot contain ':' unquoted, so the
	// three kinds of credential ID never meet.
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
		ke2, mac, err = s.opaque.StartLogin([]byte(app.TenantID+":"+rec.ID), rec.Record, ke1)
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
func (s *Service) OPAQUELoginFinish(ctx context.Context, app *domain.Application, loginID string, ke3 []byte, m Meta) (*Tokens, *domain.User, error) {
	if s.opaque == nil {
		return nil, nil, domain.ErrNotFound
	}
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
		s.audit(ctx, app.TenantID, "user.login.failed", m, l.UserID, map[string]string{"reason": "bad_password", "client_id": app.ClientID})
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
	return s.afterFirstFactor(ctx, app, u, m)
}

// recentSignIn requires that the caller's session was signed in to, with a
// password, an OPAQUE proof or a shared sign-in, within RecentSignIn. A caller
// without a session (a client-credentials token) has not signed in: no session
// has the empty ID.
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
