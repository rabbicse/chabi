package service

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"maps"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

// Single sign-on: the tenant's sign-in app holds a shared sign-in for the
// browser, and uses it to open sessions in the other applications that are
// allowed to use it. REST, GraphQL and gRPC serve it, but it is not ready to
// use and has not been independently reviewed.
//
// Both calls take the sign-in app that the caller authenticated with its
// client secret, and read it again from the database, together with its
// tenant, the target application and the user; the cache is never used.

// ssoTokenPrefix starts every sso_token: 256 random bits follow, and only
// their SHA-256 hash is stored.
const ssoTokenPrefix = "chso_"

// ssoFinishTimeout limits the store calls of each step that a sign-in finishes
// even if its caller has gone (see ssoFinish).
const ssoFinishTimeout = 10 * time.Second

// SSOInput is what the sign-in app sends with an authorization request: the
// browser's sso_token, a sign-in (email and password, or mfa_code with an
// mfa_token or an enrollment_token), or both to sign in again.
type SSOInput struct {
	SSOToken string
	SignIn   SignInInput
}

// SSOAuthorization is the answer to SSOAuthorize: a code for the target
// application and the times of the shared sign-in it came from. SSOToken is
// set only by a sign-in, and is shown only this once. A sign-in that needs the
// MFA step returns domain.ErrMFARequired instead, with the mfa_token in its
// details, and one that must set MFA up first ErrMFAEnrollmentRequired, with
// the enrollment_token, as AuthorizeUser does.
type SSOAuthorization struct {
	Authorization
	SSOToken string `json:"sso_token,omitempty"`
	// AuthTime is when the user signed in; ExpiresAt is when the shared
	// sign-in ends at the latest. Using it never moves either.
	AuthTime  time.Time `json:"auth_time"`
	ExpiresAt time.Time `json:"sso_expires_at"`
}

var (
	errSSOSignIn = domain.E(domain.KindInvalid, "invalid_request",
		"single sign-on accepts email and password, or mfa_code with an mfa_token or an enrollment_token")
	errSSOFirstStep = domain.E(domain.KindInvalid, "invalid_request",
		"single sign-on accepts only an mfa_token or enrollment_token from an email and password sign-in")
)

// SSOAuthorize answers an authorization request for another application
// through the sign-in app, with the browser's shared sign-in or a new sign-in.
//
// In order: a request with an Origin is refused; signInApp must be the
// tenant's current sign-in app; then the request and the target application
// are checked, and prompt and max_age, all before any password. Only then is
// the shared sign-in used, or the user signed in. A sign-in with an old
// sso_token signs in again: the same user keeps the shared sign-in, with a new
// token and times; for a different user the old one ends, with its sessions.
// An old token that is unknown, ended or another sign-in app's is ignored.
//
// The new session is saved before the shared sign-in, the tenant's sign-in
// app, the user and the target application are checked again; if any check
// fails, the session is revoked and no code is returned. If the check shows
// that the shared sign-in can no longer be used, it is ended too. So a shared
// logout or a settings change running at the same moment never misses it.
//
// A sign-in that fails after it created the shared sign-in or replaced its
// token, or may have replaced it, ends the shared sign-in, with every session
// opened from it: nobody was given the new token, so no later logout could. A
// use that fails returns no new token, and leaves the shared sign-in as it was.
//
// login_required, account_selection_required and consent_required carry
// redirect_to in their details once the target application and its redirect
// URI have been accepted: the redirect URI with error, the request's state and
// iss, where the application expects the answer (OpenID Connect Core section
// 3.1.2.6). Chabi redirects nobody; the sign-in app may send the browser
// there, under the rule it follows for a success: only to an address that
// Chabi returned. No other error carries it.
func (s *Service) SSOAuthorize(ctx context.Context, signInApp *domain.Application, req AuthorizeRequest, in SSOInput, origin string, m Meta) (*SSOAuthorization, error) {
	if origin != "" {
		return nil, domain.ErrOriginNotAllowed
	}
	signIn, tenant, err := s.ssoSignInApp(ctx, signInApp)
	if err != nil {
		return nil, err
	}
	target, err := s.ssoTarget(ctx, signIn, &req)
	if err != nil {
		return nil, err
	}
	signingIn := in.SignIn.any()
	if err := ssoPrompt(req, signingIn); err != nil {
		return nil, s.ssoPromptError(req, err)
	}
	// Device tokens belong to the app on the user's device, not to the sign-in
	// app's server, so a remembered device never skips the MFA step here.
	m.DeviceToken, m.RememberDevice = "", false
	m.tokenFor = target
	var a *SSOAuthorization
	if signingIn {
		a, err = s.ssoSignIn(ctx, signIn, tenant, target, req, in, m)
	} else {
		a, err = s.ssoUse(ctx, signIn, target, req, in.SSOToken, m)
	}
	if err != nil {
		return nil, s.ssoPromptError(req, err)
	}
	return a, nil
}

// ssoPromptError adds redirect_to to the details of the three prompt errors,
// in a copy: the values in domain are shared by every request. Any other
// error is returned as it is. Call it only once ssoTarget has accepted req,
// or the address could be one that nobody registered.
func (s *Service) ssoPromptError(req AuthorizeRequest, err error) error {
	var de *domain.Error
	if !errors.As(err, &de) {
		return err
	}
	switch de.Code {
	case domain.ErrLoginRequired.Code, domain.ErrAccountSelectionRequired.Code, domain.ErrConsentRequired.Code:
	default:
		return err
	}
	redirect, rerr := s.RedirectURL(req, url.Values{"error": {de.Code}})
	if rerr != nil {
		return err
	}
	e := *de
	e.Details = make(map[string]string, len(de.Details)+1)
	maps.Copy(e.Details, de.Details)
	e.Details["redirect_to"] = redirect
	return &e
}

// SSOLogout ends the shared sign-in that ssoToken names, then revokes every
// session opened from it. It answers nil for a token it does not know, or
// another sign-in app's, and works after the shared sign-in has expired. If
// a step fails it returns the error, so the sign-in app can try again; once
// the first step has succeeded, every session from it is blocked anyway.
func (s *Service) SSOLogout(ctx context.Context, signInApp *domain.Application, ssoToken, origin string, m Meta) error {
	if origin != "" {
		return domain.ErrOriginNotAllowed
	}
	signIn, _, err := s.ssoSignInApp(ctx, signInApp)
	if err != nil {
		return err
	}
	if ssoToken == "" {
		return nil
	}
	x, err := s.store.GetSSOSessionByHash(ctx, signIn.TenantID, security.HashToken(ssoToken))
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if x.ApplicationID != signIn.ID {
		return nil
	}
	m.ActorType, m.ActorID = "user", x.UserID
	return s.endSSO(ctx, x, "logout", nil, m)
}

// endSSO ends one shared sign-in, then revokes the sessions opened from it,
// and audits it as sso.ended with the reason. after is the error that made it
// necessary, or nil; it is logged if ending fails, because the caller then gets
// the error of the ending instead.
func (s *Service) endSSO(ctx context.Context, x *domain.SSOSession, reason string, after error, m Meta) error {
	f, now := store.SSOFilter{ID: x.ID}, s.now()
	ended, err := s.store.EndSSOSessions(ctx, x.TenantID, f, now)
	revoked := 0
	if err == nil {
		revoked, err = s.store.RevokeSSOSessions(ctx, x.TenantID, f, now)
	}
	md := map[string]string{"reason": reason, "sso_sessions_ended": strconv.Itoa(ended), "sessions_revoked": strconv.Itoa(revoked)}
	if err != nil {
		md["incomplete"] = "true"
		attrs := []any{"sso_session_id", x.ID, "reason", reason, "error", err}
		if after != nil {
			attrs = append(attrs, "after_error", after)
		}
		s.log.Error("shared sign-in not fully ended", attrs...)
	}
	s.auditSSO(ctx, x, "sso.ended", m, md)
	return err
}

// ssoFinish runs a step that must not stop because the caller has gone: a
// caller that has gone is the likeliest one not to get the new sso_token.
//
// The step's store calls share ssoFinishTimeout, counted from now. An audit
// event that the step writes is not part of that: it has auditTimeout of its
// own. So ending a shared sign-in takes at most both together, on a store that
// stops when its context ends. The limits are for one step, not for the
// request: a sign-in can renew, end the shared sign-in and revoke its session
// one after the other, and then they add up.
func ssoFinish(ctx context.Context, step func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ssoFinishTimeout)
	defer cancel()
	return step(ctx)
}

// ssoUndelivered ends x, whose new token this request stored, or may have
// stored, and will not return because of err. It returns the error to answer
// with: err, unless ending x fails; then that error.
func (s *Service) ssoUndelivered(ctx context.Context, x *domain.SSOSession, err error, m Meta) error {
	if eerr := ssoFinish(ctx, func(ctx context.Context) error {
		return s.endSSO(ctx, x, "sign_in_not_finished", err, m)
	}); eerr != nil {
		return eerr
	}
	return err
}

func (s *Service) auditSSO(ctx context.Context, x *domain.SSOSession, event string, m Meta, md map[string]string) {
	md["sso_session_id"] = x.ID
	s.audit(ctx, x.TenantID, event, m, x.UserID, md)
}

// ssoSignInApp reads the caller again from the database and returns it if it
// is still an active confidential application, with the same client secret,
// of an active tenant whose sign-in app it is, together with that tenant. A
// copy that is out of date, as one from the cache can be, is refused.
func (s *Service) ssoSignInApp(ctx context.Context, caller *domain.Application) (*domain.Application, *domain.Tenant, error) {
	if caller == nil || caller.ClientSecretHash == "" {
		return nil, nil, domain.ErrInvalidClient
	}
	app, err := s.store.GetApplication(ctx, caller.TenantID, caller.ID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil, domain.ErrInvalidClient
	}
	if err != nil {
		return nil, nil, err
	}
	if app.Status != domain.StatusActive || app.Type != domain.AppConfidential || app.ClientID != caller.ClientID ||
		!security.ConstantTimeEqual(app.ClientSecretHash, caller.ClientSecretHash) {
		return nil, nil, domain.ErrInvalidClient
	}
	t, err := s.store.GetTenant(ctx, app.TenantID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil, domain.ErrInvalidClient
	}
	if err != nil {
		return nil, nil, err
	}
	if t.Status != domain.StatusActive {
		return nil, nil, domain.ErrInvalidClient
	}
	if t.SSOApplicationID != app.ID {
		return nil, nil, domain.ErrSSONotAllowed
	}
	return app, t, nil
}

// ssoTarget checks the request and the application it is for, read from the
// database: active, in the sign-in app's tenant, the redirect URI registered
// exactly, allowed to use single sign-on with every redirect URI https
// (checked again here, in case a change raced turning it on), and PKCE with
// S256. It sets the default response_type in req.
func (s *Service) ssoTarget(ctx context.Context, signIn *domain.Application, req *AuthorizeRequest) (*domain.Application, error) {
	defaultResponseType(req)
	unknown := domain.E(domain.KindInvalid, "invalid_client", "client_id does not name an active application")
	if req.ClientID == "" {
		return nil, unknown
	}
	app, err := s.store.GetApplicationByClientID(ctx, req.ClientID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, unknown
	}
	if err != nil {
		return nil, err
	}
	// Another tenant's application answers as an unknown one.
	if app.Status != domain.StatusActive || app.TenantID != signIn.TenantID {
		return nil, unknown
	}
	if req.RedirectURI == "" || !containsString(app.RedirectURIs, req.RedirectURI) {
		return nil, domain.ErrInvalidRedirectURI
	}
	if !ssoTargetOK(app, req.RedirectURI) {
		return nil, domain.ErrSSONotAllowed
	}
	if code, desc := validateRequestShape(*req); code != "" {
		return nil, domain.E(domain.KindInvalid, code, desc)
	}
	return app, nil
}

// ssoTargetOK reports whether app, read from the database, may still be
// opened from a shared sign-in with redirectURI: active, allowed to use single
// sign-on, with redirectURI registered and every redirect URI https.
func ssoTargetOK(app *domain.Application, redirectURI string) bool {
	return app.Status == domain.StatusActive && app.SSOEnabled && containsString(app.RedirectURIs, redirectURI) &&
		checkSSORedirects(app.RedirectURIs) == nil
}

// ssoPrompt applies prompt and max_age before anything is checked against a
// shared sign-in or a password (OpenID Connect Core section 3.1.2.1). A
// sign-in meets login, select_account and any max_age. Without one, max_age
// above 0 is compared with the shared sign-in's time later.
func ssoPrompt(req AuthorizeRequest, signingIn bool) error {
	prompts := strings.Fields(req.Prompt)
	has := func(v string) bool { return containsString(prompts, v) }
	switch {
	case has("none") && len(prompts) > 1:
		return domain.E(domain.KindInvalid, "invalid_request", "prompt=none cannot be used with other values")
	case has("consent"):
		return domain.ErrConsentRequired
	case has("none") && signingIn:
		// prompt=none must not show anything, so a sign-in cannot meet it.
		return domain.ErrLoginRequired
	case signingIn:
		return nil
	case has("login"):
		return domain.ErrLoginRequired
	case has("select_account"):
		return domain.ErrAccountSelectionRequired
	case req.MaxAge != nil && *req.MaxAge == 0:
		return domain.ErrLoginRequired
	}
	return nil
}

// maxAgeMet reports whether a sign-in at authTime is at most maxAge seconds
// old at now. A value too large to be a duration is always met.
func maxAgeMet(maxAge int64, authTime, now time.Time) bool {
	if maxAge >= int64(math.MaxInt64/time.Second) {
		return true
	}
	return now.Sub(authTime) <= time.Duration(maxAge)*time.Second
}

// any reports whether in has any field of a sign-in.
func (in SignInInput) any() bool {
	return in.Email != "" || in.Password != "" || in.MFAToken != "" || in.MFACode != "" || in.EnrollmentToken != "" ||
		in.OPAQUELoginID != "" || len(in.KE3) > 0 || in.webAuthn() || in.external() || in.passkey()
}

// ssoUse opens the target application from the shared sign-in that token
// names. It needs no password and returns no new token.
func (s *Service) ssoUse(ctx context.Context, signIn, target *domain.Application, req AuthorizeRequest, token string, m Meta) (*SSOAuthorization, error) {
	x, u, err := s.usableSSO(ctx, signIn, token)
	if err != nil {
		return nil, err
	}
	now := s.now()
	if req.MaxAge != nil && !maxAgeMet(*req.MaxAge, x.AuthTime, now) {
		return nil, domain.ErrLoginRequired
	}
	// A shared sign-in opened without a second factor is not used once the
	// tenant's MFA rule covers its user: the user signs in again, and that
	// sign-in asks for the second step or for enrolment. Nothing is opened
	// and the shared sign-in does not end, so turning the rule off brings
	// it back, as it brings back the sessions opened from it.
	err = s.checkSessionPolicy(ctx, &domain.Session{TenantID: x.TenantID, UserID: x.UserID, AuthMethods: x.AuthMethods})
	if errors.Is(err, errPolicyUnmet) {
		return nil, domain.ErrLoginRequired
	}
	if err != nil {
		return nil, err
	}
	// Before the shared sign-in is marked used.
	if m.grants, err = s.checkTokenFits(ctx, target, u, x.AuthMethods, nil, m); err != nil {
		return nil, err
	}
	err = s.store.TouchSSOSession(ctx, x.TenantID, x.ID, x.TokenHash, now)
	if errors.Is(err, domain.ErrConflict) {
		return nil, domain.ErrLoginRequired // ended or renewed meanwhile
	}
	if err != nil {
		return nil, err
	}
	m.ActorType, m.ActorID = "user", u.ID
	return s.ssoOpen(ctx, signIn, target, req, u, x, "", "sso.used", nil, m)
}

// usableSSO returns the shared sign-in that token names and its user, if it
// belongs to the sign-in app, has not ended, is within both time limits and
// its user is active with the same security stamp. Any other answer is
// login_required.
func (s *Service) usableSSO(ctx context.Context, signIn *domain.Application, token string) (*domain.SSOSession, *domain.User, error) {
	if token == "" {
		return nil, nil, domain.ErrLoginRequired
	}
	x, err := s.store.GetSSOSessionByHash(ctx, signIn.TenantID, security.HashToken(token))
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil, domain.ErrLoginRequired
	}
	if err != nil {
		return nil, nil, err
	}
	now := s.now()
	if x.ApplicationID != signIn.ID || x.EndedAt != nil || !now.Before(x.ExpiresAt) ||
		!now.Before(x.LastUsedAt.Add(s.opt.SSOIdleTTL)) {
		return nil, nil, domain.ErrLoginRequired
	}
	u, err := s.ssoUser(ctx, x)
	if err != nil {
		return nil, nil, err
	}
	return x, u, nil
}

// ssoUser reads the shared sign-in's user from the database and returns them
// if they may still use it: active, verified if that is required, and with
// the security stamp it was started with.
func (s *Service) ssoUser(ctx context.Context, x *domain.SSOSession) (*domain.User, error) {
	u, err := s.store.GetUser(ctx, x.TenantID, x.UserID)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, domain.ErrLoginRequired
	}
	if err != nil {
		return nil, err
	}
	if u.Status != domain.StatusActive || (s.opt.RequireEmailVerification && !u.EmailVerified) {
		return nil, domain.ErrLoginRequired
	}
	rec, err := s.activeMFA(ctx, u.TenantID, u.ID)
	if err != nil {
		return nil, err
	}
	mfaID := ""
	if rec != nil {
		mfaID = rec.ID
	}
	if !security.ConstantTimeEqual(x.SecurityStamp, ssoStamp(u, mfaID)) {
		return nil, domain.ErrLoginRequired
	}
	return u, nil
}

// ssoStamp is the security stamp: a hash of the user's ID, password hash and
// confirmed MFA record ID ("" if none). A password or MFA change, by any
// server, changes it.
func ssoStamp(u *domain.User, mfaID string) string {
	h := sha256.New()
	for _, part := range []string{"chabi sso stamp v1", u.TenantID, u.ID, u.PasswordHash, mfaID} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(part)))
		h.Write(n[:])
		h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ssoSignIn signs the user in through the sign-in app, then starts or renews
// the shared sign-in and opens the target application from it. Nothing about
// the old shared sign-in changes until every sign-in step has succeeded.
//
// tenant is the sign-in app's tenant as read before the sign-in: a new shared
// sign-in is ended if the tenant's settings changed after that.
func (s *Service) ssoSignIn(ctx context.Context, signIn *domain.Application, tenant *domain.Tenant, target *domain.Application,
	req AuthorizeRequest, in SSOInput, m Meta) (*SSOAuthorization, error) {
	si := in.SignIn
	// The second step comes with an mfa_token or an enrollment_token, never
	// both.
	mfaStep := si.MFAToken != "" || si.MFACode != "" || si.EnrollmentToken != ""
	switch {
	case si.OPAQUELoginID != "" || len(si.KE3) > 0 || si.webAuthn() || si.external() || si.passkey():
		return nil, errSSOSignIn
	case mfaStep && ((si.MFAToken == "") == (si.EnrollmentToken == "") || si.MFACode == "" || si.Email != "" || si.Password != ""):
		return nil, errSSOSignIn
	case !mfaStep && (si.Email == "" || si.Password == ""):
		return nil, errSSOSignIn
	}
	old, err := s.oldSSO(ctx, signIn, in.SSOToken)
	if err != nil {
		return nil, err
	}
	var u *domain.User
	switch {
	// Only a token from email and password: not one from a social or OPAQUE
	// sign-in at the sign-in app.
	case si.EnrollmentToken != "":
		u, m, err = s.completeEnrollment(ctx, signIn, si.EnrollmentToken, si.MFACode, m, true)
		if err == nil && old != nil && old.UserID == u.ID {
			// Turning MFA on has just ended the user's shared sign-ins,
			// this one with them: a new one starts.
			old = nil
		}
	case mfaStep:
		u, m, err = s.completeMFAStep(ctx, signIn, si.MFAToken, si.MFACode, m, true)
	default:
		u, m, err = s.verifyCredentials(ctx, signIn, si.Email, si.Password, m)
	}
	if err != nil {
		return nil, err
	}

	now := s.now()
	token := security.NewToken(ssoTokenPrefix)
	x := &domain.SSOSession{TenantID: u.TenantID, UserID: u.ID, ApplicationID: signIn.ID,
		TokenHash: security.HashToken(token), SecurityStamp: ssoStamp(u, m.mfaID),
		AuthTime: now, CreatedAt: now, LastUsedAt: now, ExpiresAt: now.Add(s.opt.SSOTTL),
		AuthMethods: m.authMethods}
	if old != nil && old.UserID == u.ID {
		x.ID, x.CreatedAt = old.ID, old.CreatedAt
		// A request that is already over has not touched the shared sign-in
		// yet, so the user keeps it.
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// Not given up half way if the caller goes: the store could still
		// have replaced the token.
		err := ssoFinish(ctx, func(ctx context.Context) error {
			return s.store.RenewSSOSession(ctx, x, old.TokenHash)
		})
		if errors.Is(err, domain.ErrConflict) {
			// Ended, or renewed by another request first: only one renewal
			// can win, and the other signs in again.
			return nil, domain.ErrLoginRequired
		}
		if err != nil {
			// The store may have replaced the token or not. If it did, only
			// this request has the new one.
			return nil, s.ssoUndelivered(ctx, x, err, m)
		}
		return s.ssoOpen(ctx, signIn, target, req, u, x, token, "sso.renewed", nil, m)
	}
	if old != nil {
		// Another user signs in on this browser: the old shared sign-in ends
		// with its sessions before the new one starts.
		if err := s.endSSO(ctx, old, "user_switched", nil, m); err != nil {
			return nil, err
		}
	}
	x.ID = security.NewID()
	if err := s.store.CreateSSOSession(ctx, x); err != nil {
		return nil, err
	}
	return s.ssoOpen(ctx, signIn, target, req, u, x, token, "sso.started", tenant, m)
}

// oldSSO returns the shared sign-in that the old token names, or nil if it is
// unknown, ended or another sign-in app's. An expired one can still be renewed.
func (s *Service) oldSSO(ctx context.Context, signIn *domain.Application, token string) (*domain.SSOSession, error) {
	if token == "" {
		return nil, nil
	}
	x, err := s.store.GetSSOSessionByHash(ctx, signIn.TenantID, security.HashToken(token))
	if errors.Is(err, domain.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if x.ApplicationID != signIn.ID || x.EndedAt != nil {
		return nil, nil
	}
	return x, nil
}

// ssoOpen opens a session in the target application from the shared sign-in
// x, checks again that x and everything it depends on still hold, and only
// then issues the code. token is the new sso_token after a sign-in, or "".
// startedUnder is the tenant as read before x was started by this request, or
// nil if x existed before (see ssoStillValid).
//
// If token is not "" and any step fails, x ends with its sessions, because
// the caller never gets the token that could end it. The first error is
// returned, unless ending x fails: then that error is.
func (s *Service) ssoOpen(ctx context.Context, signIn, target *domain.Application, req AuthorizeRequest, u *domain.User,
	x *domain.SSOSession, token, event string, startedUnder *domain.Tenant, m Meta) (*SSOAuthorization, error) {
	now := s.now()
	sess := &domain.Session{ID: security.NewID(), TenantID: u.TenantID, UserID: u.ID, ApplicationID: target.ID,
		IP: m.IP, UserAgent: truncate(m.UserAgent, 256), CreatedAt: now, LastUsedAt: now, AuthTime: x.AuthTime,
		ExpiresAt: now.Add(time.Duration(target.RefreshTokenTTL) * time.Second), SSOSessionID: x.ID,
		AuthMethods: x.AuthMethods}
	// undo runs one step of undoing. After a use it is the caller's own
	// request; after a sign-in it must finish.
	undo := func(step func(context.Context) error) error {
		if token == "" {
			return step(ctx)
		}
		return ssoFinish(ctx, step)
	}
	revoke := func(ctx context.Context) error { return s.store.RevokeSession(ctx, sess.ID, s.now()) }
	// undelivered ends x if this request created or replaced its token, and
	// returns the error to answer with.
	undelivered := func(err error) error {
		if token == "" {
			return err
		}
		return s.ssoUndelivered(ctx, x, err, m)
	}
	// No code for a session whose tokens could not be issued. After a sign-in
	// or a use, m holds the grants already checked.
	if _, err := s.checkTokenFits(ctx, target, u, sess.AuthMethods, m.grants, m); err != nil {
		return nil, undelivered(err)
	}
	if err := s.store.CreateSession(ctx, sess); err != nil {
		return nil, undelivered(err)
	}
	err := s.ssoStillValid(ctx, signIn, x, startedUnder)
	if err == nil {
		err = s.ssoTargetStillValid(ctx, target, req.RedirectURI)
	}
	if err != nil {
		reason := ""
		var must ssoMustEnd
		if errors.As(err, &must) {
			// The shared sign-in can no longer be used: it ends, with every
			// session opened from it.
			err, reason = must.err, "sign_in_check_failed"
		} else if token != "" {
			reason = "sign_in_not_finished"
		}
		var undoErr error
		if reason != "" {
			undoErr = undo(func(ctx context.Context) error { return s.endSSO(ctx, x, reason, err, m) })
		}
		// Otherwise, as for a use with a read that failed or a target that
		// changed, only this session is revoked; nothing says the shared
		// sign-in must end. A session already deleted, with its
		// application, is gone anyway.
		if rerr := undo(revoke); rerr != nil && !errors.Is(rerr, domain.ErrNotFound) && undoErr == nil {
			undoErr = rerr
		}
		if undoErr != nil {
			return nil, undoErr
		}
		return nil, err
	}
	code, err := s.issueCodeFor(ctx, target, req, u, sess, "sso", m)
	if err != nil {
		_ = undo(revoke)
		return nil, undelivered(err)
	}
	redirect, err := s.RedirectURL(req, url.Values{"code": {code}})
	if err != nil {
		return nil, undelivered(err)
	}
	s.auditSSO(ctx, x, event, m, map[string]string{"session_id": sess.ID, "client_id": target.ClientID})
	return &SSOAuthorization{
		Authorization: Authorization{Code: code, State: req.State, RedirectURI: req.RedirectURI, RedirectTo: redirect,
			ExpiresIn: int64(AuthorizationCodeTTL.Seconds()), Issuer: s.opt.Issuer, RecoveryCodes: m.recoveryCodes},
		SSOToken: token, AuthTime: x.AuthTime, ExpiresAt: x.ExpiresAt,
	}, nil
}

// ssoMustEnd wraps the answer to a check after saving the session that shows
// the shared sign-in can no longer be used, so that it is ended. Any other
// error, such as a read that failed, ends nothing after a use.
type ssoMustEnd struct{ err error }

func (e ssoMustEnd) Error() string { return e.err.Error() }
func (e ssoMustEnd) Unwrap() error { return e.err }

// ssoStillValid checks, after the session is saved, that the shared sign-in
// has not ended, that the sign-in app is still active and the tenant's current
// one in an active tenant, and that the user may still use it. A shared
// logout, a settings change or a password change that ran meanwhile has either
// finished ending the shared sign-in, which this sees, or will revoke the
// session, which already exists.
//
// If x was started by this request, startedUnder is the tenant as read before
// the sign-in, and the tenant must not have changed since: setting the same
// sign-in app again (or clearing it and setting it back) ends every shared
// sign-in, but only the tenant's change time shows that it ran, and it ran
// too early to end x. Any change to the tenant counts, so an unrelated one
// made at that moment also refuses the sign-in. A shared sign-in that existed
// before is ended by such a change itself.
//
// An answer that x can no longer be used is wrapped in ssoMustEnd; any other
// error is returned as it is.
func (s *Service) ssoStillValid(ctx context.Context, signIn *domain.Application, x *domain.SSOSession, startedUnder *domain.Tenant) error {
	end := func(err error) error { return ssoMustEnd{err} }
	err := s.store.CheckSSOSession(ctx, x.TenantID, x.UserID, x.ID)
	if errors.Is(err, domain.ErrNotFound) {
		return end(domain.ErrLoginRequired)
	}
	if err != nil {
		return err
	}
	t, err := s.store.GetTenant(ctx, x.TenantID)
	if errors.Is(err, domain.ErrNotFound) {
		return end(domain.ErrSSONotAllowed)
	}
	if err != nil {
		return err
	}
	if t.Status != domain.StatusActive || t.SSOApplicationID != signIn.ID {
		return end(domain.ErrSSONotAllowed)
	}
	if startedUnder != nil && !t.UpdatedAt.Equal(startedUnder.UpdatedAt) {
		return end(domain.ErrLoginRequired)
	}
	a, err := s.store.GetApplication(ctx, x.TenantID, signIn.ID)
	if errors.Is(err, domain.ErrNotFound) {
		return end(domain.ErrSSONotAllowed)
	}
	if err != nil {
		return err
	}
	if a.Status != domain.StatusActive {
		return end(domain.ErrSSONotAllowed)
	}
	_, err = s.ssoUser(ctx, x)
	if errors.Is(err, domain.ErrLoginRequired) {
		return end(err)
	}
	return err
}

// ssoTargetStillValid reads the target application again after the session
// is saved: a change made since ssoTarget, such as turning single sign-on off,
// refuses the code. By itself it is no reason to end the user's shared
// sign-in (but see ssoOpen for a sign-in whose new token is not delivered).
func (s *Service) ssoTargetStillValid(ctx context.Context, target *domain.Application, redirectURI string) error {
	app, err := s.store.GetApplication(ctx, target.TenantID, target.ID)
	if errors.Is(err, domain.ErrNotFound) {
		return domain.ErrSSONotAllowed
	}
	if err != nil {
		return err
	}
	if !ssoTargetOK(app, redirectURI) {
		return domain.ErrSSONotAllowed
	}
	return nil
}
