package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/social"
)

// Social sign-in: a user signs in with an account at Google, GitHub or a
// generic OpenID Connect provider the tenant named.
//
// A start checks the application, the provider's configuration and that the
// provider will send the browser back to a redirect URI the application
// registered, then stores the state of the sign-in: an ExternalLogin whose ID
// is the hash of the state the caller gets, with the PKCE verifier, the nonce
// and, for the code flow, the authorization request sealed. A finish uses the
// state up, whatever happens next, checks that it is finished where it was
// started (tenant, application, provider, sign-in or link, and the same
// authorization request), and only then redeems the provider's code.
//
// A provider account signs in only the user it is linked to. An account that
// is not linked never signs in an existing user, even one with the same
// email: it may sign up a new user, if the tenant allows it, or is refused.
// At a generic provider, a sign-up also needs an email that the provider says
// is verified and a tenant that trusts it for that, and a link counts only
// while the provider has the issuer the account was linked at.
// Every rule after the first factor (status, email verification, MFA) is the
// one a password sign-in has.
//
// None of the state, the provider's code, the verifier, the nonce or anything
// the provider returns but the identity may be logged or audited.

// ExternalLoginTTL is how long a user has to come back from the provider.
const ExternalLoginTTL = 10 * time.Minute

const (
	sealExternalVerifier = "external verifier"
	sealExternalNonce    = "external nonce"
	sealExternalRequest  = "external authorize request"
)

// ExternalStart is the answer to a start: where to send the browser, and the
// state, which the finish needs.
type ExternalStart struct {
	AuthorizationURL string `json:"authorization_url"`
	State            string `json:"state"`
	ExpiresIn        int    `json:"expires_in"`
}

// StartExternalLogin starts a sign-in at provider for app. The provider sends
// the browser back to redirectURI, which must be one of the application's.
func (s *Service) StartExternalLogin(ctx context.Context, app *domain.Application, provider, redirectURI string, m Meta) (*ExternalStart, error) {
	if !s.SocialEnabled() {
		return nil, domain.ErrNotFound
	}
	return s.startExternal(ctx, app, provider, redirectURI, "", nil, m)
}

// StartExternalAuthorize starts a sign-in at provider for the authorization
// request req, which is checked now as /oauth/authorize checks it, and must
// be sent again unchanged with the finish (AuthorizeWithExternal).
// redirectURI is where the provider sends the browser back to, not req's.
func (s *Service) StartExternalAuthorize(ctx context.Context, req AuthorizeRequest, provider, redirectURI, origin string, m Meta) (*ExternalStart, error) {
	if !s.SocialEnabled() {
		return nil, domain.ErrNotFound
	}
	app, err := s.checkAuthorizeRequest(ctx, &req, origin)
	if err != nil {
		return nil, err
	}
	return s.startExternal(ctx, app, provider, redirectURI, "", &req, m)
}

// FinishExternalLogin finishes a sign-in from StartExternalLogin with the
// code the provider sent back. For a user with MFA, it returns
// ErrMFARequired, and LoginMFA (or a security key) finishes the sign-in.
func (s *Service) FinishExternalLogin(ctx context.Context, app *domain.Application, provider, state, code string, m Meta) (*Tokens, *UserView, error) {
	if !s.SocialEnabled() {
		return nil, nil, domain.ErrNotFound
	}
	// Before anything of this step is spent.
	if err := s.checkIssuance(app, m); err != nil {
		return nil, nil, err
	}
	id, p, m, err := s.finishExternal(ctx, app, provider, state, code, "", nil, m)
	if err != nil {
		return nil, nil, err
	}
	m.answersUser = true
	u, m, err := s.externalSignIn(ctx, app, p, id, m)
	if err != nil {
		return nil, nil, err
	}
	return s.signIn(ctx, app, u, m)
}

// AuthorizeWithExternal is AuthorizeWithPassword with a sign-in from
// StartExternalAuthorize in place of the password. req must be the request
// the sign-in was started with; the provider is the one it was started at.
func (s *Service) AuthorizeWithExternal(ctx context.Context, req AuthorizeRequest, state, code, origin string, m Meta) (*Authorization, error) {
	if !s.SocialEnabled() {
		return nil, domain.ErrNotFound
	}
	// authorize sets the same default in its own copy; the sealed request
	// was stored with it.
	defaultResponseType(&req)
	return s.authorize(ctx, req, origin, func(app *domain.Application) (*domain.User, Meta, error) {
		id, p, m, err := s.finishExternal(ctx, app, "", state, code, "", &req, m)
		if err != nil {
			return nil, m, err
		}
		return s.externalSignIn(ctx, app, p, id, m)
	})
}

// startExternal stores the state of a sign-in (linkUserID "") or of a link
// to linkUserID, for the direct flow (req nil) or the code flow, and returns
// where to send the browser. The caller has checked app, and req if any.
func (s *Service) startExternal(ctx context.Context, app *domain.Application, provider, redirectURI, linkUserID string,
	req *AuthorizeRequest, m Meta) (*ExternalStart, error) {
	p, settings, err := s.providerSettings(ctx, app.TenantID, provider)
	if err != nil {
		return nil, err
	}
	// Exact comparison, as for /oauth/authorize: no prefix, no normalization.
	// Before any request to a generic provider.
	if redirectURI == "" || !containsString(app.RedirectURIs, redirectURI) {
		return nil, domain.ErrInvalidRedirectURI
	}
	state := security.NewToken("chx_")
	verifier := base64.RawURLEncoding.EncodeToString(security.RandomBytes(32))
	nonce := security.NewToken("chn_")
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	var target string
	if p.Generic() {
		target, err = s.social.OIDCAuthorizationURL(ctx, oidcProvider(p, settings), redirectURI, state, challenge, nonce, s.now())
		if err != nil {
			s.externalFailed(ctx, app, m, "", s.providerFailed(app, provider, err))
			return nil, domain.ErrExternalSignInFailed
		}
	} else if target, err = s.social.AuthorizationURL(provider, settings, redirectURI, state, challenge, nonce); err != nil {
		return nil, err
	}
	l := &domain.ExternalLogin{ID: security.HashToken(state), TenantID: app.TenantID, ApplicationID: app.ID,
		Provider: provider, RedirectURI: redirectURI, LinkUserID: linkUserID, ExpiresAt: s.now().Add(ExternalLoginTTL)}
	l.Verifier = s.socialVault.Seal(sealExternalVerifier, l.ID, []byte(verifier))
	l.Nonce = s.socialVault.Seal(sealExternalNonce, externalNonceOwner(l, p), []byte(nonce))
	if req != nil {
		raw, err := json.Marshal(req)
		if err != nil {
			return nil, err
		}
		l.AuthorizeRequest = s.socialVault.Seal(sealExternalRequest, l.ID, raw)
	}
	if err := s.store.CreateExternalLogin(ctx, l); err != nil {
		return nil, err
	}
	return &ExternalStart{AuthorizationURL: target, State: state, ExpiresIn: int(ExternalLoginTTL.Seconds())}, nil
}

// externalNonceOwner is what the nonce of l is sealed for. At a generic
// provider that includes the issuer, which binds the state to it: the name
// alone can come to mean another provider before the finish.
func externalNonceOwner(l *domain.ExternalLogin, p *domain.IdentityProvider) string {
	if p.Generic() {
		return l.ID + "\n" + p.Issuer
	}
	return l.ID
}

// finishExternal uses up the state, checks that it is finished where it was
// started, and redeems code at the provider. It returns the provider's
// identity, with the email normalized, and the provider's configuration (the
// state's provider). provider is the one the direct flow was finished at;
// the code flow (req not nil, with its default response_type set) uses the
// state's. Every refusal after the state is used up is audited.
func (s *Service) finishExternal(ctx context.Context, app *domain.Application, provider, state, code, linkUserID string,
	req *AuthorizeRequest, m Meta) (*social.Identity, *domain.IdentityProvider, Meta, error) {
	if !s.SocialEnabled() {
		return nil, nil, m, domain.ErrNotFound
	}
	l, err := s.store.ConsumeExternalLogin(ctx, security.HashToken(state), s.now())
	if errors.Is(err, domain.ErrNotFound) {
		// Nothing tells whose it was, so there is nobody to audit it for.
		return nil, nil, m, domain.ErrInvalidExternalState
	}
	if err != nil {
		return nil, nil, m, err
	}
	refuse := func(reason string, err error) (*social.Identity, *domain.IdentityProvider, Meta, error) {
		s.externalFailed(ctx, app, m, "", reason)
		return nil, nil, m, err
	}
	bound, err := s.externalBound(l, app, provider, linkUserID, req)
	if err != nil {
		return nil, nil, m, err
	}
	if !bound {
		return refuse("state_mismatch", domain.ErrInvalidExternalState)
	}
	// The code is redeemed at the redirect URI the start used, which must
	// still be the application's.
	if !containsString(app.RedirectURIs, l.RedirectURI) {
		return refuse("redirect_uri_removed", domain.ErrInvalidRedirectURI)
	}
	p, settings, err := s.providerSettings(ctx, app.TenantID, l.Provider)
	if errors.Is(err, domain.ErrProviderNotConfigured) {
		return refuse("provider_not_configured", err)
	}
	if err != nil {
		return nil, nil, m, err
	}
	verifier, err := s.socialVault.Open(sealExternalVerifier, l.ID, l.Verifier)
	if err != nil {
		return nil, nil, m, errUnsealExternal
	}
	nonce, err := s.socialVault.Open(sealExternalNonce, externalNonceOwner(l, p), l.Nonce)
	if err != nil && p.Generic() {
		// The verifier opened, so the key is right: the provider was deleted and
		// created again at another issuer, which must not be sent the code.
		return refuse("state_mismatch", domain.ErrInvalidExternalState)
	}
	if err != nil {
		return nil, nil, m, errUnsealExternal
	}
	var id *social.Identity
	if p.Generic() {
		id, err = s.social.OIDCExchange(ctx, oidcProvider(p, settings), code, l.RedirectURI, string(verifier), string(nonce), s.now())
	} else {
		id, err = s.social.Exchange(ctx, l.Provider, settings, code, l.RedirectURI, string(verifier), string(nonce), s.now())
	}
	if err != nil {
		return refuse(s.providerFailed(app, l.Provider, err), domain.ErrExternalSignInFailed)
	}
	email, err := normalizeEmail(id.Email)
	if err != nil {
		return refuse("invalid_email", domain.ErrExternalSignInFailed)
	}
	id.Email = email
	return id, p, m, nil
}

// providerFailed logs a provider failure with its real reason and returns the
// reason to audit.
func (s *Service) providerFailed(app *domain.Application, provider string, err error) string {
	reason := failureReason(err)
	s.log.Warn("social sign-in refused by the provider", "provider", provider, "reason", reason,
		"tenant_id", app.TenantID, "client_id", app.ClientID)
	return publicReason(reason)
}

// failureReason is the fixed reason of a provider failure. Any other error has
// only "provider_error", as its text could carry what the provider sent.
func failureReason(err error) string {
	var f *social.Failure
	if errors.As(err, &f) {
		return f.Reason
	}
	return "provider_error"
}

// publicReason is the reason of a provider failure as a tenant may see it, in
// the audit trail or an error: only the server's log tells that an address was
// refused. Otherwise a tenant administrator could ask which internal host
// names exist.
func publicReason(reason string) string {
	if reason == social.ReasonAddressBlocked {
		return "provider_unreachable"
	}
	return reason
}

var errUnsealExternal = errors.New("social: the sign-in state cannot be decrypted; check that every instance has the same CHABI_SOCIAL_KEY")

// externalBound reports whether the login l may be finished by app, at
// provider (direct flow) or with req (code flow), as a sign-in
// (linkUserID "") or a link to linkUserID.
func (s *Service) externalBound(l *domain.ExternalLogin, app *domain.Application, provider, linkUserID string, req *AuthorizeRequest) (bool, error) {
	if l.TenantID != app.TenantID || l.ApplicationID != app.ID || l.LinkUserID != linkUserID {
		return false, nil
	}
	if req == nil {
		// The direct flow: the provider in the path, and no authorization request.
		return l.Provider == provider && l.AuthorizeRequest == "", nil
	}
	if l.AuthorizeRequest == "" {
		return false, nil
	}
	sealed, err := s.socialVault.Open(sealExternalRequest, l.ID, l.AuthorizeRequest)
	if err != nil {
		return false, errUnsealExternal
	}
	// Both encodings come from json.Marshal of the same struct, so they are
	// equal exactly when every field is.
	now, err := json.Marshal(req)
	if err != nil {
		return false, err
	}
	return bytes.Equal(sealed, now), nil
}

// externalSignIn finds the user the provider's identity signs in, or signs a
// new one up, and applies the rules that follow the first factor. p is the
// provider's configuration as finishExternal read it. For a user with MFA,
// it returns ErrMFARequired instead of the user.
func (s *Service) externalSignIn(ctx context.Context, app *domain.Application, p *domain.IdentityProvider, id *social.Identity, m Meta) (*domain.User, Meta, error) {
	x, err := s.store.GetExternalIdentity(ctx, app.TenantID, p.Provider, id.Subject)
	if err == nil {
		return s.linkedSignIn(ctx, app, p, x, id, m)
	}
	if !errors.Is(err, domain.ErrNotFound) {
		return nil, m, err
	}

	// Not linked, so what follows can only refuse or sign up. This check comes
	// before the address is looked up, so that its answer is the same whether
	// or not the address has an account.
	if err := s.checkSignUpOpen(ctx, app.TenantID); err != nil {
		if errors.Is(err, domain.ErrSignUpClosed) {
			s.externalFailed(ctx, app, m, "", "sign_up_closed")
		}
		return nil, m, err
	}

	// An address that has an account is never signed in, nor linked, by a
	// provider account: its owner must sign in and link it.
	_, err = s.store.GetUserByEmail(ctx, app.TenantID, id.Email)
	if err == nil {
		s.externalFailed(ctx, app, m, "", "email_in_use")
		return nil, m, domain.ErrExternalAccountNotLinked
	}
	if !errors.Is(err, domain.ErrNotFound) {
		return nil, m, err
	}
	if !p.AllowSignUp {
		s.externalFailed(ctx, app, m, "", "sign_up_off")
		return nil, m, domain.ErrExternalAccountNotLinked
	}
	// Google and GitHub are refused earlier without a verified email. No user
	// is created with an address whose owner was never asked.
	if p.Generic() && !p.TrustEmailVerified {
		s.externalFailed(ctx, app, m, "", "email_not_trusted")
		return nil, m, domain.ErrExternalAccountNotLinked
	}
	if p.Generic() && !id.EmailVerified {
		s.externalFailed(ctx, app, m, "", "email_unverified")
		return nil, m, domain.ErrExternalAccountNotLinked
	}
	return s.externalSignUp(ctx, app, p, id, m)
}

// linkedSignIn signs in the user the identity x is linked to. p is the
// provider, as finishExternal read it.
func (s *Service) linkedSignIn(ctx context.Context, app *domain.Application, p *domain.IdentityProvider, x *domain.ExternalIdentity,
	id *social.Identity, m Meta) (*domain.User, Meta, error) {
	// The tenant chose the provider's name, and can have deleted it and used
	// the name again for another issuer, where the same subject is another
	// person.
	if p.Generic() && x.Issuer != p.Issuer {
		s.externalFailed(ctx, app, m, x.UserID, "link_issuer_changed")
		return nil, m, domain.ErrExternalAccountNotLinked
	}
	u, err := s.store.GetUser(ctx, app.TenantID, x.UserID)
	if errors.Is(err, domain.ErrNotFound) {
		// Deleted in the meantime, and the link with it.
		s.externalFailed(ctx, app, m, "", "user_deleted")
		return nil, m, domain.ErrExternalAccountNotLinked
	}
	if err != nil {
		return nil, m, err
	}
	m.ActorType, m.ActorID = "user", u.ID
	if err := s.checkLock(ctx, u, app.ClientID, m); err != nil {
		// checkLock's user.login.failed is the record of the lock, as for
		// every sign-in; user.external.failed is this sign-in's outcome.
		s.externalRefused(ctx, app, m, u.ID, err)
		return nil, m, err
	}
	// The provider's email is recorded on the link only; the user's own
	// email and its verification stay as they are.
	if err := s.store.UseExternalIdentity(ctx, app.TenantID, x.ID, id.Email, s.now()); err != nil {
		return nil, m, err
	}
	u, m, err = s.afterFirstFactor(ctx, app, u, m, externalFactor)
	if err != nil {
		s.externalRefused(ctx, app, m, x.UserID, err)
	}
	return u, m, err
}

// externalSignUp creates a user for the identity at p, with the provider's
// verified email and no password, and links them.
func (s *Service) externalSignUp(ctx context.Context, app *domain.Application, p *domain.IdentityProvider, id *social.Identity, m Meta) (*domain.User, Meta, error) {
	name, err := validateDisplayName("name", id.Name, false)
	if err != nil {
		name = ""
	}
	u, err := s.createUser(ctx, security.NewID(), app.TenantID, &newUser{email: id.Email, name: name, verified: true})
	if errors.Is(err, domain.ErrEmailTaken) {
		// A sign-up at the same moment for this provider account makes the
		// address taken and links the identity: this sign-in is then theirs.
		if x, gerr := s.store.GetExternalIdentity(ctx, app.TenantID, p.Provider, id.Subject); gerr == nil {
			return s.linkedSignIn(ctx, app, p, x, id, m)
		}
		// Otherwise the address got an account since it was looked up.
		s.externalFailed(ctx, app, m, "", "email_in_use")
		return nil, m, domain.ErrExternalAccountNotLinked
	}
	if err != nil {
		return nil, m, err
	}
	err = s.store.CreateExternalIdentity(ctx, &domain.ExternalIdentity{ID: security.NewID(), TenantID: app.TenantID,
		UserID: u.ID, Provider: p.Provider, Subject: id.Subject, Issuer: p.Issuer, Email: id.Email, CreatedAt: s.now()})
	if err != nil {
		// No user without their link (Ruling 15): the identity was most
		// likely linked by a sign-up at the same moment.
		if derr := s.store.DeleteUser(context.WithoutCancel(ctx), app.TenantID, u.ID); derr != nil {
			s.log.Error("user from a failed social sign-up not deleted", "user_id", u.ID, "error", derr)
		}
		if errors.Is(err, domain.ErrConflict) {
			s.externalFailed(ctx, app, m, "", "identity_in_use")
			return nil, m, domain.ErrExternalIdentityInUse
		}
		return nil, m, err
	}
	m.ActorType, m.ActorID = "user", u.ID
	s.audit(ctx, app.TenantID, "user.external.signed_up", m, u.ID, map[string]string{"provider": p.Provider, "client_id": app.ClientID})
	if p.Generic() {
		s.notifyExternalSignUp(ctx, u, p)
	}
	return s.afterFirstFactor(ctx, app, u, m, externalFactor)
}

// externalRefused audits a refusal of the rules that follow the first factor
// (a lock, a disabled user, an email not verified) with its code as the
// reason. Asking for the second step, or for enrolment, is not a refusal,
// nor is an internal error.
func (s *Service) externalRefused(ctx context.Context, app *domain.Application, m Meta, userID string, err error) {
	var de *domain.Error
	if errors.As(err, &de) && !errors.Is(err, domain.ErrMFARequired) && !errors.Is(err, domain.ErrMFAEnrollmentRequired) {
		s.externalFailed(ctx, app, m, userID, de.Code)
	}
}

// externalFailed audits a refused social sign-in. reason is a fixed token.
func (s *Service) externalFailed(ctx context.Context, app *domain.Application, m Meta, targetID, reason string) {
	s.audit(ctx, app.TenantID, "user.external.failed", m, targetID, map[string]string{"reason": reason, "client_id": app.ClientID})
}
