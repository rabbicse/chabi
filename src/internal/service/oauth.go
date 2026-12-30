package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
)

// AuthorizationCodeTTL is how long a code may sit between the redirect and
// the token request. RFC 6749 recommends at most ten minutes; one is plenty
// for a redirect and limits the window in which a leaked code is useful.
const AuthorizationCodeTTL = 60 * time.Second

var (
	// A PKCE S256 challenge is the base64url of a SHA-256 digest: 43 characters.
	challengeRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	// RFC 7636 section 4.1: 43-128 characters from the unreserved set.
	verifierRe = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
)

// AuthorizeRequest is a parsed authorization request (RFC 6749 section 4.1.1
// with the PKCE parameters of RFC 7636).
type AuthorizeRequest struct {
	ClientID            string
	RedirectURI         string
	ResponseType        string
	State               string
	Scope               string
	CodeChallenge       string
	CodeChallengeMethod string
	// Nonce is the OpenID Connect nonce, echoed in the ID token.
	Nonce string
	// Prompt is OpenID Connect's space-separated list of prompt values.
	Prompt string
	// MaxAge is OpenID Connect's max_age in seconds, or nil if it was not sent.
	// Any age is met, because every request signs the user in again.
	MaxAge *int64
}

// AuthorizeClient resolves the application and checks the redirect URI by
// exact string comparison. If this fails the user must NOT be redirected: the
// redirect target itself is what could not be trusted.
func (s *Service) AuthorizeClient(ctx context.Context, req AuthorizeRequest) (*domain.Application, error) {
	app, err := s.lookup.GetApplicationByClientID(ctx, req.ClientID)
	if errors.Is(err, domain.ErrNotFound) || req.ClientID == "" {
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
	if req.RedirectURI == "" || !containsString(app.RedirectURIs, req.RedirectURI) {
		return nil, domain.ErrInvalidRedirectURI
	}
	return app, nil
}

// AuthorizeClientID resolves an active application of an active tenant by
// client ID without checking any redirect URI.
func (s *Service) AuthorizeClientID(ctx context.Context, clientID string) (*domain.Application, error) {
	app, err := s.lookup.GetApplicationByClientID(ctx, clientID)
	if errors.Is(err, domain.ErrNotFound) || clientID == "" {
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
	return app, nil
}

// ValidateAuthorizeRequest checks the parts of a request whose failure is
// reported back to the application through the redirect. PKCE with S256 is
// mandatory for every client, confidential ones included, and the "plain"
// method is refused: it offers no protection if the challenge is observed.
func ValidateAuthorizeRequest(req AuthorizeRequest) (oauthError, description string) {
	if code, desc := validateRequestShape(req); code != "" {
		return code, desc
	}
	return validatePrompt(strings.Fields(req.Prompt))
}

// validateRequestShape is every check of ValidateAuthorizeRequest except
// prompt, whose meaning differs for single sign-on.
func validateRequestShape(req AuthorizeRequest) (oauthError, description string) {
	switch {
	case req.ResponseType != "code":
		return "unsupported_response_type", "only response_type=code is supported"
	case req.CodeChallenge == "":
		return "invalid_request", "code_challenge is required (PKCE)"
	case req.CodeChallengeMethod != "S256":
		return "invalid_request", "code_challenge_method must be S256"
	case !challengeRe.MatchString(req.CodeChallenge):
		return "invalid_request", "code_challenge must be a base64url-encoded SHA-256 digest"
	case len(req.State) > 512 || len(req.Scope) > 512 || len(req.Nonce) > 512 || len(req.Prompt) > 512:
		return "invalid_request", "state, scope, nonce and prompt must be at most 512 characters"
	case req.MaxAge != nil && *req.MaxAge < 0:
		return "invalid_request", "max_age must be 0 or more"
	}
	return "", ""
}

// validatePrompt applies OpenID Connect Core section 3.1.2.1. Every request
// signs the user in again, with details that they enter, so login and
// select_account are always met. Unknown values are ignored, as it recommends.
func validatePrompt(prompts []string) (oauthError, description string) {
	switch {
	case containsString(prompts, "none") && len(prompts) > 1:
		return "invalid_request", "prompt=none cannot be used with other values"
	case containsString(prompts, "none"):
		// There is never an earlier sign-in to use. The caller must not try any
		// credentials that came with the request.
		return "login_required", "Chabi keeps no browser session, so the user must sign in"
	case containsString(prompts, "consent"):
		return "consent_required", "Chabi cannot ask for consent"
	}
	return "", ""
}

// Authorization is the outcome of a successful authorization request: the
// single-use code and the redirect URI it is bound to.
type Authorization struct {
	Code string `json:"code"`
	// State is the request's state, echoed so the caller can match the answer.
	State string `json:"state,omitempty"`
	// RedirectURI is the registered redirect URI the code is bound to.
	RedirectURI string `json:"redirect_uri"`
	// RedirectTo is RedirectURI with code, state and iss (RFC 9207) appended:
	// the complete authorization response of RFC 6749 section 4.1.2.
	RedirectTo string `json:"redirect_to"`
	// ExpiresIn is the code's lifetime in seconds.
	ExpiresIn int64  `json:"expires_in"`
	Issuer    string `json:"iss"`
	// Device is the device the code's session is on.
	Device *DeviceGrant `json:"device,omitempty"`
	// RecoveryCodes is set only by a sign-in that finished enrolment: the
	// new recovery codes, shown this once.
	RecoveryCodes []string `json:"recovery_codes,omitempty"`
}

// RedirectURL appends params, the request's state and the issuer (RFC 9207,
// which lets a client of several authorization servers detect a mix-up) to
// the request's redirect URI. Only call it once AuthorizeClient has accepted
// that URI.
func (s *Service) RedirectURL(req AuthorizeRequest, params url.Values) (string, error) {
	u, err := url.Parse(req.RedirectURI)
	if err != nil {
		return "", domain.ErrInvalidRedirectURI
	}
	q := u.Query()
	for k := range params {
		q.Set(k, params.Get(k))
	}
	if req.State != "" {
		q.Set("state", req.State)
	}
	q.Set("iss", s.opt.Issuer)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// AuthorizeWithPassword is the whole authorization request as one call, for
// applications that collect the user's credentials themselves (Chabi serves
// no pages): it checks the application
// and redirect URI, the request (PKCE is mandatory) and the user's
// credentials, and returns the authorization code.
//
// origin is the browser's Origin header, empty for other callers. A browser
// may only call from an origin registered on the application, so a page on
// another site cannot use a visitor's browser to try passwords.
//
// Every failure is a domain.Error; nothing is redirected. An invalid request
// carries the OAuth error code (invalid_request, unsupported_response_type)
// as its Code.
//
// For a user with MFA, it returns ErrMFARequired, and AuthorizeWithMFA finishes
// the sign-in.
func (s *Service) AuthorizeWithPassword(ctx context.Context, req AuthorizeRequest, email, password, origin string, m Meta) (*Authorization, error) {
	return s.authorize(ctx, req, origin, func(app *domain.Application) (*domain.User, Meta, error) {
		return s.verifyCredentials(ctx, app, email, password, m)
	})
}

// issueCode returns a single-use authorization code for sess, a session just
// opened for a user who has completed every sign-in step, bound to the
// application, redirect URI and PKCE challenge. The caller has already validated app and req.
func (s *Service) issueCode(ctx context.Context, app *domain.Application, req AuthorizeRequest, u *domain.User, sess *domain.Session, m Meta) (string, error) {
	return s.issueCodeFor(ctx, app, req, u, sess, "authorization_code", m)
}

// issueCodeFor is issueCode with the flow named in the audit event.
func (s *Service) issueCodeFor(ctx context.Context, app *domain.Application, req AuthorizeRequest, u *domain.User, sess *domain.Session, flow string, m Meta) (string, error) {
	now := s.now()
	code := security.NewToken("chc_")
	if err := s.store.CreateAuthorizationCode(ctx, &domain.AuthorizationCode{
		ID: security.NewID(), CodeHash: security.HashToken(code), TenantID: u.TenantID, ApplicationID: app.ID,
		UserID: u.ID, SessionID: sess.ID, RedirectURI: req.RedirectURI, CodeChallenge: req.CodeChallenge,
		Scope: req.Scope, Nonce: req.Nonce, CreatedAt: now, ExpiresAt: now.Add(AuthorizationCodeTTL),
	}); err != nil {
		return "", err
	}
	md := map[string]string{"session_id": sess.ID, "client_id": app.ClientID, "flow": flow}
	if m.method != "" {
		md["method"] = m.method
	}
	s.audit(ctx, u.TenantID, "user.login.succeeded", m, u.ID, md)
	return code, nil
}

// ExchangeCode redeems an authorization code for tokens (RFC 6749 section
// 4.1.3) after checking the PKCE verifier (RFC 7636 section 4.6).
//
// Every failure answers invalid_grant without saying which check failed. A
// code presented twice revokes the session it opened, as the RFC advises,
// because a replay means the code leaked.
func (s *Service) ExchangeCode(ctx context.Context, app *domain.Application, code, redirectURI, verifier string, m Meta) (*Tokens, string, error) {
	return s.exchangeCode(ctx, app, code, redirectURI, verifier, false, m)
}

// exchangeCode does the work of ExchangeCode. legacy selects which kind of
// code is acceptable: the standard endpoint only redeems codes that carry a
// PKCE challenge, and the tutorial-compatibility endpoint only redeems codes
// issued without one. Neither can redeem the other's.
func (s *Service) exchangeCode(ctx context.Context, app *domain.Application, code, redirectURI, verifier string, legacy bool, m Meta) (*Tokens, string, error) {
	if code == "" {
		return nil, "", domain.ErrInvalidGrant
	}
	// A proof that is missing or does not verify is refused below, unless the
	// code was used already.
	proofErr := s.checkIssuance(app, m)
	now := s.now()
	redeemable := func(ac *domain.AuthorizationCode) bool {
		matches := (ac.CodeChallenge == "") == legacy
		if matches && !legacy {
			matches = verifyPKCE(verifier, ac.CodeChallenge)
		}
		return matches && now.Before(ac.ExpiresAt) && ac.RedirectURI == redirectURI
	}
	// Before the code is spent. A used code of this application goes on to
	// revoke its session whatever the proof: it means the code leaked. A proof
	// is recorded only for a code this request can redeem, so that a junk one
	// writes nothing, and a replayed one spends nothing. The roles and fields that
	// the token carries are read here too, so that a failed read spends nothing,
	// but only if app lists fields or a proof was sent: for any other request a
	// failed read of the roles, after the code is spent, still costs the code.
	var g *grants
	if proofErr != nil || m.DPoP.Sent() || len(app.TokenFields) > 0 {
		ac, err := s.store.GetAuthorizationCode(ctx, security.HashToken(code))
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return nil, "", err
		}
		ours := err == nil && ac.ApplicationID == app.ID
		switch {
		case proofErr != nil:
			if !ours || ac.UsedAt == nil {
				return nil, "", proofErr
			}
		case ours && ac.UsedAt == nil && redeemable(ac):
			u, err := s.store.GetUser(ctx, ac.TenantID, ac.UserID)
			if err != nil && !errors.Is(err, domain.ErrNotFound) {
				return nil, "", err
			}
			if err == nil {
				if g, err = s.grantsOf(ctx, app, u); err != nil {
					return nil, "", err
				}
			}
			if _, err := s.issuanceKey(ctx, app, m, ""); err != nil {
				return nil, "", err
			}
		}
	}
	ac, reused, err := s.store.ConsumeAuthorizationCode(ctx, security.HashToken(code), now)
	if errors.Is(err, domain.ErrNotFound) {
		return nil, "", domain.ErrInvalidGrant
	}
	if err != nil {
		return nil, "", err
	}
	m.ActorType, m.ActorID = "user", ac.UserID
	if ac.ApplicationID != app.ID {
		return nil, "", domain.ErrInvalidGrant
	}
	if reused {
		if err := s.store.RevokeSession(ctx, ac.SessionID, now); err != nil && !errors.Is(err, domain.ErrNotFound) {
			return nil, "", err
		}
		s.audit(ctx, ac.TenantID, "code.reuse_detected", m, ac.UserID, map[string]string{"session_id": ac.SessionID})
		// The same answer as for a code that does not exist.
		if proofErr != nil {
			return nil, "", proofErr
		}
		return nil, "", domain.ErrInvalidGrant
	}
	if !redeemable(ac) {
		// The code is spent either way; a wrong verifier does not get a second try.
		_ = s.store.RevokeSession(ctx, ac.SessionID, now)
		return nil, "", domain.ErrInvalidGrant
	}
	sess, err := s.store.GetSession(ctx, ac.SessionID)
	if errors.Is(err, domain.ErrNotFound) || (err == nil && !sess.Active(now)) {
		return nil, "", domain.ErrInvalidGrant
	}
	if err != nil {
		return nil, "", err
	}
	if err := s.checkSSOLink(ctx, sess); errors.Is(err, errSSOEnded) {
		return nil, "", domain.ErrInvalidGrant
	} else if err != nil {
		return nil, "", err
	}
	if err := s.checkSessionPolicy(ctx, sess); errors.Is(err, errPolicyUnmet) {
		return nil, "", domain.ErrInvalidGrant
	} else if err != nil {
		return nil, "", err
	}
	u, err := s.store.GetUser(ctx, ac.TenantID, ac.UserID)
	if errors.Is(err, domain.ErrNotFound) || (err == nil && u.Status != domain.StatusActive) {
		return nil, "", domain.ErrInvalidGrant
	}
	if err != nil {
		return nil, "", err
	}
	// The code is spent. If the user's grants have grown too large since it
	// was issued, or are too large only for a token bound to this request's
	// key, its session can never be used, so it is ended.
	refused := func(err error) (*Tokens, string, error) {
		if errors.Is(err, domain.ErrTokenTooLarge) {
			s.auditRefusal(ctx, app, u, m, err)
			if rerr := s.store.RevokeSession(ctx, ac.SessionID, now); rerr != nil && !errors.Is(rerr, domain.ErrNotFound) {
				return nil, "", rerr
			}
		}
		return nil, "", err
	}
	tokens, err := s.issueTokens(ctx, app, u, sess, m, "", g)
	if err != nil {
		return refused(err)
	}
	if hasScope(ac.Scope, "openid") {
		if tokens.IDToken, err = s.issueIDToken(app, u, sess, ac, tokens.AccessToken); err != nil {
			return refused(err)
		}
	}
	s.audit(ctx, ac.TenantID, "token.code_exchanged", m, ac.UserID,
		s.bindingMetadata(ctx, map[string]string{"session_id": sess.ID}, m, tokens))
	return tokens, ac.Scope, nil
}

// GrantError is how every transport reports a failed token request
// (authorization_code or refresh_token grant): RFC 6749 section 5.2 has one
// code, invalid_grant, for every unusable grant, and Chabi gives no hint
// about which check failed (unknown, expired, replayed, wrong verifier or
// redirect URI, reused refresh token). Internal errors pass through
// unchanged so they are logged and masked as usual. So does a refused DPoP
// proof, which is about the request and not the grant.
func GrantError(err error) error {
	if errors.Is(err, domain.ErrInvalidDPoPProof) {
		return err
	}
	var de *domain.Error
	// ErrTokenTooLarge is not about the grant, and is only reached with a
	// good one: hiding it would leave nobody able to tell what to change.
	if errors.As(err, &de) && de.Kind != domain.KindInternal && de.Code != domain.ErrTokenTooLarge.Code {
		return domain.ErrInvalidGrant
	}
	return err
}

// verifyPKCE checks BASE64URL(SHA256(verifier)) == challenge in constant time.
func verifyPKCE(verifier, challenge string) bool {
	if !verifierRe.MatchString(verifier) {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	return security.ConstantTimeEqual(base64.RawURLEncoding.EncodeToString(sum[:]), challenge)
}
