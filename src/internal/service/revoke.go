package service

import (
	"context"
	"errors"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
)

// HintAccessToken is the one token_type_hint that changes the order of the
// lookup in RevokeToken. Every other value is ignored.
const HintAccessToken = "access_token"

var errTokenRequired = domain.E(domain.KindInvalid, "invalid_request", "token is required")

// RevokeToken ends the session behind a refresh token or an access token of
// the application. The refresh chain is dead from then on, and Chabi's own
// API and introspection refuse the session's access tokens.
//
// A token that is unknown, malformed or forged, or that belongs to another
// application or tenant, is answered with success and changes nothing, so
// the call cannot be used to find out which tokens exist. An expired access
// token also revokes nothing: revoke the refresh token to end a session
// reliably. A client-credentials token has no session; its own application
// is told unsupported_token_type, and nobody else is.
//
// The hint only orders the lookup. It never decides the outcome.
func (s *Service) RevokeToken(ctx context.Context, app *domain.Application, token, hint string, m Meta) error {
	if token == "" {
		return errTokenRequired
	}
	lookups := []func(context.Context, *domain.Application, string, Meta) (bool, error){
		s.revokeByRefreshToken, s.revokeByAccessToken,
	}
	if hint == HintAccessToken {
		lookups[0], lookups[1] = lookups[1], lookups[0]
	}
	for _, lookup := range lookups {
		if found, err := lookup(ctx, app, token, m); found || err != nil {
			return err
		}
	}
	return nil
}

// revokeByRefreshToken reports found once the token is a stored refresh
// token, whoever it belongs to: the lookup stops there.
func (s *Service) revokeByRefreshToken(ctx context.Context, app *domain.Application, token string, m Meta) (found bool, err error) {
	t, err := s.store.GetRefreshTokenByHash(ctx, security.HashToken(token))
	if errors.Is(err, domain.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	sess, err := s.store.GetSession(ctx, t.SessionID)
	if errors.Is(err, domain.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return true, err
	}
	// Only the application the token was issued to can revoke it.
	if sess.ApplicationID != app.ID {
		return true, nil
	}
	return true, s.revokeForToken(ctx, app, sess, "refresh_token", m)
}

// revokeByAccessToken reports found once the token is an access token that
// Chabi signed and that has not expired.
func (s *Service) revokeByAccessToken(ctx context.Context, app *domain.Application, token string, m Meta) (found bool, err error) {
	c, err := s.verifyJWT(token)
	if err != nil {
		return false, nil
	}
	// The owner is checked before anything is said about the token, so that
	// another application cannot learn that it is a client-credentials token.
	if c.TenantID != app.TenantID || c.ClientID != app.ClientID {
		return true, nil
	}
	if c.SessionID == "" {
		return true, domain.ErrUnsupportedTokenType
	}
	sess, err := s.store.GetSession(ctx, c.SessionID)
	if errors.Is(err, domain.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return true, err
	}
	// The session must be the one the token describes.
	if sess.ApplicationID != app.ID || sess.UserID != c.Subject || sess.TenantID != c.TenantID {
		return true, nil
	}
	return true, s.revokeForToken(ctx, app, sess, "access_token", m)
}

// revokeForToken revokes the session and records who did it. The token, its
// hash and its jti are never part of the event.
func (s *Service) revokeForToken(ctx context.Context, app *domain.Application, sess *domain.Session, tokenType string, m Meta) error {
	if sess.RevokedAt != nil {
		return nil
	}
	err := s.store.RevokeSession(ctx, sess.ID, s.now())
	// The session was deleted after it was read. That is a session that is
	// gone: success, and no event, because nothing was revoked.
	if errors.Is(err, domain.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	m.ActorType, m.ActorID = "application", app.ClientID
	s.audit(ctx, sess.TenantID, "token.revoked", m, sess.UserID, map[string]string{"session_id": sess.ID, "token_type": tokenType})
	return nil
}
