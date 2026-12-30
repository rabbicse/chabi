package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/jwt"
)

// A token longer than jwt.MaxTokenBytes is refused by Chabi's own
// verification, so none is issued: signToken is how every token is signed.
// The other checks here ask the same question earlier, before a sign-in or a
// refresh changes anything.

// grants are what the access token of a user for one application says beyond who
// they are: what they may do, and the fields that the application lists.
type grants struct {
	roles, perms []string
	fields       map[string]json.RawMessage // by name; nil when there are none
}

// grantsOf reads them now. app is the application that the token is for.
func (s *Service) grantsOf(ctx context.Context, app *domain.Application, u *domain.User) (*grants, error) {
	roles, perms, err := s.rolesOf(ctx, u.TenantID, u.ID)
	if err != nil {
		return nil, err
	}
	fields, err := s.tokenFields(ctx, app, u)
	if err != nil {
		return nil, err
	}
	return &grants{roles: roles, perms: perms, fields: fields}, nil
}

// accessClaims are the claims of a user's access token for sess. cnf is nil
// for a bearer token.
func (s *Service) accessClaims(app *domain.Application, u *domain.User, sess *domain.Session, g *grants, cnf *jwt.Confirmation, now time.Time) jwt.Claims {
	return jwt.Claims{
		Issuer: s.opt.Issuer, Subject: u.ID, Audience: jwt.Audience{app.ClientID},
		ExpiresAt: now.Add(time.Duration(app.AccessTokenTTL) * time.Second).Unix(), NotBefore: now.Unix(), IssuedAt: now.Unix(),
		ID: security.NewID(), SessionID: sess.ID, TenantID: u.TenantID, ClientID: app.ClientID,
		Email: u.Email, Roles: g.roles, Permissions: g.perms, Fields: g.fields, TokenUse: jwt.UseAccess,
		AuthTime: authTimeOf(sess).Unix(), AMR: amrOf(sess.AuthMethods), Confirmation: cnf,
	}
}

// sizedBinding is a cnf claim as long as that of every bound token: a
// thumbprint is a SHA-256 hash in base64url.
var sizedBinding = &jwt.Confirmation{JKT: base64.RawURLEncoding.EncodeToString(make([]byte, sha256.Size))}

// checkTokenFits refuses with domain.ErrTokenTooLarge, and audits it, if the
// access token of a session of u opened now, with these authentication
// methods, would be too long. The cnf claim counts if the request sent a DPoP
// proof or the application requires one: its token is then bound or not issued.
// The proof itself is not read. An authorization code may still be exchanged
// with a proof that its request did not have, so exchangeCode can refuse too.
// It changes nothing else. g may be nil; the
// grants it read are returned, so that the token can be made from exactly
// what was checked. A sign-in that goes on to use something up keeps them, so
// that roles added meanwhile cannot refuse it half way.
//
// app is the application the user signs in to. In a shared sign-in the token is
// for another one, m.tokenFor, which is then checked in its place.
func (s *Service) checkTokenFits(ctx context.Context, app *domain.Application, u *domain.User, methods []string, g *grants, m Meta) (*grants, error) {
	if m.tokenFor != nil {
		app = m.tokenFor
	}
	if g == nil {
		var err error
		if g, err = s.grantsOf(ctx, app, u); err != nil {
			return nil, err
		}
	}
	now := s.now()
	// Every ID has the same length, so a new one stands in for the session's.
	sess := &domain.Session{ID: security.NewID(), AuthTime: now, AuthMethods: methods}
	var cnf *jwt.Confirmation
	if m.DPoP.Sent() || app.RequireDPoP {
		cnf = sizedBinding
	}
	err := tokenError(s.keys.Signer(s.opt.AccessTokenAlg).Check(s.accessClaims(app, u, sess, g, cnf, now)))
	s.auditRefusal(ctx, app, u, m, err)
	return g, err
}

// auditRefusal records that a user's token was too large to issue, if err
// says so. The event carries none of the token's claims.
func (s *Service) auditRefusal(ctx context.Context, app *domain.Application, u *domain.User, m Meta, err error) {
	if !errors.Is(err, domain.ErrTokenTooLarge) {
		return
	}
	m.ActorType, m.ActorID = "user", u.ID
	s.auditTooLarge(ctx, app, u.ID, m)
}

func (s *Service) auditTooLarge(ctx context.Context, app *domain.Application, targetID string, m Meta) {
	s.audit(ctx, app.TenantID, "token.refused", m, targetID,
		map[string]string{"reason": domain.ErrTokenTooLarge.Code, "client_id": app.ClientID})
}

// signToken signs c, or refuses with domain.ErrTokenTooLarge.
func (s *Service) signToken(signer jwt.Signer, c jwt.Claims) (string, error) {
	token, err := signer.Sign(c)
	return token, tokenError(err)
}

func tokenError(err error) error {
	if errors.Is(err, jwt.ErrTooLarge) {
		return domain.ErrTokenTooLarge
	}
	return err
}
