package service

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/jwt"
)

func hasScope(scope, want string) bool {
	for _, s := range strings.Fields(scope) {
		if s == want {
			return true
		}
	}
	return false
}

// issueIDToken mints an OpenID Connect ID token (OIDC Core section 2) for a
// code that was requested with the openid scope. The email and profile scopes
// decide which user claims it carries. It has the same lifetime as the access
// token and is marked token_use=id so APIs can refuse it.
func (s *Service) issueIDToken(app *domain.Application, u *domain.User, sess *domain.Session, ac *domain.AuthorizationCode, accessToken string) (string, error) {
	now := s.now()
	signer := s.keys.Signer(s.opt.IDTokenAlg)
	atHash, ok := signer.Algorithm.HalfHash(accessToken)
	if !ok {
		return "", jwt.ErrAlgorithm
	}
	// auth_time and amr are those of the stored session (authTimeOf, amrOf).
	c := jwt.Claims{
		Issuer: s.opt.Issuer, Subject: u.ID, Audience: jwt.Audience{app.ClientID},
		ExpiresAt: now.Add(time.Duration(app.AccessTokenTTL) * time.Second).Unix(), IssuedAt: now.Unix(),
		ID: security.NewID(), SessionID: sess.ID, TokenUse: jwt.UseID,
		Nonce: ac.Nonce, AuthTime: authTimeOf(sess).Unix(), AMR: amrOf(sess.AuthMethods), AccessTokenHash: atHash,
	}
	if hasScope(ac.Scope, "email") {
		verified := u.EmailVerified
		c.Email, c.EmailVerified = u.Email, &verified
	}
	if hasScope(ac.Scope, "profile") {
		c.Name = u.Name
	}
	return s.signToken(signer, c)
}

// IDTokenAlg is the algorithm that signs ID tokens.
func (s *Service) IDTokenAlg() jwt.Algorithm { return s.opt.IDTokenAlg }

// UserInfo is the OpenID Connect userinfo response.
type UserInfo struct {
	Subject       string `json:"sub"`
	Email         string `json:"email,omitempty"`
	EmailVerified *bool  `json:"email_verified,omitempty"`
	Name          string `json:"name,omitempty"`
	// Fields are the values, by name, of the user fields that the application
	// lists in token_fields. OpenID Connect defines no such claim.
	Fields map[string]json.RawMessage `json:"fields,omitempty"`
}

// UserInfo returns the claims about the user behind an access token as they are
// now. The fields are those that the token's own application lists now.
func (s *Service) UserInfo(ctx context.Context, p *Principal) (*UserInfo, error) {
	u, err := s.store.GetUser(ctx, p.TenantID, p.UserID)
	if err != nil {
		return nil, err
	}
	verified := u.EmailVerified
	info := &UserInfo{Subject: u.ID, Email: u.Email, EmailVerified: &verified, Name: u.Name}
	if len(u.Fields) == 0 {
		return info, nil
	}
	app, err := s.store.GetApplicationByClientID(ctx, p.ClientID)
	if errors.Is(err, domain.ErrNotFound) {
		return info, nil
	}
	if err != nil {
		return nil, err
	}
	if info.Fields, err = s.tokenFields(ctx, app, u); err != nil {
		return nil, err
	}
	return info, nil
}
