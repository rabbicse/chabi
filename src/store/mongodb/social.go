package mongostore

import (
	"context"
	"errors"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// Stubs; the social login store comes in a later change.
var errSocialNotImplemented = errors.New("not implemented")

func (s *Store) PutIdentityProvider(context.Context, *domain.IdentityProvider) error {
	return errSocialNotImplemented
}

func (s *Store) GetIdentityProvider(context.Context, string, string) (*domain.IdentityProvider, error) {
	return nil, errSocialNotImplemented
}

func (s *Store) ListIdentityProviders(context.Context, string) ([]*domain.IdentityProvider, error) {
	return nil, errSocialNotImplemented
}

func (s *Store) DeleteIdentityProvider(context.Context, string, string) error {
	return errSocialNotImplemented
}

func (s *Store) CreateExternalIdentity(context.Context, *domain.ExternalIdentity) error {
	return errSocialNotImplemented
}

func (s *Store) GetExternalIdentity(context.Context, string, string, string) (*domain.ExternalIdentity, error) {
	return nil, errSocialNotImplemented
}

func (s *Store) ListExternalIdentities(context.Context, string, string) ([]*domain.ExternalIdentity, error) {
	return nil, errSocialNotImplemented
}

func (s *Store) UseExternalIdentity(context.Context, string, string, string, time.Time) error {
	return errSocialNotImplemented
}

func (s *Store) DeleteExternalIdentity(context.Context, string, string, string) error {
	return errSocialNotImplemented
}

func (s *Store) CreateExternalLogin(context.Context, *domain.ExternalLogin) error {
	return errSocialNotImplemented
}

func (s *Store) ConsumeExternalLogin(context.Context, string, time.Time) (*domain.ExternalLogin, error) {
	return nil, errSocialNotImplemented
}
