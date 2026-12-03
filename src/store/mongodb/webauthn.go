package mongostore

import (
	"context"
	"errors"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// The WebAuthn methods are not implemented yet.

func (s *Store) CreateWebAuthnCredential(ctx context.Context, c *domain.WebAuthnCredential) error {
	return errors.New("not implemented")
}

func (s *Store) ListWebAuthnCredentials(ctx context.Context, tenantID, userID, mfaID string) ([]*domain.WebAuthnCredential, error) {
	return nil, errors.New("not implemented")
}

func (s *Store) GetWebAuthnCredential(ctx context.Context, tenantID, userID, mfaID, rpID string, credentialID []byte) (*domain.WebAuthnCredential, error) {
	return nil, errors.New("not implemented")
}

func (s *Store) DeleteWebAuthnCredential(ctx context.Context, tenantID, userID, id string) error {
	return errors.New("not implemented")
}

func (s *Store) UseWebAuthnCredential(ctx context.Context, tenantID, userID, id string, oldCount, newCount uint32, at time.Time) error {
	return errors.New("not implemented")
}

func (s *Store) CreateWebAuthnChallenge(ctx context.Context, c *domain.WebAuthnChallenge) error {
	return errors.New("not implemented")
}

func (s *Store) ConsumeWebAuthnChallenge(ctx context.Context, id string, at time.Time) (*domain.WebAuthnChallenge, error) {
	return nil, errors.New("not implemented")
}
