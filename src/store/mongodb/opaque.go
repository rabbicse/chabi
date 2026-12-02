package mongostore

import (
	"context"
	"errors"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// Placeholders until the OPAQUE storage is written.
func (s *Store) SetOPAQUERecord(context.Context, *domain.OPAQUERecord, time.Time) error {
	return errors.New("opaque: not implemented yet")
}

func (s *Store) GetOPAQUERecord(context.Context, string, string) (*domain.OPAQUERecord, error) {
	return nil, errors.New("opaque: not implemented yet")
}

func (s *Store) CreateOPAQUELogin(context.Context, *domain.OPAQUELogin) error {
	return errors.New("opaque: not implemented yet")
}

func (s *Store) ConsumeOPAQUELogin(context.Context, string, time.Time) (*domain.OPAQUELogin, error) {
	return nil, errors.New("opaque: not implemented yet")
}
