package sqlstore

import (
	"context"
	"time"
)

// UseDPoPProof is a plain insert: the primary key lets exactly one caller in,
// and the others get domain.ErrConflict.
func (s *Store) UseDPoPProof(ctx context.Context, id string, expiresAt time.Time) error {
	_, err := s.exec(ctx, "INSERT INTO dpop_proofs (id, expires_at) VALUES (?, ?)", id, ms(expiresAt))
	return err
}
