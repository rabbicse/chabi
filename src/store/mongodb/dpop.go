package mongostore

import (
	"context"
	"time"
)

// dpopProofDoc records a DPoP proof that has been used.
type dpopProofDoc struct {
	ID        string    `bson:"_id"`
	ExpiresAt time.Time `bson:"expires_at"`
}

// UseDPoPProof relies on the unique _id: of several inserts of one proof
// exactly one succeeds, and the others get domain.ErrConflict. It must stay an
// insert, never an upsert. A proof has no parent record, so it needs no
// insertChild.
func (s *Store) UseDPoPProof(ctx context.Context, id string, expiresAt time.Time) error {
	return insert(ctx, s.dpopProofs, &dpopProofDoc{ID: id, ExpiresAt: expiresAt})
}
