package memory

import (
	"context"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
)

func (s *Store) UseDPoPProof(_ context.Context, id string, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.dpopProofs[id]; ok {
		return domain.ErrConflict
	}
	s.dpopProofs[id] = expiresAt
	return nil
}

// deleteExpiredDPoPProofsLocked deletes records of proofs that expired before
// the cutoff and returns how many.
func (s *Store) deleteExpiredDPoPProofsLocked(before time.Time) int {
	n := 0
	for id, expires := range s.dpopProofs {
		if expires.Before(before) {
			delete(s.dpopProofs, id)
			n++
		}
	}
	return n
}
