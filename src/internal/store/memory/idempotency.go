package memory

import (
	"context"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

func cloneIdempotencyRecord(r *domain.IdempotencyRecord) *domain.IdempotencyRecord {
	c := *r
	return &c
}

// replaceable reports whether a reservation at now may replace r: an
// abandoned pending record, or any record past its expiry.
func replaceable(r *domain.IdempotencyRecord, now time.Time) bool {
	return (r.State == domain.IdempotencyPending && r.LeaseUntil.Before(now)) || r.ExpiresAt.Before(now)
}

func (s *Store) ReserveIdempotencyKey(_ context.Context, r *domain.IdempotencyRecord, now time.Time) (*domain.IdempotencyRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if x := s.idempotency[r.ID]; x != nil && !replaceable(x, now) {
		return cloneIdempotencyRecord(x), nil
	}
	s.idempotency[r.ID] = cloneIdempotencyRecord(r)
	return nil, nil
}

func (s *Store) CompleteIdempotencyKey(_ context.Context, id, token, resourceID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.idempotency[id]
	if x == nil || x.State != domain.IdempotencyPending || x.Token != token {
		return store.ErrStale
	}
	x.State, x.ResourceID = domain.IdempotencyDone, resourceID
	return nil
}

func (s *Store) ReleaseIdempotencyKey(_ context.Context, id, token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if x := s.idempotency[id]; x != nil && x.State == domain.IdempotencyPending && x.Token == token {
		delete(s.idempotency, id)
	}
	return nil
}

// deleteExpiredIdempotencyLocked deletes records that expired before the
// cutoff, done or not, and returns how many.
func (s *Store) deleteExpiredIdempotencyLocked(before time.Time) int {
	n := 0
	for id, r := range s.idempotency {
		if r.ExpiresAt.Before(before) {
			delete(s.idempotency, id)
			n++
		}
	}
	return n
}
