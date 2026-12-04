package sqlstore

import (
	"context"
	"errors"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

// ReserveIdempotencyKey relies on the primary key: of several INSERTs of one
// ID exactly one succeeds. If the ID is taken, a single conditional UPDATE
// replaces an abandoned or expired record, so of several requests taking it
// over exactly one matches the row; the others then read the winner's
// record. If the record is released between the INSERT and the read, the
// whole step is tried again; if that keeps happening, it gives up with
// domain.ErrConflict.
func (s *Store) ReserveIdempotencyKey(ctx context.Context, r *domain.IdempotencyRecord, now time.Time) (*domain.IdempotencyRecord, error) {
	for attempt := 1; ; attempt++ {
		// PostgreSQL and SQLite skip a taken ID without an error, so that a
		// replay does not write a duplicate-key error to the server log.
		// MySQL's INSERT IGNORE would also hide other errors, so MySQL uses a
		// plain INSERT and its duplicate-key error.
		query := `INSERT INTO idempotency_keys (id, fingerprint, state, token, resource_id, lease_until,
			created_at, expires_at) VALUES (?,?,?,?,?,?,?,?)`
		if !s.mysql {
			query += " ON CONFLICT (id) DO NOTHING"
		}
		inserted, err := s.exec(ctx, query,
			r.ID, r.Fingerprint, r.State, r.Token, r.ResourceID, ms(r.LeaseUntil), ms(r.CreatedAt), ms(r.ExpiresAt))
		switch {
		case err == nil && inserted > 0:
			return nil, nil
		case err != nil && !errors.Is(err, domain.ErrConflict):
			return nil, err
		}
		n, err := s.exec(ctx, `UPDATE idempotency_keys SET fingerprint = ?, state = ?, token = ?, resource_id = ?,
			lease_until = ?, created_at = ?, expires_at = ?
			WHERE id = ? AND ((state = ? AND lease_until < ?) OR expires_at < ?)`,
			r.Fingerprint, r.State, r.Token, r.ResourceID, ms(r.LeaseUntil), ms(r.CreatedAt), ms(r.ExpiresAt),
			r.ID, domain.IdempotencyPending, ms(now), ms(now))
		if err != nil {
			return nil, err
		}
		if n > 0 {
			return nil, nil
		}
		existing, err := s.getIdempotencyRecord(ctx, r.ID)
		if !errors.Is(err, domain.ErrNotFound) {
			return existing, err
		}
		if attempt == maxAttempts {
			return nil, domain.ErrConflict
		}
	}
}

func (s *Store) getIdempotencyRecord(ctx context.Context, id string) (*domain.IdempotencyRecord, error) {
	var r domain.IdempotencyRecord
	var lease, created, expires int64
	err := s.db.QueryRowContext(ctx, s.q(`SELECT id, fingerprint, state, token, resource_id, lease_until, created_at,
		expires_at FROM idempotency_keys WHERE id = ?`), id).
		Scan(&r.ID, &r.Fingerprint, &r.State, &r.Token, &r.ResourceID, &lease, &created, &expires)
	if err != nil {
		return nil, mapErr(err)
	}
	r.LeaseUntil, r.CreatedAt, r.ExpiresAt = fromMs(lease), fromMs(created), fromMs(expires)
	return &r, nil
}

func (s *Store) CompleteIdempotencyKey(ctx context.Context, id, token, resourceID string) error {
	n, err := s.exec(ctx, "UPDATE idempotency_keys SET state = ?, resource_id = ? WHERE id = ? AND state = ? AND token = ?",
		domain.IdempotencyDone, resourceID, id, domain.IdempotencyPending, token)
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrStale
	}
	return nil
}

func (s *Store) ReleaseIdempotencyKey(ctx context.Context, id, token string) error {
	_, err := s.exec(ctx, "DELETE FROM idempotency_keys WHERE id = ? AND state = ? AND token = ?",
		id, domain.IdempotencyPending, token)
	return err
}
