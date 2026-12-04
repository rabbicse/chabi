package mongostore

import (
	"context"
	"errors"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readconcern"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

type idempotencyDoc struct {
	ID          string    `bson:"_id"`
	Fingerprint string    `bson:"fingerprint"`
	State       string    `bson:"state"`
	Token       string    `bson:"token"`
	ResourceID  string    `bson:"resource_id"`
	LeaseUntil  time.Time `bson:"lease_until"`
	CreatedAt   time.Time `bson:"created_at"`
	ExpiresAt   time.Time `bson:"expires_at"`
}

// maxReserveAttempts limits how often a reservation starts again because
// the record it collided with was released before it could be read.
const maxReserveAttempts = 5

// ReserveIdempotencyKey relies on the unique _id: of several inserts of one
// ID exactly one succeeds. If the ID is taken, one conditional update
// replaces an abandoned or expired record; MongoDB applies updates of one
// document one at a time and checks the filter again, so of several requests
// taking it over exactly one matches. The others read the record that is
// kept. If it keeps vanishing before it can be read, Reserve gives up with
// domain.ErrConflict.
func (s *Store) ReserveIdempotencyKey(ctx context.Context, r *domain.IdempotencyRecord, now time.Time) (*domain.IdempotencyRecord, error) {
	doc := (*idempotencyDoc)(r)
	for attempt := 1; ; attempt++ {
		err := insert(ctx, s.idempotencyKeys, doc)
		if err == nil {
			return nil, nil
		}
		if !errors.Is(err, domain.ErrConflict) {
			return nil, err
		}
		replaceable := bson.D{eq("_id", r.ID), eq("$or", bson.A{
			bson.D{eq("state", domain.IdempotencyPending), eq("lease_until", bson.D{eq("$lt", now)})},
			bson.D{eq("expires_at", bson.D{eq("$lt", now)})},
		})}
		err = update(ctx, s.idempotencyKeys, replaceable, set(eq("fingerprint", r.Fingerprint), eq("state", r.State),
			eq("token", r.Token), eq("resource_id", r.ResourceID), eq("lease_until", r.LeaseUntil),
			eq("created_at", r.CreatedAt), eq("expires_at", r.ExpiresAt)))
		if err == nil {
			return nil, nil
		}
		if !errors.Is(err, domain.ErrNotFound) {
			return nil, err
		}
		// The record that beat this one may not be majority-committed yet,
		// so a majority read could miss it: read it locally from the
		// primary. If a failover rolls that write back, this request has
		// still been told the key is taken (it creates nothing), and the
		// writer's own write was never acknowledged, so neither request
		// creates the resource; a retry reserves the key again. No
		// duplicate create is possible.
		local := s.idempotencyKeys.Clone(options.Collection().SetReadConcern(readconcern.Local()))
		d, err := findOne[idempotencyDoc](ctx, local, bson.D{eq("_id", r.ID)})
		if !errors.Is(err, domain.ErrNotFound) {
			return (*domain.IdempotencyRecord)(d), err
		}
		if attempt == maxReserveAttempts {
			return nil, domain.ErrConflict
		}
	}
}

func (s *Store) CompleteIdempotencyKey(ctx context.Context, id, token, resourceID string) error {
	err := update(ctx, s.idempotencyKeys,
		bson.D{eq("_id", id), eq("state", domain.IdempotencyPending), eq("token", token)},
		set(eq("state", domain.IdempotencyDone), eq("resource_id", resourceID)))
	if errors.Is(err, domain.ErrNotFound) {
		return store.ErrStale
	}
	return err
}

func (s *Store) ReleaseIdempotencyKey(ctx context.Context, id, token string) error {
	_, err := s.idempotencyKeys.DeleteOne(ctx,
		bson.D{eq("_id", id), eq("state", domain.IdempotencyPending), eq("token", token)})
	return mapErr(err)
}

// deleteExpiredIdempotencyKeys deletes records that expired before the
// cutoff, done or not, and returns how many.
func (s *Store) deleteExpiredIdempotencyKeys(ctx context.Context, before time.Time) (int, error) {
	res, err := s.idempotencyKeys.DeleteMany(ctx, bson.D{eq("expires_at", bson.D{eq("$lt", before)})})
	if err != nil {
		return 0, mapErr(err)
	}
	return int(res.DeletedCount), nil
}
