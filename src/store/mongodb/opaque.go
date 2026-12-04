package mongostore

import (
	"context"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// SetOPAQUERecord replaces the user's record, and the password hash that
// names it, in one update of the user document; with a non-zero expect,
// only while the user's updated_at is expect.
func (s *Store) SetOPAQUERecord(ctx context.Context, r *domain.OPAQUERecord, updatedAt, expect time.Time) error {
	return updateCAS(ctx, s.users, owned(r.TenantID, r.UserID), set(
		eq("opaque", opaqueRecordDoc{ID: r.ID, Suite: r.Suite, Record: r.Record, CreatedAt: r.CreatedAt}),
		eq("password_hash", r.PasswordHash()), eq("updated_at", updatedAt)), expect)
}

func (s *Store) GetOPAQUERecord(ctx context.Context, tenantID, userID string) (*domain.OPAQUERecord, error) {
	var d struct {
		OPAQUE *opaqueRecordDoc `bson:"opaque"`
	}
	err := s.users.FindOne(ctx, owned(tenantID, userID), options.FindOne().SetProjection(bson.D{eq("opaque", 1)})).Decode(&d)
	if err != nil {
		return nil, mapErr(err)
	}
	if d.OPAQUE == nil {
		return nil, domain.ErrNotFound
	}
	return &domain.OPAQUERecord{ID: d.OPAQUE.ID, TenantID: tenantID, UserID: userID, Suite: d.OPAQUE.Suite,
		Record: d.OPAQUE.Record, CreatedAt: d.OPAQUE.CreatedAt}, nil
}

// CreateOPAQUELogin is a plain insert: a login has no parent that can be
// deleted. A fake one has no record, and no user either when the email has
// no account; a login that outlives its user only expires.
func (s *Store) CreateOPAQUELogin(ctx context.Context, l *domain.OPAQUELogin) error {
	return insert(ctx, s.opaqueLogins, (*opaqueLoginDoc)(l))
}

func (s *Store) ConsumeOPAQUELogin(ctx context.Context, id string, at time.Time) (*domain.OPAQUELogin, error) {
	d, err := consume[opaqueLoginDoc](ctx, s.opaqueLogins,
		bson.D{eq("_id", id), eq("expires_at", bson.D{eq("$gt", at)})}, at)
	return (*domain.OPAQUELogin)(d), err
}

// deleteExpiredOPAQUELogins deletes logins that expired before the cutoff,
// used or not, and returns how many.
func (s *Store) deleteExpiredOPAQUELogins(ctx context.Context, before time.Time) (int, error) {
	res, err := s.opaqueLogins.DeleteMany(ctx, bson.D{eq("expires_at", bson.D{eq("$lt", before)})})
	if err != nil {
		return 0, mapErr(err)
	}
	return int(res.DeletedCount), nil
}
