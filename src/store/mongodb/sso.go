package mongostore

import (
	"context"
	"errors"
	"slices"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readconcern"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

func toSSO(d *ssoSessionDoc) *domain.SSOSession { return (*domain.SSOSession)(d) }

func (s *Store) CreateSSOSession(ctx context.Context, x *domain.SSOSession) error {
	return insertChild(ctx, s.ssoSessions, x.ID, (*ssoSessionDoc)(x),
		parent{s.users, owned(x.TenantID, x.UserID)}, parent{s.applications, owned(x.TenantID, x.ApplicationID)})
}

func (s *Store) GetSSOSession(ctx context.Context, tenantID, id string) (*domain.SSOSession, error) {
	d, err := findOne[ssoSessionDoc](ctx, s.ssoSessions, owned(tenantID, id))
	return toSSO(d), err
}

func (s *Store) GetSSOSessionByHash(ctx context.Context, tenantID, tokenHash string) (*domain.SSOSession, error) {
	d, err := findOne[ssoSessionDoc](ctx, s.ssoSessions, bson.D{eq("token_hash", tokenHash), eq("tenant_id", tenantID)})
	return toSSO(d), err
}

// changeSSO changes one shared sign-in that has not ended. If none matches, it
// returns domain.ErrConflict.
func (s *Store) changeSSO(ctx context.Context, filter, change bson.D) error {
	err := update(ctx, s.ssoSessions, append(filter, eq("ended_at", nil)), change)
	if errors.Is(err, domain.ErrNotFound) {
		return domain.ErrConflict
	}
	return err
}

func (s *Store) TouchSSOSession(ctx context.Context, tenantID, id, tokenHash string, lastUsed time.Time) error {
	return s.changeSSO(ctx, append(owned(tenantID, id), eq("token_hash", tokenHash)),
		bson.D{eq("$max", bson.D{eq("last_used_at", lastUsed)})})
}

func (s *Store) RenewSSOSession(ctx context.Context, x *domain.SSOSession, oldTokenHash string) error {
	return s.changeSSO(ctx, append(owned(x.TenantID, x.ID),
		eq("user_id", x.UserID), eq("application_id", x.ApplicationID), eq("token_hash", oldTokenHash)),
		set(eq("token_hash", x.TokenHash), eq("security_stamp", x.SecurityStamp), eq("auth_time", x.AuthTime),
			eq("last_used_at", x.LastUsedAt), eq("expires_at", x.ExpiresAt), eq("auth_methods", x.AuthMethods)))
}

// linkedTo matches sessions opened from a shared sign-in. Sessions without the
// field, saved by an older server, are not.
var linkedTo = bson.D{eq("$gt", "")}

// updateAll runs updateEach in groups of batchSize until nothing matches, and
// returns how many records it changed. change must make a record stop
// matching filter, or this would never finish.
func updateAll(ctx context.Context, c *mongo.Collection, filter, change bson.D) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, maintenanceTimeout)
	defer cancel()
	total := 0
	for {
		ids, n, err := updateEach(ctx, c, filter, change, options.Find().SetLimit(batchSize))
		total += n
		if err != nil || len(ids) == 0 {
			return total, err
		}
	}
}

func (s *Store) EndSSOSessions(ctx context.Context, tenantID string, f store.SSOFilter, at time.Time) (int, error) {
	if err := f.Validate(); err != nil {
		return 0, err
	}
	filter := bson.D{eq("tenant_id", tenantID), eq("ended_at", nil)}
	switch {
	case f.ID != "":
		filter = append(filter, eq("_id", f.ID))
	case f.UserID != "":
		filter = append(filter, eq("user_id", f.UserID))
	}
	return updateAll(ctx, s.ssoSessions, filter, set(eq("ended_at", at)))
}

func (s *Store) RevokeSSOSessions(ctx context.Context, tenantID string, f store.SSOFilter, at time.Time) (int, error) {
	if err := f.Validate(); err != nil {
		return 0, err
	}
	filter := bson.D{eq("tenant_id", tenantID), eq("revoked_at", nil)}
	switch {
	case f.ID != "":
		filter = append(filter, eq("sso_session_id", f.ID))
	case f.UserID != "":
		filter = append(filter, eq("user_id", f.UserID), eq("sso_session_id", linkedTo))
	default:
		filter = append(filter, eq("sso_session_id", linkedTo))
	}
	return updateAll(ctx, s.sessions, filter, set(eq("revoked_at", at)))
}

func (s *Store) CheckSSOSession(ctx context.Context, tenantID, userID, id string) error {
	// A linearizable read: the server confirms that it is still the primary,
	// so it cannot miss an end that finished on a newer one.
	return parent{s.ssoSessions, append(owned(tenantID, id), eq("user_id", userID), eq("ended_at", nil))}.
		checkOpen(ctx, readconcern.Linearizable())
}

// deleteExpiredSSO deletes shared sign-ins that expired before the cutoff and
// that no session links to, even a revoked one. It reads them in _id order,
// continuing after the last one, so records it keeps cannot make it loop.
func (s *Store) deleteExpiredSSO(ctx context.Context, before time.Time) (int, error) {
	type onlyID struct {
		ID string `bson:"_id"`
	}
	type link struct {
		SSOSessionID string `bson:"sso_session_id"`
	}
	expired := eq("expires_at", bson.D{eq("$lt", before)})
	total, after := 0, ""
	for {
		docs, err := findAll[onlyID](ctx, s.ssoSessions, bson.D{expired, eq("_id", bson.D{eq("$gt", after)})},
			options.Find().SetSort(bson.D{eq("_id", 1)}).SetLimit(batchSize).SetProjection(bson.D{eq("_id", 1)}))
		if err != nil || len(docs) == 0 {
			return total, err
		}
		ids := make([]string, len(docs))
		for i, d := range docs {
			ids[i] = d.ID
		}
		after = ids[len(ids)-1]
		links, err := findAll[link](ctx, s.sessions, bson.D{eq("sso_session_id", bson.D{eq("$in", ids)})},
			options.Find().SetProjection(bson.D{eq("_id", 0), eq("sso_session_id", 1)}))
		if err != nil {
			return total, err
		}
		linked := map[string]bool{}
		for _, l := range links {
			linked[l.SSOSessionID] = true
		}
		unlinked := slices.DeleteFunc(ids, func(id string) bool { return linked[id] })
		if len(unlinked) == 0 {
			continue
		}
		// The expiry is checked again, as a renewal may have moved it since.
		res, err := s.ssoSessions.DeleteMany(ctx, bson.D{eq("_id", bson.D{eq("$in", unlinked)}), expired})
		if err != nil {
			return total, mapErr(err)
		}
		total += int(res.DeletedCount)
	}
}
