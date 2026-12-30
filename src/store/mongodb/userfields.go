package mongostore

import (
	"context"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

var _ store.UserFields = (*Store)(nil)

func toUserField(d *userFieldDoc) *domain.UserField {
	if d != nil && d.Options == nil {
		d.Options = []string{}
	}
	return (*domain.UserField)(d)
}

func (s *Store) CreateUserField(ctx context.Context, f *domain.UserField) error {
	return s.insertOwned(ctx, s.userFields, f.TenantID, (*userFieldDoc)(f))
}

func (s *Store) GetUserField(ctx context.Context, tenantID, id string) (*domain.UserField, error) {
	d, err := findOne[userFieldDoc](ctx, s.userFields, owned(tenantID, id))
	return toUserField(d), err
}

func (s *Store) ListUserFields(ctx context.Context, tenantID string) ([]*domain.UserField, error) {
	docs, err := findAll[userFieldDoc](ctx, s.userFields, bson.D{eq("tenant_id", tenantID)},
		options.Find().SetSort(bson.D{eq("created_at", 1), eq("_id", 1)}))
	if err != nil {
		return nil, err
	}
	out := make([]*domain.UserField, len(docs))
	for i := range docs {
		out[i] = toUserField(&docs[i])
	}
	return out, nil
}

func (s *Store) UpdateUserField(ctx context.Context, f *domain.UserField, expect time.Time) error {
	return updateCAS(ctx, s.userFields, owned(f.TenantID, f.ID), set(
		eq("label", f.Label), eq("options", f.Options), eq("max_length", f.MaxLength), eq("edit", f.Edit),
		eq("visible_to_user", f.VisibleToUser), eq("required_at_sign_up", f.RequiredAtSignUp),
		eq("updated_at", f.UpdatedAt)), expect)
}

func (s *Store) DeleteUserField(ctx context.Context, tenantID, id string) error {
	return remove(ctx, s.userFields, owned(tenantID, id))
}
