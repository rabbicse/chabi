package memory

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

var _ store.UserFields = (*Store)(nil)

func cloneUserField(f *domain.UserField) *domain.UserField {
	c := *f
	c.Options = append([]string{}, f.Options...)
	return &c
}

func cloneFieldValues(values map[string]json.RawMessage) map[string]json.RawMessage {
	if len(values) == 0 {
		return nil
	}
	c := make(map[string]json.RawMessage, len(values))
	for id, v := range values {
		c[id] = bytes.Clone(v)
	}
	return c
}

func (s *Store) CreateUserField(_ context.Context, f *domain.UserField) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tenants[f.TenantID]; !ok {
		return domain.ErrNotFound
	}
	if _, ok := s.userFields[f.ID]; ok {
		return domain.ErrConflict
	}
	for _, x := range s.userFields {
		if x.TenantID == f.TenantID && x.Name == f.Name {
			return domain.ErrConflict
		}
	}
	s.userFields[f.ID] = cloneUserField(f)
	return nil
}

func (s *Store) userFieldLocked(tenantID, id string) (*domain.UserField, error) {
	f, ok := s.userFields[id]
	if !ok || f.TenantID != tenantID {
		return nil, domain.ErrNotFound
	}
	return f, nil
}

func (s *Store) GetUserField(_ context.Context, tenantID, id string) (*domain.UserField, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.userFieldLocked(tenantID, id)
	if err != nil {
		return nil, err
	}
	return cloneUserField(f), nil
}

func (s *Store) ListUserFields(_ context.Context, tenantID string) ([]*domain.UserField, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []*domain.UserField{}
	for _, f := range s.userFields {
		if f.TenantID == tenantID {
			out = append(out, cloneUserField(f))
		}
	}
	slices.SortFunc(out, func(a, b *domain.UserField) int {
		return cmp.Or(a.CreatedAt.Compare(b.CreatedAt), cmp.Compare(a.ID, b.ID))
	})
	return out, nil
}

func (s *Store) UpdateUserField(_ context.Context, f *domain.UserField, expect time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.userFieldLocked(f.TenantID, f.ID)
	if err != nil {
		return err
	}
	if stale(cur.UpdatedAt, expect) {
		return store.ErrStale
	}
	c := cloneUserField(f)
	c.Name, c.Type, c.CreatedAt = cur.Name, cur.Type, cur.CreatedAt
	s.userFields[f.ID] = c
	return nil
}

func (s *Store) DeleteUserField(_ context.Context, tenantID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.userFieldLocked(tenantID, id); err != nil {
		return err
	}
	delete(s.userFields, id)
	return nil
}
