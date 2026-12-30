package service

import (
	"context"
	"encoding/json"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// UserView is a user as one reader sees them: the user themselves, or an
// administrator. A user leaves the service only as a view, so that every answer
// has decided which fields its reader may see.
//
// The values are the stored bytes. The transports escape HTML in their JSON, which
// rewrites <, > and & on the wire; a client decodes the same value.
type UserView struct {
	*domain.User
	// Fields are the values by the name of the field; never nil.
	Fields map[string]json.RawMessage `json:"fields"`
}

// ApplicationView is an application as an administrator sees it.
type ApplicationView struct {
	*domain.Application
	// TokenFields are the names of the fields that its tokens carry; never nil.
	TokenFields []string `json:"token_fields"`
}

// userView is u as u may see it: without the values of hidden fields.
func (s *Service) userView(ctx context.Context, u *domain.User) (*UserView, error) {
	declared, err := s.declarations(ctx, u.TenantID, len(u.Fields) > 0)
	if err != nil {
		return nil, err
	}
	return newUserView(u, declared, func(f *domain.UserField) bool { return f.VisibleToUser }), nil
}

// adminUserView is u as an administrator of the tenant sees it.
func (s *Service) adminUserView(ctx context.Context, u *domain.User) (*UserView, error) {
	vs, err := s.adminUserViews(ctx, u.TenantID, []*domain.User{u})
	if err != nil {
		return nil, err
	}
	return vs[0], nil
}

// adminUserViews is adminUserView for users of one tenant, with one read of the
// declarations.
func (s *Service) adminUserViews(ctx context.Context, tenantID string, us []*domain.User) ([]*UserView, error) {
	filled := false
	for _, u := range us {
		filled = filled || len(u.Fields) > 0
	}
	declared, err := s.declarations(ctx, tenantID, filled)
	if err != nil {
		return nil, err
	}
	out := make([]*UserView, len(us))
	for i, u := range us {
		out[i] = newUserView(u, declared, func(*domain.UserField) bool { return true })
	}
	return out, nil
}

// newUserView gives u's values their names. A value without a declaration, or whose
// declaration show refuses, is left out.
func newUserView(u *domain.User, declared []*domain.UserField, show func(*domain.UserField) bool) *UserView {
	v := &UserView{User: u, Fields: map[string]json.RawMessage{}}
	for _, f := range declared {
		if value, ok := u.Fields[f.ID]; ok && show(f) {
			v.Fields[f.Name] = value
		}
	}
	return v
}

func (s *Service) applicationView(ctx context.Context, a *domain.Application) (*ApplicationView, error) {
	vs, err := s.applicationViews(ctx, a.TenantID, []*domain.Application{a})
	if err != nil {
		return nil, err
	}
	return vs[0], nil
}

// applicationViews makes the views of applications of one tenant, with one read
// of the declarations.
func (s *Service) applicationViews(ctx context.Context, tenantID string, as []*domain.Application) ([]*ApplicationView, error) {
	listed := false
	for _, a := range as {
		listed = listed || len(a.TokenFields) > 0
	}
	declared, err := s.declarations(ctx, tenantID, listed)
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(declared))
	for _, f := range declared {
		names[f.ID] = f.Name
	}
	out := make([]*ApplicationView, len(as))
	for i, a := range as {
		out[i] = &ApplicationView{Application: a, TokenFields: []string{}}
		for _, id := range a.TokenFields {
			if name, ok := names[id]; ok {
				out[i].TokenFields = append(out[i].TokenFields, name)
			}
		}
	}
	return out, nil
}

// declarations reads the tenant's fields as they are now, if they are needed.
func (s *Service) declarations(ctx context.Context, tenantID string, needed bool) ([]*domain.UserField, error) {
	if !needed {
		return nil, nil
	}
	return s.store.ListUserFields(ctx, tenantID)
}
