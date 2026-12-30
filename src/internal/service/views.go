package service

import (
	"context"
	"encoding/json"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// A user leaves the service only as a view for one reader: UserView for the
// user, AdminUserView for an administrator. Both have the same JSON. They are two
// types so that a method cannot give one reader the view of the other, and only
// this file makes them.
//
// The User in a view is a copy without its Fields: whoever converts a view by
// hand cannot reach a value that its reader may not see. The values in a view are
// the stored bytes. The transports escape HTML in their JSON, which rewrites <, >
// and & on the wire; a client decodes the same value.

// UserView is a user as they see themselves: without the values of hidden fields.
type UserView struct {
	*domain.User
	// Fields are the values by the name of the field; never nil.
	Fields map[string]json.RawMessage `json:"fields"`
	_      userReads
}

// AdminUserView is a user as an administrator of the tenant sees them.
type AdminUserView struct {
	*domain.User
	// Fields are the values by the name of the field; never nil.
	Fields map[string]json.RawMessage `json:"fields"`
	_      adminReads
}

// userReads and adminReads make the two views different types to a conversion.
type (
	userReads  struct{}
	adminReads struct{}
)

// ApplicationView is an application as an administrator sees it.
type ApplicationView struct {
	*domain.Application
	// TokenFields are the names of the fields that its tokens carry; never nil.
	TokenFields []string `json:"token_fields"`
}

// userView is u as u may see it.
func (s *Service) userView(ctx context.Context, u *domain.User) (*UserView, error) {
	declared, err := s.declarations(ctx, u.TenantID, len(u.Fields) > 0)
	if err != nil {
		return nil, err
	}
	return userViewFrom(u, declared), nil
}

// userViewFrom is userView with declarations that are already read. A write
// reads them first, so that nothing can fail once it has stored the user.
func userViewFrom(u *domain.User, declared []*domain.UserField) *UserView {
	return &UserView{User: withoutFields(u),
		Fields: namedValues(u.Fields, declared, func(f *domain.UserField) bool { return f.VisibleToUser })}
}

// signedIn takes over what recording the sign-in changed in u after v was made.
func (v *UserView) signedIn(u *domain.User) {
	v.LastLoginAt, v.LockedUntil = u.LastLoginAt, u.LockedUntil
}

// prepareView makes the view for the answer of a sign-in step before the step
// uses anything up, if the caller of the step will answer with one.
func (s *Service) prepareView(ctx context.Context, u *domain.User, m *Meta) (err error) {
	if m.answersUser {
		m.view, err = s.userView(ctx, u)
	}
	return err
}

// adminUserView is u as an administrator of the tenant sees it.
func (s *Service) adminUserView(ctx context.Context, u *domain.User) (*AdminUserView, error) {
	vs, err := s.adminUserViews(ctx, u.TenantID, []*domain.User{u})
	if err != nil {
		return nil, err
	}
	return vs[0], nil
}

// adminUserViews is adminUserView for users of one tenant, with one read of the
// declarations.
func (s *Service) adminUserViews(ctx context.Context, tenantID string, us []*domain.User) ([]*AdminUserView, error) {
	filled := false
	for _, u := range us {
		filled = filled || len(u.Fields) > 0
	}
	declared, err := s.declarations(ctx, tenantID, filled)
	if err != nil {
		return nil, err
	}
	out := make([]*AdminUserView, len(us))
	for i, u := range us {
		out[i] = adminUserViewFrom(u, declared)
	}
	return out, nil
}

// adminUserViewFrom is adminUserView as userViewFrom is userView.
func adminUserViewFrom(u *domain.User, declared []*domain.UserField) *AdminUserView {
	return &AdminUserView{User: withoutFields(u),
		Fields: namedValues(u.Fields, declared, func(*domain.UserField) bool { return true })}
}

func withoutFields(u *domain.User) *domain.User {
	c := *u
	c.Fields = nil
	return &c
}

// namedValues are stored values by name. A value without a declaration, or whose
// declaration show refuses, is left out.
func namedValues(values map[string]json.RawMessage, declared []*domain.UserField, show func(*domain.UserField) bool) map[string]json.RawMessage {
	out := map[string]json.RawMessage{}
	for _, f := range declared {
		if value, ok := values[f.ID]; ok && show(f) {
			out[f.Name] = value
		}
	}
	return out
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

// InvitationView is an invitation as an administrator of the tenant sees it.
// The Invitation in it is a copy without its Fields and its TokenHash.
type InvitationView struct {
	*domain.Invitation
	// Status is worked out: a pending invitation can be expired.
	Status string
	// Fields are the values by the name of the field; never nil.
	Fields map[string]json.RawMessage
}

// invitationViewFrom is the view at a moment, with declarations that are
// already read.
func invitationViewFrom(inv *domain.Invitation, declared []*domain.UserField, now time.Time) *InvitationView {
	c := *inv
	c.Status, c.Fields, c.TokenHash = inv.StatusAt(now), nil, ""
	return &InvitationView{Invitation: &c, Status: c.Status,
		Fields: namedValues(inv.Fields, declared, func(*domain.UserField) bool { return true })}
}

// invitationViews makes the views of invitations of one tenant, with one read of
// the declarations.
func (s *Service) invitationViews(ctx context.Context, tenantID string, invs []*domain.Invitation, now time.Time) ([]*InvitationView, error) {
	filled := false
	for _, inv := range invs {
		filled = filled || len(inv.Fields) > 0
	}
	declared, err := s.declarations(ctx, tenantID, filled)
	if err != nil {
		return nil, err
	}
	out := make([]*InvitationView, len(invs))
	for i, inv := range invs {
		out[i] = invitationViewFrom(inv, declared, now)
	}
	return out, nil
}
