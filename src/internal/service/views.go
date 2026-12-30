package service

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
)

// A user leaves the service only as a view for one reader: UserView for the
// user, AdminUserView for an administrator. Both have the same JSON. They are two
// types so that a method cannot give one reader the view of the other, and only
// this file makes them or sets their User (TestViewsAreMadeInOnePlace). That test
// cannot see other code that sets the Fields of a view: none may.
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
	return userViewFrom(u, declared)
}

// userViewFrom is userView with declarations that are already read. A write
// reads them first, so that no failed read follows it. Only a damaged value is
// an error.
func userViewFrom(u *domain.User, declared []*domain.UserField) (*UserView, error) {
	fields, err := namedValues(u, declared, func(f *domain.UserField) bool { return f.VisibleToUser }, refuseDamaged)
	if err != nil {
		return nil, err
	}
	return &UserView{User: withoutFields(u), Fields: fields}, nil
}

// signedIn takes over what recording the sign-in changed in u after v was made.
func (v *UserView) signedIn(u *domain.User) {
	v.LastLoginAt, v.LockedUntil = u.LastLoginAt, u.LockedUntil
}

// prepareView makes the view for the answer of a sign-in before the step that
// completes it uses anything up or records the sign-in, if the caller of the step
// will answer with one. So a sign-in refused for a damaged value, or a failed
// read, is not recorded as one.
func (s *Service) prepareView(ctx context.Context, u *domain.User, m *Meta) (err error) {
	if m.answersUser {
		m.view, err = s.userView(ctx, u)
	}
	return err
}

// adminUserView is u as an administrator of the tenant sees it.
func (s *Service) adminUserView(ctx context.Context, u *domain.User) (*AdminUserView, error) {
	declared, err := s.declarations(ctx, u.TenantID, len(u.Fields) > 0)
	if err != nil {
		return nil, err
	}
	return adminUserViewFrom(u, declared)
}

// adminUserViewFrom is adminUserView as userViewFrom is userView.
func adminUserViewFrom(u *domain.User, declared []*domain.UserField) (*AdminUserView, error) {
	fields, err := namedValues(u, declared, everyField, refuseDamaged)
	if err != nil {
		return nil, err
	}
	return &AdminUserView{User: withoutFields(u), Fields: fields}, nil
}

// adminUserViewWithoutDamaged is adminUserViewFrom that leaves a damaged value out
// and logs the IDs of the user and the field, where one must not hide the user or
// stop an administrator: in a list, an unlock and an update that compares no tag.
func (s *Service) adminUserViewWithoutDamaged(u *domain.User, declared []*domain.UserField) (*AdminUserView, error) {
	fields, err := namedValues(u, declared, everyField, func(u *domain.User, f *domain.UserField) error {
		s.log.Error("a damaged field value is left out of an answer", "user_id", u.ID, "field_id", f.ID)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &AdminUserView{User: withoutFields(u), Fields: fields}, nil
}

// adminUserViews are the views for a list of users of one tenant, with one read
// of the declarations. A damaged value is left out (adminUserViewWithoutDamaged).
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
		if out[i], err = s.adminUserViewWithoutDamaged(u, declared); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func everyField(*domain.UserField) bool { return true }

// refuseDamaged is the internal error for a damaged value. It names the user
// and the field, never the value.
func refuseDamaged(u *domain.User, f *domain.UserField) error {
	return fmt.Errorf("service: user %s has a damaged value for field %s", u.ID, f.ID)
}

func withoutFields(u *domain.User) *domain.User {
	c := *u
	c.Fields = nil
	return &c
}

// namedValues are u's values by name. A value without a declaration, or whose
// declaration show refuses, is left out. So is a damaged one, unless onDamaged
// returns an error: only values that validValue accepts leave the service.
func namedValues(u *domain.User, declared []*domain.UserField, show func(*domain.UserField) bool,
	onDamaged func(*domain.User, *domain.UserField) error) (map[string]json.RawMessage, error) {
	return valuesByName(u.Fields, declared, show, func(f *domain.UserField) error { return onDamaged(u, f) })
}

// valuesByName is namedValues for stored values that belong to no user yet.
func valuesByName(values map[string]json.RawMessage, declared []*domain.UserField, show func(*domain.UserField) bool,
	onDamaged func(*domain.UserField) error) (map[string]json.RawMessage, error) {
	out := map[string]json.RawMessage{}
	for _, f := range declared {
		value, ok := values[f.ID]
		if !ok || !show(f) {
			continue
		}
		if !validValue(f, value) {
			if err := onDamaged(f); err != nil {
				return nil, err
			}
			continue
		}
		out[f.Name] = value
	}
	return out, nil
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
	out := make([]*ApplicationView, len(as))
	for i, a := range as {
		out[i] = applicationViewOf(a, declared)
	}
	return out, nil
}

// applicationViewOf is the view of a, given the declarations of its tenant. A
// listed field that was deleted is left out, and so is one that users do not see,
// as no token has its value (tokenFields).
func applicationViewOf(a *domain.Application, declared []*domain.UserField) *ApplicationView {
	v := &ApplicationView{Application: a, TokenFields: []string{}}
	for _, id := range a.TokenFields {
		for _, f := range declared {
			if f.ID == id && f.VisibleToUser {
				v.TokenFields = append(v.TokenFields, f.Name)
			}
		}
	}
	return v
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
// already read. A damaged value is left out and logged by the IDs of the
// invitation and the field: it must not stop an administrator, and an accepting
// person is refused it.
func (s *Service) invitationViewFrom(inv *domain.Invitation, declared []*domain.UserField, now time.Time) *InvitationView {
	c := *inv
	c.Status, c.Fields, c.TokenHash = inv.StatusAt(now), nil, ""
	fields, _ := valuesByName(inv.Fields, declared, everyField, func(f *domain.UserField) error {
		s.log.Error("a damaged field value is left out of an answer", "invitation_id", inv.ID, "field_id", f.ID)
		return nil
	})
	return &InvitationView{Invitation: &c, Status: c.Status, Fields: fields}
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
		out[i] = s.invitationViewFrom(inv, declared, now)
	}
	return out, nil
}
