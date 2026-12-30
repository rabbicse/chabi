package service

// An application lists the user fields that its users' access tokens and
// UserInfo carry (Application.TokenFields, by the ID of the declaration).

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

// maxTokenFields is per application.
const maxTokenFields = 10

// tokenFields are the values of u, by name, that app is given in an access
// token or in UserInfo; nil when there are none. It is the only place that
// decides this, from the declarations as they are now: a value is given only
// if app lists its field, the field still exists and u may see it. The checks
// when a list or a field is changed can miss each other, this one cannot.
// A damaged value is an error, so callers ask before they use anything up.
func (s *Service) tokenFields(ctx context.Context, app *domain.Application, u *domain.User) (map[string]json.RawMessage, error) {
	if app.TenantID != u.TenantID || len(app.TokenFields) == 0 {
		return nil, nil
	}
	declared, err := s.declarations(ctx, u.TenantID, len(u.Fields) > 0)
	if err != nil {
		return nil, err
	}
	values, err := namedValues(u, declared, func(f *domain.UserField) bool {
		return f.VisibleToUser && slices.Contains(app.TokenFields, f.ID)
	}, refuseDamaged)
	if err != nil || len(values) == 0 {
		return nil, err
	}
	return values, nil
}

// tokenFieldDeclarations reads what setTokenFields and the view of a need.
func (s *Service) tokenFieldDeclarations(ctx context.Context, a *domain.Application, names *[]string) ([]*domain.UserField, error) {
	return s.declarations(ctx, a.TenantID, len(a.TokenFields) > 0 || names != nil && len(*names) > 0)
}

// setTokenFields replaces the fields that a lists by those with these names.
// With nil it keeps them, except fields that were deleted. A hidden one stays, so
// it counts again when it is shown again, although the view leaves it out.
func setTokenFields(a *domain.Application, names *[]string, declared []*domain.UserField) error {
	ids := []string{}
	if names == nil {
		for _, id := range a.TokenFields {
			if slices.ContainsFunc(declared, func(f *domain.UserField) bool { return f.ID == id }) {
				ids = append(ids, id)
			}
		}
		a.TokenFields = ids
		return nil
	}
	if len(*names) > maxTokenFields {
		return domain.Invalid("token_fields", "must have at most "+itoa(maxTokenFields)+" entries")
	}
	for _, name := range *names {
		i := slices.IndexFunc(declared, func(f *domain.UserField) bool { return f.Name == name })
		if i < 0 {
			return domain.Invalid("token_fields", "must name declared user fields only")
		}
		if !declared[i].VisibleToUser {
			return domain.Invalid("token_fields", "must not name a field that users cannot see")
		}
		if slices.Contains(ids, declared[i].ID) {
			return domain.Invalid("token_fields", "must not have the same entry twice")
		}
		ids = append(ids, declared[i].ID)
	}
	a.TokenFields = ids
	return nil
}

// checkFieldUnlisted refuses with domain.ErrUserFieldInToken if an application
// of the tenant lists the field.
func (s *Service) checkFieldUnlisted(ctx context.Context, tenantID, fieldID string) error {
	apps, _, err := s.store.ListApplications(ctx, tenantID, store.Page{})
	if err != nil {
		return err
	}
	for _, a := range apps {
		if slices.Contains(a.TokenFields, fieldID) {
			return domain.ErrUserFieldInToken
		}
	}
	return nil
}

// unlistField takes a deleted field out of the applications that list it. A
// failure is only logged: the field is gone, every read ignores its ID, and the
// application's next update drops it.
func (s *Service) unlistField(ctx context.Context, tenantID, fieldID string) {
	failed := func(applicationID string, err error) {
		s.log.Error("deleted user field not removed from token_fields",
			"tenant_id", tenantID, "user_field_id", fieldID, "application_id", applicationID, "error", err)
	}
	apps, _, err := s.store.ListApplications(ctx, tenantID, store.Page{})
	if err != nil {
		failed("", err)
		return
	}
	for _, listed := range apps {
		if !slices.Contains(listed.TokenFields, fieldID) {
			continue
		}
		err := writeCAS(false, func() error {
			a, err := s.store.GetApplication(ctx, tenantID, listed.ID)
			if err != nil {
				return err
			}
			if !slices.Contains(a.TokenFields, fieldID) {
				return nil
			}
			read := a.UpdatedAt
			a.TokenFields = slices.DeleteFunc(slices.Clone(a.TokenFields), func(id string) bool { return id == fieldID })
			a.UpdatedAt = s.touch(read)
			return s.store.UpdateApplication(ctx, a, read)
		})
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			failed(listed.ID, err)
		}
	}
}
