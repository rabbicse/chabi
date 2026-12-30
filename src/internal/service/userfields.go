package service

// A tenant declares the fields that its users can have a value for. The
// declarations are always read from the main store, so that hiding, changing
// or deleting a field works at once.

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
)

const (
	// maxUserFields is per tenant. It is approximate: the fields are counted
	// before the create, so creates that run at the same time can exceed it by
	// a few.
	maxUserFields         = 30
	maxFieldLabel         = 80 // characters
	maxFieldOptions       = 50
	maxFieldMaxLength     = 500 // characters
	defaultFieldMaxLength = 200
)

var fieldNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)

// UserFieldInput holds the properties a caller may set. A nil one gets its
// default in a create and is left as it is by an update. Name and Type are for
// a create only.
type UserFieldInput struct {
	Name             *string   `json:"name,omitempty"`
	Label            *string   `json:"label,omitempty"`
	Type             *string   `json:"type,omitempty"`
	Options          *[]string `json:"options,omitempty"`
	MaxLength        *int      `json:"max_length,omitempty"`
	Edit             *string   `json:"edit,omitempty"`
	VisibleToUser    *bool     `json:"visible_to_user,omitempty"`
	RequiredAtSignUp *bool     `json:"required_at_sign_up,omitempty"`
}

// CreateUserField declares a field. m.IdempotencyKey makes it idempotent.
func (s *Service) CreateUserField(ctx context.Context, tenantID string, in UserFieldInput, m Meta) (*domain.UserField, error) {
	if in.Options != nil && len(*in.Options) == 0 {
		in.Options = nil // none and an empty list are the same request
	}
	var f *domain.UserField
	err := s.idempotent(ctx, m, opUserFieldCreate, tenantID, in,
		func() (id string, err error) {
			if f, err = s.createUserField(ctx, tenantID, in, m); err != nil {
				return "", err
			}
			return f.ID, nil
		},
		func(id string) (err error) {
			f, err = s.store.GetUserField(ctx, tenantID, id)
			return err
		})
	if err != nil {
		return nil, err
	}
	return f, nil
}

func (s *Service) createUserField(ctx context.Context, tenantID string, in UserFieldInput, m Meta) (*domain.UserField, error) {
	if in.Name == nil {
		return nil, domain.Invalid("name", "is required")
	}
	if !fieldNameRe.MatchString(*in.Name) {
		return nil, domain.Invalid("name", "must be 1-40 lower-case letters, digits or '_', with a letter first")
	}
	if in.Label == nil {
		return nil, domain.Invalid("label", "is required")
	}
	if in.Type == nil {
		return nil, domain.Invalid("type", "is required")
	}
	now := s.now()
	f := &domain.UserField{ID: security.NewID(), TenantID: tenantID, Name: *in.Name, Type: *in.Type, Options: []string{},
		Edit: domain.UserFieldEditAdmin, CreatedAt: now, UpdatedAt: now}
	switch f.Type {
	case domain.UserFieldString:
		f.MaxLength = defaultFieldMaxLength
	case domain.UserFieldInteger, domain.UserFieldBoolean:
	default:
		return nil, domain.Invalid("type", "must be string, integer or boolean")
	}
	if err := applyUserFieldInput(f, in); err != nil {
		return nil, err
	}
	// The limit is approximate: see maxUserFields.
	declared, err := s.store.ListUserFields(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	if len(declared) >= maxUserFields {
		return nil, domain.ErrUserFieldLimitReached
	}
	if err := s.store.CreateUserField(ctx, f); err != nil {
		if errors.Is(err, domain.ErrConflict) {
			return nil, domain.E(domain.KindConflict, "name_taken", "a user field with this name already exists")
		}
		return nil, err
	}
	s.audit(ctx, tenantID, "user_field.created", m, f.ID, map[string]string{"name": f.Name})
	return f, nil
}

func (s *Service) GetUserField(ctx context.Context, tenantID, id string) (*domain.UserField, error) {
	return s.store.GetUserField(ctx, tenantID, id)
}

// ListUserFields returns all fields of the tenant, oldest first.
func (s *Service) ListUserFields(ctx context.Context, tenantID string) ([]*domain.UserField, error) {
	return s.store.ListUserFields(ctx, tenantID)
}

// UpdateUserField changes a declaration, except its name and its type. The
// values that users already have stay as they are. A field that an application
// lists in token_fields cannot be hidden.
func (s *Service) UpdateUserField(ctx context.Context, tenantID, id string, in UserFieldInput, m Meta) (*domain.UserField, error) {
	if in.Name != nil {
		return nil, domain.Invalid("name", "cannot be changed")
	}
	if in.Type != nil {
		return nil, domain.Invalid("type", "cannot be changed")
	}
	var before domain.UserField
	var f *domain.UserField
	err := writeCAS(m.IfMatch != "", func() (err error) {
		if f, err = s.store.GetUserField(ctx, tenantID, id); err != nil {
			return err
		}
		if err := checkIfMatch(m.IfMatch, f); err != nil {
			return err
		}
		before = *f // applyUserFieldInput replaces Options, never its elements
		if err := applyUserFieldInput(f, in); err != nil {
			return err
		}
		if before.VisibleToUser && !f.VisibleToUser {
			if err := s.checkFieldUnlisted(ctx, tenantID, id); err != nil {
				return err
			}
		}
		f.UpdatedAt = s.touch(before.UpdatedAt)
		return s.store.UpdateUserField(ctx, f, before.UpdatedAt)
	})
	if err != nil {
		return nil, err
	}
	s.audit(ctx, tenantID, "user_field.updated", m, f.ID, userFieldChanges(&before, f))
	return f, nil
}

// DeleteUserField removes a declaration. The values of users stay stored under
// its ID, which every read ignores from then on. Applications stop listing it.
func (s *Service) DeleteUserField(ctx context.Context, tenantID, id string, m Meta) error {
	// Read first, for the name that the audit gives.
	f, err := s.store.GetUserField(ctx, tenantID, id)
	if err != nil {
		return err
	}
	if err := s.store.DeleteUserField(ctx, tenantID, id); err != nil {
		return err
	}
	s.audit(ctx, tenantID, "user_field.deleted", m, id, map[string]string{"name": f.Name})
	s.unlistField(ctx, tenantID, id)
	return nil
}

// SignUpField is what a sign-up form needs to know about a field. Anyone who
// has the client ID can read it, so it has no ID and does not say who else can
// edit or see the field.
type SignUpField struct {
	Name             string   `json:"name"`
	Label            string   `json:"label"`
	Type             string   `json:"type"`
	Options          []string `json:"options"` // never nil
	MaxLength        int      `json:"max_length"`
	RequiredAtSignUp bool     `json:"required_at_sign_up"`
}

// SignUpFields returns the fields that the users of app's tenant fill in
// themselves, oldest first; never nil. A field that only administrators edit is
// left out, also if users can see it. Whether sign-up is open does not matter.
func (s *Service) SignUpFields(ctx context.Context, app *domain.Application) ([]SignUpField, error) {
	declared, err := s.store.ListUserFields(ctx, app.TenantID)
	if err != nil {
		return nil, err
	}
	out := []SignUpField{}
	for _, f := range declared {
		if f.Edit != domain.UserFieldEditUser {
			continue
		}
		out = append(out, SignUpField{Name: f.Name, Label: f.Label, Type: f.Type, Options: f.Options,
			MaxLength: f.MaxLength, RequiredAtSignUp: f.RequiredAtSignUp})
	}
	return out, nil
}

// applyUserFieldInput validates the properties that are set, except Name and
// Type, puts them on f and checks that the result fits together.
func applyUserFieldInput(f *domain.UserField, in UserFieldInput) error {
	if in.Label != nil {
		label := strings.TrimSpace(*in.Label)
		if label == "" {
			return domain.Invalid("label", "is required")
		}
		if err := checkFieldText("label", label, maxFieldLabel); err != nil {
			return err
		}
		f.Label = label
	}
	if err := applyFieldText(f, in); err != nil {
		return err
	}
	if in.Edit != nil {
		if *in.Edit != domain.UserFieldEditUser && *in.Edit != domain.UserFieldEditAdmin {
			return domain.Invalid("edit", "must be user or admin")
		}
		f.Edit = *in.Edit
	}
	if in.VisibleToUser != nil {
		f.VisibleToUser = *in.VisibleToUser
	}
	if in.RequiredAtSignUp != nil {
		f.RequiredAtSignUp = *in.RequiredAtSignUp
	}
	if f.Edit == domain.UserFieldEditUser {
		if in.VisibleToUser != nil && !*in.VisibleToUser {
			return domain.Invalid("visible_to_user", "cannot be false while edit is user")
		}
		f.VisibleToUser = true
	} else if f.RequiredAtSignUp {
		return domain.Invalid("required_at_sign_up", "cannot be true while edit is admin")
	}
	return nil
}

// applyFieldText is applyUserFieldInput for the properties of a string.
func applyFieldText(f *domain.UserField, in UserFieldInput) error {
	if f.Type != domain.UserFieldString {
		if in.Options != nil && len(*in.Options) > 0 {
			return domain.Invalid("options", "are for a string only")
		}
		if in.MaxLength != nil {
			return domain.Invalid("max_length", "is for a string only")
		}
		return nil
	}
	if in.MaxLength != nil {
		if *in.MaxLength < 1 || *in.MaxLength > maxFieldMaxLength {
			return domain.Invalid("max_length", "must be between 1 and "+itoa(maxFieldMaxLength))
		}
		f.MaxLength = *in.MaxLength
	}
	if in.Options == nil {
		for _, o := range f.Options {
			if utf8.RuneCountInString(o) > f.MaxLength {
				return domain.Invalid("max_length", "must not be less than the length of an option")
			}
		}
		return nil
	}
	if len(*in.Options) > maxFieldOptions {
		return domain.Invalid("options", "must have at most "+itoa(maxFieldOptions)+" entries")
	}
	seen := make(map[string]bool, len(*in.Options))
	for _, o := range *in.Options {
		if o == "" {
			return domain.Invalid("options", "must not have an empty entry")
		}
		if err := checkFieldText("options", o, f.MaxLength); err != nil {
			return err
		}
		if seen[o] {
			return domain.Invalid("options", "must not have the same entry twice")
		}
		seen[o] = true
	}
	f.Options = append([]string{}, *in.Options...)
	return nil
}

// checkFieldText checks one line of text of at most max characters.
func checkFieldText(key, v string, max int) error {
	if !utf8.ValidString(v) {
		return domain.Invalid(key, "must be valid UTF-8")
	}
	if utf8.RuneCountInString(v) > max {
		return domain.Invalid(key, "must be at most "+itoa(max)+" characters")
	}
	if strings.ContainsFunc(v, unicode.IsControl) {
		return domain.Invalid(key, "must not contain control characters")
	}
	return nil
}

// userFieldChanges is the metadata of an update: which properties changed, and
// the two changes that show users what administrators wrote, or let them write.
// It never holds a label or an option.
func userFieldChanges(was, now *domain.UserField) map[string]string {
	md := map[string]string{"name": now.Name}
	var changed []string
	note := func(property string, differs bool) {
		if differs {
			changed = append(changed, property)
		}
	}
	note("label", was.Label != now.Label)
	note("options", !slices.Equal(was.Options, now.Options))
	note("max_length", was.MaxLength != now.MaxLength)
	note("edit", was.Edit != now.Edit)
	note("visible_to_user", was.VisibleToUser != now.VisibleToUser)
	note("required_at_sign_up", was.RequiredAtSignUp != now.RequiredAtSignUp)
	md["changed"], _ = auditNames(changed)
	if was.Edit == domain.UserFieldEditAdmin && now.Edit == domain.UserFieldEditUser {
		md["edit"] = "admin->user"
	}
	if !was.VisibleToUser && now.VisibleToUser {
		md["visible_to_user"] = "false->true"
	}
	return md
}
