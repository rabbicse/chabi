package graphqlapi

import (
	"context"
	"encoding/json"
	"errors"
	"unicode/utf8"

	graphql "github.com/graph-gophers/graphql-go"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

// User fields: the typed fields that a tenant declares for its users. Every
// field but SignUpFields goes through resolver.tenantAdmin, as in
// resolvers_manage.go.

func (r *resolver) UserFields(ctx context.Context, args struct{ TenantID graphql.ID }) (*[]*userField, error) {
	tenantID, _, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	declared, err := r.svc.ListUserFields(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	out := convertAll(declared, newUserField)
	return &out, nil
}

func (r *resolver) UserField(ctx context.Context, args struct{ TenantID, ID graphql.ID }) (*userField, error) {
	tenantID, _, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	f, err := r.svc.GetUserField(ctx, tenantID, string(args.ID))
	if err != nil {
		return nil, err
	}
	return newUserField(f), nil
}

// userFieldArgs are the properties that a create and an update share.
type userFieldArgs struct {
	Options          *[]string
	MaxLength        *int32
	Edit             *string
	VisibleToUser    *bool
	RequiredAtSignUp *bool
}

func (a userFieldArgs) input() service.UserFieldInput {
	in := service.UserFieldInput{Options: a.Options, Edit: a.Edit, VisibleToUser: a.VisibleToUser, RequiredAtSignUp: a.RequiredAtSignUp}
	if a.MaxLength != nil {
		n := int(*a.MaxLength)
		in.MaxLength = &n
	}
	return in
}

func (r *resolver) CreateUserField(ctx context.Context, args struct {
	TenantID          graphql.ID
	Name, Label, Type string
	userFieldArgs
	IdempotencyKey *string
}) (*userField, error) {
	tenantID, m, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	if _, err := (condition{IdempotencyKey: args.IdempotencyKey}).apply(&m); err != nil {
		return nil, err
	}
	in := args.input()
	in.Name, in.Label, in.Type = &args.Name, &args.Label, &args.Type
	f, err := r.svc.CreateUserField(ctx, tenantID, in, m)
	if err != nil {
		return nil, err
	}
	return newUserField(f), nil
}

func (r *resolver) UpdateUserField(ctx context.Context, args struct {
	TenantID, ID graphql.ID
	Label        *string
	userFieldArgs
	IfMatch *string
}) (*userField, error) {
	tenantID, m, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	if _, err := (condition{IfMatch: args.IfMatch}).apply(&m); err != nil {
		return nil, err
	}
	in := args.input()
	in.Label = args.Label
	f, err := r.svc.UpdateUserField(ctx, tenantID, string(args.ID), in, m)
	if err != nil {
		return nil, err
	}
	return newUserField(f), nil
}

func (r *resolver) DeleteUserField(ctx context.Context, args struct{ TenantID, ID graphql.ID }) (*bool, error) {
	tenantID, m, err := r.tenantAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	return done(r.svc.DeleteUserField(ctx, tenantID, string(args.ID), m))
}

// SignUpFields is for an application, which REST serves under /api/v1/auth/: it
// is rate limited and authenticates the application as Login does.
func (r *resolver) SignUpFields(ctx context.Context, args clientArgs) (*[]*signUpField, error) {
	c, err := r.throttled(ctx)
	if err != nil {
		return nil, err
	}
	app, err := r.client(ctx, c, args, false)
	if err != nil {
		return nil, err
	}
	fields, err := r.svc.SignUpFields(ctx, app)
	if err != nil {
		return nil, err
	}
	out := make([]*signUpField, len(fields))
	for i, f := range fields {
		out[i] = &signUpField{Name: f.Name, Label: f.Label, Type: f.Type, Options: orEmpty(f.Options),
			MaxLength: i32(int64(f.MaxLength)), RequiredAtSignUp: f.RequiredAtSignUp}
	}
	return &out, nil
}

type userField struct {
	ID, TenantID         graphql.ID
	Name, Label, Type    string
	Options              []string
	MaxLength            int32
	Edit                 string
	VisibleToUser        bool
	RequiredAtSignUp     bool
	CreatedAt, UpdatedAt graphql.Time
	Etag                 string
}

func newUserField(f *domain.UserField) *userField {
	return &userField{ID: graphql.ID(f.ID), TenantID: graphql.ID(f.TenantID), Name: f.Name, Label: f.Label, Type: f.Type,
		Options: orEmpty(f.Options), MaxLength: i32(int64(f.MaxLength)), Edit: f.Edit, VisibleToUser: f.VisibleToUser,
		RequiredAtSignUp: f.RequiredAtSignUp, CreatedAt: ts(f.CreatedAt), UpdatedAt: ts(f.UpdatedAt), Etag: service.ETag(f)}
}

type signUpField struct {
	Name, Label, Type string
	Options           []string
	MaxLength         int32
	RequiredAtSignUp  bool
}

// fieldValues is the UserFields scalar: values by the name of the field, as raw
// JSON, which keeps every digit of an integer.
type fieldValues map[string]json.RawMessage

func (fieldValues) ImplementsGraphQLType(name string) bool { return name == "UserFields" }

// UnmarshalGraphQL turns what the engine read from a literal or a variable back
// into JSON. The service checks the values; only what is no object is refused
// here. An error must not have a value in it.
func (v *fieldValues) UnmarshalGraphQL(input any) error {
	object, ok := input.(map[string]any)
	if !ok {
		return errors.New("UserFields must be an object with the values by the name of the field")
	}
	*v = make(fieldValues, len(object))
	for name, value := range object {
		raw, err := rawValue(value)
		if err != nil {
			return errors.New("UserFields has a value that is not JSON")
		}
		(*v)[name] = raw
	}
	return nil
}

// rawValue is the JSON of a value. Every number of a variable is a float64 here,
// and so is a decimal in a literal. 1.0 is written as 1, and a decimal whose
// fraction a float64 cannot hold as the whole number it was rounded to. A whole
// number beyond the range of an integer field is never rounded into that range:
// the service refuses it.
func rawValue(v any) (json.RawMessage, error) {
	if s, ok := v.(string); ok && !utf8.ValidString(s) {
		// json.Marshal would replace the wrong bytes; the service refuses them.
		return json.RawMessage("\"\xff\""), nil
	}
	return json.Marshal(v)
}
