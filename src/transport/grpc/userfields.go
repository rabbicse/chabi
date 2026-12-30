package grpcapi

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// UserFieldService (new, not independently reviewed): the fields a tenant
// declares for its users, the ones a sign-up form asks for, and their values in
// messages.

func (a *api) CreateUserField(ctx context.Context, req *chabipb.CreateUserFieldRequest) (*chabipb.CreateUserFieldResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	rep, err := idempotent(req.IdempotencyKey).apply(&m)
	if err != nil {
		return nil, err
	}
	name, label, typ, options := req.GetName(), req.GetLabel(), req.GetType(), req.GetOptions()
	f, err := a.svc.CreateUserField(ctx, req.GetTenantId(), service.UserFieldInput{Name: &name, Label: &label, Type: &typ,
		Options: &options, MaxLength: optionalInt(req.MaxLength), Edit: req.Edit, VisibleToUser: req.VisibleToUser,
		RequiredAtSignUp: req.RequiredAtSignUp}, m)
	if err != nil {
		return nil, err
	}
	return &chabipb.CreateUserFieldResponse{UserField: userFieldMsg(f), Replayed: *rep}, nil
}

func (a *api) GetUserField(ctx context.Context, req *chabipb.GetUserFieldRequest) (*chabipb.GetUserFieldResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	f, err := a.svc.GetUserField(ctx, req.GetTenantId(), req.GetId())
	if err != nil {
		return nil, err
	}
	return &chabipb.GetUserFieldResponse{UserField: userFieldMsg(f)}, nil
}

func (a *api) ListUserFields(ctx context.Context, req *chabipb.ListUserFieldsRequest) (*chabipb.ListUserFieldsResponse, error) {
	if _, err := a.tenantAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	list, err := a.svc.ListUserFields(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	return &chabipb.ListUserFieldsResponse{UserFields: each(list, userFieldMsg)}, nil
}

func (a *api) UpdateUserField(ctx context.Context, req *chabipb.UpdateUserFieldRequest) (*chabipb.UpdateUserFieldResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if _, err := ifMatch(req.IfMatch).apply(&m); err != nil {
		return nil, err
	}
	f, err := a.svc.UpdateUserField(ctx, req.GetTenantId(), req.GetId(), service.UserFieldInput{Label: req.Label,
		Options: replacement(req.GetOptions()), MaxLength: optionalInt(req.MaxLength), Edit: req.Edit,
		VisibleToUser: req.VisibleToUser, RequiredAtSignUp: req.RequiredAtSignUp}, m)
	if err != nil {
		return nil, err
	}
	return &chabipb.UpdateUserFieldResponse{UserField: userFieldMsg(f)}, nil
}

func (a *api) DeleteUserField(ctx context.Context, req *chabipb.DeleteUserFieldRequest) (*chabipb.DeleteUserFieldResponse, error) {
	m, err := a.tenantAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.DeleteUserField(ctx, req.GetTenantId(), req.GetId(), m); err != nil {
		return nil, err
	}
	return &chabipb.DeleteUserFieldResponse{}, nil
}

// ListSignUpFields is an RPC of AuthService, for the application whose form it
// is.
func (a *api) ListSignUpFields(ctx context.Context, req *chabipb.ListSignUpFieldsRequest) (*chabipb.ListSignUpFieldsResponse, error) {
	app, err := a.client(ctx, req, false)
	if err != nil {
		return nil, err
	}
	list, err := a.svc.SignUpFields(ctx, app)
	if err != nil {
		return nil, err
	}
	return &chabipb.ListSignUpFieldsResponse{Fields: each(list, signUpFieldMsg)}, nil
}

func userFieldMsg(f *domain.UserField) *chabipb.UserField {
	return &chabipb.UserField{
		Id: f.ID, TenantId: f.TenantID, Name: f.Name, Label: f.Label, Type: f.Type, Options: f.Options,
		MaxLength: int32(f.MaxLength), Edit: f.Edit, VisibleToUser: f.VisibleToUser, RequiredAtSignUp: f.RequiredAtSignUp,
		CreatedAt: timestamp(f.CreatedAt), UpdatedAt: timestamp(f.UpdatedAt), Etag: service.ETag(f),
	}
}

func signUpFieldMsg(f service.SignUpField) *chabipb.SignUpField {
	return &chabipb.SignUpField{Name: f.Name, Label: f.Label, Type: f.Type, Options: f.Options,
		MaxLength: int32(f.MaxLength), RequiredAtSignUp: f.RequiredAtSignUp}
}

func optionalInt(v *int32) *int {
	if v == nil {
		return nil
	}
	n := int(*v)
	return &n
}

// fieldValuesMsg turns the values of a view, which are JSON, into messages.
func fieldValuesMsg(values map[string]json.RawMessage) map[string]*chabipb.FieldValue {
	out := make(map[string]*chabipb.FieldValue, len(values))
	for name, raw := range values {
		out[name] = fieldValueMsg(name, raw)
	}
	return out
}

// fieldValueMsg panics if raw is not a string, a boolean or a whole number: the
// stored value is damaged, and the caller gets internal_error, as it does when
// service.ETag meets one. The panic is logged, so it must not hold the value.
func fieldValueMsg(name string, raw json.RawMessage) *chabipb.FieldValue {
	switch {
	case bytes.Equal(raw, []byte("true")), bytes.Equal(raw, []byte("false")):
		return &chabipb.FieldValue{Kind: &chabipb.FieldValue_BooleanValue{BooleanValue: raw[0] == 't'}}
	case bytes.HasPrefix(raw, []byte(`"`)):
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			return &chabipb.FieldValue{Kind: &chabipb.FieldValue_StringValue{StringValue: s}}
		}
	default:
		// Not through a float, which would round.
		if n, err := strconv.ParseInt(string(raw), 10, 64); err == nil {
			return &chabipb.FieldValue{Kind: &chabipb.FieldValue_IntegerValue{IntegerValue: n}}
		}
	}
	panic("grpcapi: the stored value of the user field " + name + " is damaged")
}

// fieldsInput turns the values of a request into JSON, for the service to
// check. One with no kind set becomes no JSON at all, which the service refuses
// for every type of field.
func fieldsInput(values map[string]*chabipb.FieldValue) map[string]json.RawMessage {
	if len(values) == 0 {
		return nil // as when REST and GraphQL leave the member out
	}
	out := make(map[string]json.RawMessage, len(values))
	for name, v := range values {
		raw := json.RawMessage{}
		switch k := v.GetKind().(type) {
		case *chabipb.FieldValue_StringValue:
			raw, _ = json.Marshal(k.StringValue) // a string always marshals
		case *chabipb.FieldValue_IntegerValue:
			raw = strconv.AppendInt(raw, k.IntegerValue, 10)
		case *chabipb.FieldValue_BooleanValue:
			raw = strconv.AppendBool(raw, k.BooleanValue)
		case *chabipb.FieldValue_NullValue:
			raw = json.RawMessage("null")
		}
		out[name] = raw
	}
	return out
}
