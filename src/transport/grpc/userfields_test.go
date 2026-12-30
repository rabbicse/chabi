package grpcapi_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"

	"github.com/rabbicse/chabi/src/internal/pake/paketest"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

func TestGRPCUserFields(t *testing.T) {
	h := newHarness(t, nil)
	tid, c := h.tenant("acme")
	adminID, tok := h.user(c, "admin@example.com")
	h.makeAdmin(tid, adminID)
	admin := h.bearer(tok.GetAccessToken())
	get := func(id string) *chabipb.UserField {
		t.Helper()
		return must(h.fields.GetUserField(admin, &chabipb.GetUserFieldRequest{TenantId: tid, Id: id}))(t).GetUserField()
	}
	list := func() []*chabipb.UserField {
		t.Helper()
		return must(h.fields.ListUserFields(admin, &chabipb.ListUserFieldsRequest{TenantId: tid}))(t).GetUserFields()
	}
	same := func(got, want *chabipb.UserField) {
		t.Helper()
		if !proto.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
	refusedOn := func(err error, member string) {
		t.Helper()
		if md := expect(t, err, codes.InvalidArgument, "validation_failed"); len(md) != 2 || md[member] == "" { // and request_id
			t.Fatalf("details %v, want %s", md, member)
		}
	}
	if l := list(); len(l) != 0 {
		t.Fatalf("fields of a new tenant: %v", l)
	}

	// Create: what is not set gets its default.
	team := &chabipb.CreateUserFieldRequest{TenantId: tid, Name: "team", Label: "Team", Type: "string",
		Options: []string{"Sales", "R&D"}, MaxLength: i32p(20), Edit: strp("user"), RequiredAtSignUp: proto.Bool(true), IdempotencyKey: strp("k-team")}
	first := must(h.fields.CreateUserField(admin, team))(t)
	made := first.GetUserField()
	want := &chabipb.UserField{Id: made.GetId(), TenantId: tid, Name: "team", Label: "Team", Type: "string",
		Options: []string{"Sales", "R&D"}, MaxLength: 20, Edit: "user", VisibleToUser: true, RequiredAtSignUp: true,
		CreatedAt: made.GetCreatedAt(), UpdatedAt: made.GetCreatedAt(), Etag: isTag(t, "user_field.etag", made.GetEtag())}
	same(made, want)
	if made.GetId() == "" || made.GetCreatedAt().AsTime().IsZero() || first.GetReplayed() {
		t.Fatalf("created: %v", first)
	}
	again := must(h.fields.CreateUserField(admin, team))(t)
	if !again.GetReplayed() {
		t.Fatalf("not a replay: %v", again)
	}
	same(again.GetUserField(), made)
	h.env.Clock.Advance(time.Minute)
	badge := must(h.fields.CreateUserField(h.root(), &chabipb.CreateUserFieldRequest{TenantId: tid, Name: "badge", Label: "Badge", Type: "integer"}))(t).GetUserField()
	if badge.GetEdit() != "admin" || badge.GetVisibleToUser() || badge.GetRequiredAtSignUp() || badge.GetMaxLength() != 0 || len(badge.GetOptions()) != 0 {
		t.Fatalf("defaults of an integer: %v", badge)
	}
	if n := must(h.fields.CreateUserField(admin, &chabipb.CreateUserFieldRequest{TenantId: tid, Name: "note", Label: "Note", Type: "string"}))(t).GetUserField(); n.GetMaxLength() != 200 {
		t.Fatalf("default of max_length: %v", n)
	} else {
		must(h.fields.DeleteUserField(admin, &chabipb.DeleteUserFieldRequest{TenantId: tid, Id: n.GetId()}))(t)
	}

	// Read and list, oldest first.
	same(get(made.GetId()), made)
	if l := list(); len(l) != 2 || !proto.Equal(l[0], made) || !proto.Equal(l[1], badge) {
		t.Fatalf("list: %v", l)
	}

	// Refusals of a create.
	_, err := h.fields.CreateUserField(admin, &chabipb.CreateUserFieldRequest{TenantId: tid, Name: "team", Label: "x", Type: "boolean"})
	expect(t, err, codes.AlreadyExists, "name_taken")
	for member, req := range map[string]*chabipb.CreateUserFieldRequest{
		"name":                {Label: "x", Type: "string"},
		"label":               {Name: "x", Type: "string"},
		"type":                {Name: "x", Label: "x"},
		"options":             {Name: "x", Label: "x", Type: "boolean", Options: []string{"a"}},
		"max_length":          {Name: "x", Label: "x", Type: "string", MaxLength: i32p(0)},
		"edit":                {Name: "x", Label: "x", Type: "string", Edit: strp("")},
		"visible_to_user":     {Name: "x", Label: "x", Type: "string", Edit: strp("user"), VisibleToUser: proto.Bool(false)},
		"required_at_sign_up": {Name: "x", Label: "x", Type: "string", RequiredAtSignUp: proto.Bool(true)},
		"idempotency_key":     {Name: "x", Label: "x", Type: "string", IdempotencyKey: strp("")},
	} {
		req.TenantId = tid
		_, err := h.fields.CreateUserField(admin, req)
		refusedOn(err, member)
	}

	// Update: only what is set changes, and false, 0 and an empty list are set.
	h.env.Clock.Advance(time.Minute)
	update := func(req *chabipb.UpdateUserFieldRequest) (*chabipb.UserField, error) {
		req.TenantId, req.Id = tid, made.GetId()
		r, err := h.fields.UpdateUserField(admin, req)
		return r.GetUserField(), err
	}
	tag := made.GetEtag()
	_, err = update(&chabipb.UpdateUserFieldRequest{Label: strp("Crew"), IfMatch: strp(staleTag)})
	expect(t, err, codes.FailedPrecondition, "precondition_failed")
	_, err = update(&chabipb.UpdateUserFieldRequest{Label: strp("Crew"), IfMatch: strp("")})
	refusedOn(err, "if_match")
	_, err = update(&chabipb.UpdateUserFieldRequest{MaxLength: i32p(0)})
	refusedOn(err, "max_length")
	_, err = update(&chabipb.UpdateUserFieldRequest{VisibleToUser: proto.Bool(false)})
	refusedOn(err, "visible_to_user")
	upd := must(update(&chabipb.UpdateUserFieldRequest{Label: strp("Crew"), IfMatch: &tag}))(t)
	want.Label, want.UpdatedAt, want.Etag = "Crew", upd.GetUpdatedAt(), upd.GetEtag()
	same(upd, want)
	if upd.GetEtag() == tag || !upd.GetUpdatedAt().AsTime().After(made.GetUpdatedAt().AsTime()) {
		t.Fatalf("the update moved neither the tag nor the time: %v", upd)
	}
	upd = must(update(&chabipb.UpdateUserFieldRequest{Options: &chabipb.StringList{}, MaxLength: i32p(30), Edit: strp("admin"),
		VisibleToUser: proto.Bool(false), RequiredAtSignUp: proto.Bool(false)}))(t)
	want.Options, want.MaxLength, want.Edit, want.VisibleToUser, want.RequiredAtSignUp = nil, 30, "admin", false, false
	want.UpdatedAt, want.Etag = upd.GetUpdatedAt(), upd.GetEtag()
	same(upd, want)
	same(get(made.GetId()), want)

	// A user without the admin role, and an administrator of another tenant, by
	// either tenant's ID.
	_, plain := h.user(c, "plain@example.com")
	other, otherC := h.tenant("beta")
	otherAdmin, otherTok := h.user(otherC, "admin@example.com")
	h.makeAdmin(other, otherAdmin)
	calls := func(ctx context.Context, tenant string) map[string]error {
		_, get := h.fields.GetUserField(ctx, &chabipb.GetUserFieldRequest{TenantId: tenant, Id: made.GetId()})
		_, update := h.fields.UpdateUserField(ctx, &chabipb.UpdateUserFieldRequest{TenantId: tenant, Id: made.GetId(), Label: strp("Taken over")})
		_, remove := h.fields.DeleteUserField(ctx, &chabipb.DeleteUserFieldRequest{TenantId: tenant, Id: made.GetId()})
		return map[string]error{"get": get, "update": update, "delete": remove}
	}
	for _, x := range []struct {
		who, token, tenant string
		code               codes.Code
		reason             string
	}{
		{"a user", plain.GetAccessToken(), tid, codes.PermissionDenied, "forbidden"},
		{"another tenant's administrator", otherTok.GetAccessToken(), tid, codes.PermissionDenied, "forbidden"},
		{"another tenant's administrator, own tenant", otherTok.GetAccessToken(), other, codes.NotFound, "not_found"},
	} {
		for name, err := range calls(h.bearer(x.token), x.tenant) {
			t.Run(x.who+"/"+name, func(t *testing.T) { expect(t, err, x.code, x.reason) })
		}
		if x.tenant != tid {
			continue
		}
		_, err := h.fields.ListUserFields(h.bearer(x.token), &chabipb.ListUserFieldsRequest{TenantId: tid})
		expect(t, err, x.code, x.reason)
		_, err = h.fields.CreateUserField(h.bearer(x.token), &chabipb.CreateUserFieldRequest{TenantId: tid, Name: "x", Label: "x", Type: "string"})
		expect(t, err, x.code, x.reason)
	}
	if l := must(h.fields.ListUserFields(h.bearer(otherTok.GetAccessToken()), &chabipb.ListUserFieldsRequest{TenantId: other}))(t); len(l.GetUserFields()) != 0 {
		t.Fatalf("the other tenant's fields: %v", l)
	}
	same(get(made.GetId()), want)

	// Delete.
	must(h.fields.DeleteUserField(admin, &chabipb.DeleteUserFieldRequest{TenantId: tid, Id: made.GetId()}))(t)
	for name, err := range calls(admin, tid) {
		t.Run("deleted/"+name, func(t *testing.T) { expect(t, err, codes.NotFound, "not_found") })
	}
	if l := list(); len(l) != 1 || l[0].GetId() != badge.GetId() {
		t.Fatalf("after the delete: %v", l)
	}
}

func TestGRPCUserFieldLimit(t *testing.T) {
	h := newHarness(t, nil)
	tid, _ := h.tenant("acme")
	create := func(i int) error {
		_, err := h.fields.CreateUserField(h.root(), &chabipb.CreateUserFieldRequest{TenantId: tid,
			Name: "f" + strings.Repeat("x", i), Label: "x", Type: "boolean"})
		return err
	}
	for i := range 30 {
		if err := create(i); err != nil {
			t.Fatal(err)
		}
	}
	expect(t, create(30), codes.AlreadyExists, "user_field_limit_reached")
}

// The list is for the application whose form it is, and shows only the fields
// that users fill in, without an ID.
func TestGRPCSignUpFields(t *testing.T) {
	h := newHarness(t, nil)
	tid, c := h.tenant("acme")
	spa := h.publicApp(tid)
	fields := func(ctx context.Context, req *chabipb.ListSignUpFieldsRequest) []*chabipb.SignUpField {
		t.Helper()
		return must(h.auth.ListSignUpFields(ctx, req))(t).GetFields()
	}
	if l := fields(h.basic(c), &chabipb.ListSignUpFieldsRequest{}); len(l) != 0 {
		t.Fatalf("fields of a new tenant: %v", l)
	}
	for _, req := range []*chabipb.CreateUserFieldRequest{
		{Name: "team", Label: "Team", Type: "string", Options: []string{"Sales", "R&D"}, MaxLength: i32p(20), Edit: strp("user"), RequiredAtSignUp: proto.Bool(true)},
		{Name: "rating", Label: "Internal rating", Type: "integer"},
		{Name: "level", Label: "Level", Type: "integer", VisibleToUser: proto.Bool(true)},
		{Name: "news", Label: "Send me news", Type: "boolean", Edit: strp("user")},
	} {
		req.TenantId = tid
		must(h.fields.CreateUserField(h.root(), req))(t)
		h.env.Clock.Advance(time.Second)
	}
	want := []*chabipb.SignUpField{
		{Name: "team", Label: "Team", Type: "string", Options: []string{"Sales", "R&D"}, MaxLength: 20, RequiredAtSignUp: true},
		{Name: "news", Label: "Send me news", Type: "boolean"},
	}
	check := func(who string, got []*chabipb.SignUpField) {
		t.Helper()
		if !slices.EqualFunc(got, want, func(a, b *chabipb.SignUpField) bool { return proto.Equal(a, b) }) {
			t.Fatalf("%s: %v, want %v", who, got, want)
		}
	}
	check("metadata", fields(h.basic(c), &chabipb.ListSignUpFieldsRequest{}))
	check("request fields", fields(h.ctx(), &chabipb.ListSignUpFieldsRequest{ClientId: c.id, ClientSecret: c.secret}))
	check("a public application", fields(h.ctx("origin", rpOrigin), &chabipb.ListSignUpFieldsRequest{ClientId: spa}))
	h.closeSignUp(tid)
	check("sign-up closed", fields(h.basic(c), &chabipb.ListSignUpFieldsRequest{}))
	_, other := h.tenant("beta")
	if l := fields(h.basic(other), &chabipb.ListSignUpFieldsRequest{}); len(l) != 0 {
		t.Fatalf("another tenant's application: %v", l)
	}

	_, err := h.auth.ListSignUpFields(h.ctx("origin", "https://evil.example"), &chabipb.ListSignUpFieldsRequest{ClientId: spa})
	expect(t, err, codes.PermissionDenied, "origin_not_allowed")
	_, err = h.auth.ListSignUpFields(h.ctx(), &chabipb.ListSignUpFieldsRequest{ClientId: c.id})
	expect(t, err, codes.Unauthenticated, "invalid_client")
	_, err = h.auth.ListSignUpFields(h.ctx(), &chabipb.ListSignUpFieldsRequest{})
	expect(t, err, codes.Unauthenticated, "invalid_client")
}

// setValues stores the values of a user, by the ID of the field.
func (h *harness) setValues(tenantID, userID string, values map[string]json.RawMessage) {
	h.t.Helper()
	ctx := context.Background()
	u := must(h.env.Store.GetUser(ctx, tenantID, userID))(h.t)
	u.Fields = values
	if err := h.env.Store.UpdateUser(ctx, u, time.Time{}); err != nil {
		h.t.Fatal(err)
	}
}

// Each kind of value, as it is stored.
func TestGRPCUserShowsItsValues(t *testing.T) {
	h := newHarness(t, nil)
	tid, c := h.tenant("acme")
	uid, _ := h.user(c, "ada@example.com")
	read := func() (*chabipb.User, error) {
		r, err := h.users.GetUser(h.root(), &chabipb.GetUserRequest{TenantId: tid, Id: uid})
		return r.GetUser(), err
	}
	if u := must(read())(t); len(u.GetFields()) != 0 {
		t.Fatalf("a user without values: %v", u)
	}
	text := func(s string) *chabipb.FieldValue {
		return &chabipb.FieldValue{Kind: &chabipb.FieldValue_StringValue{StringValue: s}}
	}
	number := func(n int64) *chabipb.FieldValue {
		return &chabipb.FieldValue{Kind: &chabipb.FieldValue_IntegerValue{IntegerValue: n}}
	}
	boolean := func(b bool) *chabipb.FieldValue {
		return &chabipb.FieldValue{Kind: &chabipb.FieldValue_BooleanValue{BooleanValue: b}}
	}
	want := &chabipb.User{Fields: map[string]*chabipb.FieldValue{}}
	values, ids := map[string]json.RawMessage{}, map[string]string{}
	for name, v := range map[string]struct {
		typ, stored string
		want        *chabipb.FieldValue
	}{
		"text":     {"string", `"R&D <b>\n\"x\" \\u003c é"`, text("R&D <b>\n\"x\" \\u003c é")},
		"empty":    {"string", `""`, text("")},
		"digits":   {"string", `"1204"`, text("1204")},
		"most":     {"integer", `9007199254740991`, number(9007199254740991)},
		"least":    {"integer", `-9007199254740991`, number(-9007199254740991)},
		"zero":     {"integer", `0`, number(0)},
		"yes":      {"boolean", `true`, boolean(true)},
		"no":       {"boolean", `false`, boolean(false)},
		"no_value": {"boolean", "", nil},
	} {
		f := must(h.fields.CreateUserField(h.root(), &chabipb.CreateUserFieldRequest{TenantId: tid, Name: name, Label: name, Type: v.typ}))(t)
		ids[name] = f.GetUserField().GetId()
		if v.want != nil {
			values[ids[name]], want.Fields[name] = json.RawMessage(v.stored), v.want
		}
	}
	h.setValues(tid, uid, values)
	if got := must(read())(t); !proto.Equal(&chabipb.User{Fields: got.GetFields()}, want) {
		t.Fatalf("got %v, want %v", got.GetFields(), want.GetFields())
	}

	// A damaged value is an internal error, and is not logged.
	for _, damaged := range []string{`7654321.5`, `[7654321]`, `null`, ``, `"7654321`} {
		values[ids["zero"]] = json.RawMessage(damaged)
		h.setValues(tid, uid, values)
		_, err := read()
		expect(t, err, codes.Internal, "internal_error")
	}
	if strings.Contains(h.logs.String(), "7654321") {
		t.Fatal("a value was logged")
	}
}

// An application shows the names of the fields its tokens carry.
func TestGRPCApplicationShowsTokenFields(t *testing.T) {
	h := newHarness(t, nil)
	tid, c := h.tenant("acme")
	f := must(h.fields.CreateUserField(h.root(), &chabipb.CreateUserFieldRequest{TenantId: tid, Name: "team", Label: "Team", Type: "string", VisibleToUser: proto.Bool(true)}))(t).GetUserField()
	id := appID(t, h, tid, c.id)
	app := must(h.env.Store.GetApplication(context.Background(), tid, id))(t)
	app.TokenFields = []string{f.GetId()}
	if err := h.env.Store.UpdateApplication(context.Background(), app, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if got := must(h.apps.GetApplication(h.root(), &chabipb.GetApplicationRequest{TenantId: tid, Id: id}))(t).GetApplication().GetTokenFields(); !slices.Equal(got, []string{"team"}) {
		t.Fatalf("token_fields: %v", got)
	}
}

// The server does not read these members. It says so instead of dropping what
// the caller sent, and does nothing.
func TestGRPCUnreadFieldMembersAreRefused(t *testing.T) {
	h := newHarness(t, withOPAQUE(true))
	tid, c := h.tenant("acme")
	uid, tok := h.user(c, "ada@example.com")
	app := appID(t, h, tid, c.id)
	fields := map[string]*chabipb.FieldValue{"team": {Kind: &chabipb.FieldValue_StringValue{StringValue: "Sales"}}}
	for name, x := range map[string]struct {
		member string
		call   func() error
	}{
		"Register": {"fields", func() error {
			_, err := h.auth.Register(h.basic(c), &chabipb.RegisterRequest{Email: "bob@example.com", Password: password, Fields: fields})
			return err
		}},
		"StartOPAQUERegister": {"fields", func() error {
			_, err := h.auth.StartOPAQUERegister(h.basic(c), &chabipb.StartOPAQUERegisterRequest{Email: "bob@example.com",
				RegistrationRequest: paketest.RegistrationRequest(), Fields: fields})
			return err
		}},
		"CreateUser": {"fields", func() error {
			_, err := h.users.CreateUser(h.root(), &chabipb.CreateUserRequest{TenantId: tid, Email: "bob@example.com", Password: password, Fields: fields})
			return err
		}},
		"UpdateUser": {"fields", func() error {
			_, err := h.users.UpdateUser(h.root(), &chabipb.UpdateUserRequest{TenantId: tid, Id: uid, Name: strp("Eve"), Fields: fields})
			return err
		}},
		"UpdateMe": {"fields", func() error {
			_, err := h.account.UpdateMe(h.bearer(tok.GetAccessToken()), &chabipb.UpdateMeRequest{Name: strp("Eve"), Fields: fields})
			return err
		}},
		"CreateApplication": {"token_fields", func() error {
			_, err := h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: "second", TokenFields: []string{"team"}})
			return err
		}},
		"UpdateApplication": {"token_fields", func() error {
			_, err := h.apps.UpdateApplication(h.root(), &chabipb.UpdateApplicationRequest{TenantId: tid, Id: app, Name: strp("Eve"),
				TokenFields: &chabipb.StringList{}})
			return err
		}},
	} {
		t.Run(name, func(t *testing.T) {
			if md := expect(t, x.call(), codes.InvalidArgument, "validation_failed"); md[x.member] == "" {
				t.Fatalf("details %v, want %s", md, x.member)
			}
		})
	}
	if l := must(h.users.ListUsers(h.root(), &chabipb.ListUsersRequest{TenantId: tid}))(t); l.GetTotal() != 1 || l.GetUsers()[0].GetName() != "Ada" {
		t.Fatalf("a refused request changed the users: %v", l)
	}
	if l := must(h.apps.ListApplications(h.root(), &chabipb.ListApplicationsRequest{TenantId: tid}))(t); l.GetTotal() != 1 || l.GetApplications()[0].GetName() != "web" {
		t.Fatalf("a refused request changed the applications: %v", l)
	}
}
