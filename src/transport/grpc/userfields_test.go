package grpcapi_test

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/rabbicse/chabi/src/internal/access"
	"github.com/rabbicse/chabi/src/internal/config"
	"github.com/rabbicse/chabi/src/internal/mailer"
	"github.com/rabbicse/chabi/src/internal/pake/paketest"
	"github.com/rabbicse/chabi/src/internal/server"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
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

type values = map[string]*chabipb.FieldValue

// Every request that takes values, with each kind of value both ways, and what
// each refuses.
func TestGRPCFieldValues(t *testing.T) {
	h := newHarness(t, withOPAQUE(true))
	tid, c := h.tenant("acme")
	uid, tok := h.user(c, "ada@example.com")
	for name, x := range map[string][2]string{
		"note": {"string", "user"}, "team": {"string", "user"}, "count": {"integer", "user"}, "low": {"integer", "user"},
		"news": {"boolean", "user"}, "badge": {"integer", "admin"},
	} {
		must(h.fields.CreateUserField(h.root(), &chabipb.CreateUserFieldRequest{TenantId: tid, Name: name, Label: name, Type: x[0], Edit: &x[1]}))(t)
	}
	n := 0
	email := func() string { n++; return fmt.Sprintf("user%d@example.com", n) }
	type write func(values) (*chabipb.User, error)
	self := map[string]write{ // what a user sends
		"Register": func(v values) (*chabipb.User, error) {
			r, err := h.auth.Register(h.basic(c), &chabipb.RegisterRequest{Email: email(), Password: password, Fields: v})
			return r.GetUser(), err
		},
		"OPAQUE sign-up": func(v values) (*chabipb.User, error) {
			st, err := h.auth.StartOPAQUERegister(h.basic(c), &chabipb.StartOPAQUERegisterRequest{Email: email(),
				RegistrationRequest: paketest.RegistrationRequest(), Fields: v})
			if err != nil {
				return nil, err
			}
			id, record := h.registered(st)
			r, err := h.auth.FinishOPAQUERegister(h.basic(c), &chabipb.FinishOPAQUERegisterRequest{RegistrationId: id, Record: record})
			return r.GetUser(), err
		},
		"UpdateMe": func(v values) (*chabipb.User, error) {
			r, err := h.account.UpdateMe(h.bearer(tok.GetAccessToken()), &chabipb.UpdateMeRequest{Fields: v})
			return r.GetUser(), err
		},
	}
	all := maps.Clone(self)
	all["CreateUser"] = func(v values) (*chabipb.User, error) {
		r, err := h.users.CreateUser(h.root(), &chabipb.CreateUserRequest{TenantId: tid, Email: email(), Password: password, Fields: v})
		return r.GetUser(), err
	}
	all["UpdateUser"] = func(v values) (*chabipb.User, error) {
		r, err := h.users.UpdateUser(h.root(), &chabipb.UpdateUserRequest{TenantId: tid, Id: uid, Fields: v})
		return r.GetUser(), err
	}
	shows := func(t *testing.T, u *chabipb.User, want values) {
		t.Helper()
		if !proto.Equal(&chabipb.User{Fields: u.GetFields()}, &chabipb.User{Fields: want}) {
			t.Fatalf("got %v, want %v", u.GetFields(), want)
		}
	}
	refused := func(t *testing.T, err error, member string) string {
		t.Helper()
		if md := expect(t, err, codes.InvalidArgument, "validation_failed"); len(md) != 2 || md[member] == "" { // and request_id
			t.Fatalf("details %v, want %s", md, member)
		}
		return errorInfo(err).GetMetadata()[member]
	}
	for name, write := range all {
		t.Run(name, func(t *testing.T) {
			for _, v := range []values{
				{"note": text("R&D <b>\n\"x\" \\u003c é"), "team": text("1204"), "count": number(9007199254740991), "low": number(-9007199254740991), "news": boolean(true)},
				{"note": text(""), "team": text("null"), "count": number(0), "low": number(-1), "news": boolean(false)},
			} {
				u := must(write(v))(t)
				shows(t, u, v)
				shows(t, must(h.users.GetUser(h.root(), &chabipb.GetUserRequest{TenantId: tid, Id: u.GetId()}))(t).GetUser(), v)
			}
			for _, x := range []struct {
				how, field string
				value      *chabipb.FieldValue
			}{
				{"no kind", "note", &chabipb.FieldValue{}},
				{"no kind", "count", &chabipb.FieldValue{}},
				{"no kind", "news", &chabipb.FieldValue{}},
				{"a number", "note", number(7654321)},
				{"a boolean", "note", boolean(true)},
				{"a number in a string", "count", text("7654321")},
				{"a boolean", "count", boolean(true)},
				{"over the range", "count", number(9007199254740993)},
				{"under the range", "count", number(-9007199254740992)},
				{"a string", "news", text("true")},
				{"a number", "news", number(1)},
				{"too long", "note", text(strings.Repeat("7654321", 30))},
				{"not declared", "nothing", text("7654321")},
			} {
				// A right value beside it is not taken either.
				_, err := write(values{x.field: x.value, "team": text("not stored")})
				if refused(t, err, "fields."+x.field); strings.Contains(err.Error(), "7654321") || strings.Contains(err.Error(), "9007199254740993") {
					t.Fatalf("%s: the error repeats the value: %v", x.how, err)
				}
			}
			_, err := write(values{"No Such Name": text("x")})
			if refused(t, err, "fields"); strings.Contains(err.Error(), "No Such") {
				t.Fatalf("the error repeats the name: %v", err)
			}
		})
	}

	// A user cannot tell a field for administrators from one that is not there,
	// nor learn its type.
	for name, write := range self {
		for _, v := range []*chabipb.FieldValue{number(5), text("x"), boolean(true), {Kind: &chabipb.FieldValue_NullValue{}}, {}} {
			_, err := write(values{"badge": v})
			_, unknown := write(values{"nothing": v})
			a, b := refused(t, err, "fields.badge"), refused(t, unknown, "fields.nothing")
			if a != b || status.Convert(err).Message() != status.Convert(unknown).Message() {
				t.Fatalf("%s: %v: %v for a hidden field, %v for none", name, v, err, unknown)
			}
		}
	}

	// null_value clears, and what is not named stays. A new user has nothing to
	// clear.
	null := &chabipb.FieldValue{Kind: &chabipb.FieldValue_NullValue{}}
	for _, name := range []string{"UpdateMe", "UpdateUser"} {
		write := all[name]
		must(write(values{"note": text("a"), "team": text("b"), "count": number(1), "low": null, "news": null}))(t)
		shows(t, must(write(values{"count": number(2)}))(t), values{"note": text("a"), "team": text("b"), "count": number(2)})
		shows(t, must(write(values{"note": null, "low": null}))(t), values{"team": text("b"), "count": number(2)})
	}
	for _, name := range []string{"Register", "OPAQUE sign-up", "CreateUser"} {
		shows(t, must(all[name](values{"note": null, "count": number(1)}))(t), values{"count": number(1)})
	}
	u := must(h.users.UpdateUser(h.root(), &chabipb.UpdateUserRequest{TenantId: tid, Id: uid, Name: strp("Ada L."), Fields: values{"badge": number(5)}}))(t).GetUser()
	shows(t, u, values{"team": text("b"), "count": number(2), "badge": number(5)})
	me := must(h.account.UpdateMe(h.bearer(tok.GetAccessToken()), &chabipb.UpdateMeRequest{Fields: values{"count": number(3)}}))(t).GetUser()
	if shows(t, me, values{"team": text("b"), "count": number(3)}); me.GetName() != "Ada L." {
		t.Fatalf("a request without a name changed it: %v", me)
	}
	me = must(h.account.UpdateMe(h.bearer(tok.GetAccessToken()), &chabipb.UpdateMeRequest{Name: strp("")}))(t).GetUser()
	if shows(t, me, values{"team": text("b"), "count": number(3)}); me.GetName() != "" {
		t.Fatalf("the name was not cleared: %v", me)
	}
	_, err := h.account.UpdateMe(h.bearer(tok.GetAccessToken()), &chabipb.UpdateMeRequest{Fields: values{}})
	refused(t, err, "name")

	// The values are part of what an idempotency key stands for.
	create := &chabipb.CreateUserRequest{TenantId: tid, Email: "key@example.com", Password: password, IdempotencyKey: strp("k"), Fields: values{"count": number(1)}}
	must(h.users.CreateUser(h.root(), create))(t)
	if r := must(h.users.CreateUser(h.root(), create))(t); !r.GetReplayed() {
		t.Fatalf("not a replay: %v", r)
	}
	create.Fields = values{"count": number(2)}
	_, err = h.users.CreateUser(h.root(), create)
	expect(t, err, codes.InvalidArgument, "idempotency_key_reused")
}

// A required field is asked for by both registrations and by nothing else, and
// not before the answer that sign-up is closed.
func TestGRPCRequiredFieldAtSignUp(t *testing.T) {
	h := newHarness(t, withOPAQUE(true))
	tid, c := h.tenant("acme")
	must(h.fields.CreateUserField(h.root(), &chabipb.CreateUserFieldRequest{TenantId: tid, Name: "team", Label: "Team", Type: "string",
		Edit: strp("user"), RequiredAtSignUp: proto.Bool(true)}))(t)
	register := func(v values) error {
		_, err := h.auth.Register(h.basic(c), &chabipb.RegisterRequest{Email: "bob@example.com", Password: password, Fields: v})
		return err
	}
	start := func(v values) error {
		_, err := h.auth.StartOPAQUERegister(h.basic(c), &chabipb.StartOPAQUERegisterRequest{Email: "eve@example.com",
			RegistrationRequest: paketest.RegistrationRequest(), Fields: v})
		return err
	}
	null := &chabipb.FieldValue{Kind: &chabipb.FieldValue_NullValue{}}
	for _, call := range []func(values) error{register, start} {
		for _, v := range []values{nil, {"team": null}, {"team": text(" ")}} {
			if md := expect(t, call(v), codes.InvalidArgument, "validation_failed"); md["fields.team"] == "" {
				t.Fatalf("%v: details %v", v, md)
			}
		}
		if err := call(values{"team": text("Sales")}); err != nil {
			t.Fatal(err)
		}
	}
	must(h.users.CreateUser(h.root(), &chabipb.CreateUserRequest{TenantId: tid, Email: "new@example.com", Password: password}))(t)
	h.closeSignUp(tid)
	for _, call := range []func(values) error{register, start} {
		expect(t, call(values{"team": {}}), codes.PermissionDenied, "sign_up_closed")
	}
}

// What an application lists is what UserInfo has.
func TestGRPCTokenFields(t *testing.T) {
	h := newHarness(t, nil)
	tid, _ := h.tenant("acme")
	ids := map[string]string{}
	for name, edit := range map[string]string{"team": "user", "level": "user", "rating": "admin"} {
		ids[name] = must(h.fields.CreateUserField(h.root(), &chabipb.CreateUserFieldRequest{TenantId: tid, Name: name, Label: name, Type: "integer", Edit: &edit}))(t).GetUserField().GetId()
	}
	made := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: "lists", TokenFields: []string{"team"}}))(t)
	app := made.GetApplication()
	if !slices.Equal(app.GetTokenFields(), []string{"team"}) {
		t.Fatalf("created with %v", app.GetTokenFields())
	}
	c := client{app.GetClientId(), made.GetClientSecret()}
	uid, tok := h.user(c, "ada@example.com")
	must(h.users.UpdateUser(h.root(), &chabipb.UpdateUserRequest{TenantId: tid, Id: uid, Fields: values{"team": number(9007199254740991), "level": number(2), "rating": number(3)}}))(t)
	info := func(want values) {
		t.Helper()
		if got := must(h.oauth.UserInfo(h.bearer(tok.GetAccessToken()), &chabipb.UserInfoRequest{}))(t); got.GetSubject() != uid ||
			!proto.Equal(&chabipb.UserInfoResponse{Fields: got.GetFields()}, &chabipb.UserInfoResponse{Fields: want}) {
			t.Fatalf("UserInfo has %v, want %v", got, want)
		}
	}
	update := func(req *chabipb.UpdateApplicationRequest, want ...string) {
		t.Helper()
		req.TenantId, req.Id = tid, app.GetId()
		got := must(h.apps.UpdateApplication(h.root(), req))(t).GetApplication().GetTokenFields()
		read := must(h.apps.GetApplication(h.root(), &chabipb.GetApplicationRequest{TenantId: tid, Id: app.GetId()}))(t).GetApplication().GetTokenFields()
		if !slices.Equal(got, want) || !slices.Equal(read, want) {
			t.Fatalf("token_fields: %v, then %v, want %v", got, read, want)
		}
	}
	info(values{"team": number(9007199254740991)})
	update(&chabipb.UpdateApplicationRequest{Name: strp("renamed")}, "team")
	update(&chabipb.UpdateApplicationRequest{TokenFields: &chabipb.StringList{}})
	info(nil)
	update(&chabipb.UpdateApplicationRequest{TokenFields: &chabipb.StringList{Values: []string{"team", "level"}}}, "team", "level")
	info(values{"team": number(9007199254740991), "level": number(2)})

	for _, name := range []string{"nothing", "rating"} {
		_, err := h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: "second", TokenFields: []string{name}})
		_, err2 := h.apps.UpdateApplication(h.root(), &chabipb.UpdateApplicationRequest{TenantId: tid, Id: app.GetId(), TokenFields: &chabipb.StringList{Values: []string{name}}})
		for _, err := range []error{err, err2} {
			if md := expect(t, err, codes.InvalidArgument, "validation_failed"); md["token_fields"] == "" {
				t.Fatalf("%s: details %v", name, md)
			}
		}
	}

	// A listed field cannot be hidden. A deleted one leaves the list.
	_, err := h.fields.UpdateUserField(h.root(), &chabipb.UpdateUserFieldRequest{TenantId: tid, Id: ids["level"], Edit: strp("admin"), VisibleToUser: proto.Bool(false)})
	expect(t, err, codes.AlreadyExists, "user_field_in_token")
	must(h.fields.DeleteUserField(h.root(), &chabipb.DeleteUserFieldRequest{TenantId: tid, Id: ids["team"]}))(t)
	update(&chabipb.UpdateApplicationRequest{}, "level")
	info(values{"level": number(2)})
}

// A value that the store damaged is an internal error for whoever reads it, and
// is in no answer and no log. It opens no session, uses up no refresh token, and stops neither a list of
// users nor an administrator who changes, unlocks or repairs the user.
func TestGRPCDamagedValues(t *testing.T) {
	const leftOut = "a damaged field value is left out of an answer"
	// The harness drops what the service logs. Here both logs are one.
	logs, clock, st := &logBuffer{}, testutil.NewClock(), memory.New()
	log := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	svc := must(service.New(st, testutil.KeyRing(t), &mailer.Recorder{},
		service.Options{Issuer: "https://id.test", PBKDF2Iterations: 1000, Clock: clock.Now}, log))(t)
	h := serve(t, server.Deps{Service: svc, Gate: access.New(svc, adminKey, nil), Config: &config.Config{}, Log: log},
		&testutil.Env{Svc: svc, Store: st, Clock: clock}, logs)
	tid, c := h.tenant("acme")
	uid, tok := h.user(c, "ada@example.com")
	other, _ := h.user(c, "bob@example.com")
	id := must(h.fields.CreateUserField(h.root(), &chabipb.CreateUserFieldRequest{TenantId: tid, Name: "badge", Label: "Badge", Type: "integer", Edit: strp("user")}))(t).GetUserField().GetId()
	must(h.apps.UpdateApplication(h.root(), &chabipb.UpdateApplicationRequest{TenantId: tid, Id: appID(t, h, tid, c.id), TokenFields: &chabipb.StringList{Values: []string{"badge"}}}))(t)
	must(h.users.UpdateUser(h.root(), &chabipb.UpdateUserRequest{TenantId: tid, Id: other, Fields: values{"badge": number(5)}}))(t)
	sessions := func() int64 {
		t.Helper()
		return must(h.sessions.ListSessions(h.root(), &chabipb.ListSessionsRequest{TenantId: tid}))(t).GetTotal()
	}
	before := sessions()
	me := h.bearer(tok.GetAccessToken())
	login := &chabipb.LoginRequest{Email: "ada@example.com", Password: password}
	refresh := &chabipb.RefreshRequest{RefreshToken: tok.GetRefreshToken()}
	for i, damaged := range []string{`7654321.5`, `null`, `{"x":7654321}`, `[7654321]`, `"7654321"`, `true`, `7654321x`, `Zebra7654321`, `"7654321`, ``} {
		h.setValues(tid, uid, map[string]json.RawMessage{id: json.RawMessage(damaged)})
		for call, err := range map[string]error{
			"GetUser":  second(h.users.GetUser(h.root(), &chabipb.GetUserRequest{TenantId: tid, Id: uid})),
			"GetMe":    second(h.account.GetMe(me, &chabipb.GetMeRequest{})),
			"UserInfo": second(h.oauth.UserInfo(me, &chabipb.UserInfoRequest{})),
			"Login":    second(h.auth.Login(h.basic(c), login)),
			"Refresh":  second(h.auth.Refresh(h.basic(c), refresh)),
		} {
			t.Run(call+" "+damaged, func(t *testing.T) { expect(t, err, codes.Internal, "internal_error") })
		}
		if n := sessions(); n != before {
			t.Fatalf("%s: %d sessions, want %d", damaged, n, before)
		}
		shown := map[string]values{}
		for _, u := range must(h.users.ListUsers(h.root(), &chabipb.ListUsersRequest{TenantId: tid}))(t).GetUsers() {
			shown[u.GetId()] = u.GetFields()
		}
		if ada, ok := shown[uid]; len(shown) != 2 || !ok || len(ada) != 0 || !proto.Equal(shown[other]["badge"], number(5)) {
			t.Fatalf("%s: the list shows %v", damaged, shown)
		}

		// An administrator can still change and unlock the user: the answer
		// leaves the value out, the log says where it is, and it stays stored.
		logged := len(logs.records(t, leftOut))
		name := fmt.Sprintf("Ada %d", i)
		upd := must(h.users.UpdateUser(h.root(), &chabipb.UpdateUserRequest{TenantId: tid, Id: uid, Name: &name}))(t).GetUser()
		unl := must(h.users.UnlockUser(h.root(), &chabipb.UnlockUserRequest{TenantId: tid, Id: uid}))(t).GetUser()
		if upd.GetName() != name || len(upd.GetFields()) != 0 || unl.GetId() != uid || len(unl.GetFields()) != 0 {
			t.Fatalf("%s: updated %v, unlocked %v", damaged, upd, unl)
		}
		recs := logs.records(t, leftOut)[logged:]
		if len(recs) != 2 {
			t.Fatalf("%s: logged %v", damaged, recs)
		}
		for _, r := range recs {
			if r["user_id"] != uid || r["field_id"] != id {
				t.Fatalf("%s: the log names %v", damaged, r)
			}
		}
		// With an expected tag the whole user counts, so nothing is written.
		tag := upd.GetEtag()
		_, err := h.users.UpdateUser(h.root(), &chabipb.UpdateUserRequest{TenantId: tid, Id: uid, Name: strp("Eve"), IfMatch: &tag})
		expect(t, err, codes.Internal, "internal_error")
		u := must(st.GetUser(context.Background(), tid, uid))(t)
		if u.Name != upd.GetName() || string(u.Fields[id]) != damaged {
			t.Fatalf("%s: stored %q with the name %q", damaged, u.Fields[id], u.Name)
		}
		// "*" compares nothing, so it is as no expected tag.
		upd = must(h.users.UpdateUser(h.root(), &chabipb.UpdateUserRequest{TenantId: tid, Id: uid, Name: strp("Eve"), IfMatch: strp("*")}))(t).GetUser()
		if upd.GetName() != "Eve" || len(upd.GetFields()) != 0 {
			t.Fatalf("%s: updated with * %v", damaged, upd)
		}

		// They can replace the value or clear it.
		for _, x := range []struct{ send, want values }{
			{values{"badge": number(7)}, values{"badge": number(7)}},
			{values{"badge": {Kind: &chabipb.FieldValue_NullValue{}}}, values{}},
		} {
			h.setValues(tid, uid, map[string]json.RawMessage{id: json.RawMessage(damaged)})
			must(h.users.UpdateUser(h.root(), &chabipb.UpdateUserRequest{TenantId: tid, Id: uid, Fields: x.send}))(t)
			got := must(h.users.GetUser(h.root(), &chabipb.GetUserRequest{TenantId: tid, Id: uid}))(t).GetUser()
			if !proto.Equal(&chabipb.User{Fields: got.GetFields()}, &chabipb.User{Fields: x.want}) {
				t.Fatalf("%s: repaired to %v, want %v", damaged, got.GetFields(), x.want)
			}
		}
	}
	for what, text := range map[string]string{"answer": h.answers.String(), "log": h.logs.String()} {
		for _, s := range []string{"7654321", "Zebra", "invalid character"} {
			if strings.Contains(text, s) {
				t.Errorf("%q is in the %s: %s", s, what, text)
			}
		}
	}

	// Once the value is right again, the refresh token still works.
	h.setValues(tid, uid, map[string]json.RawMessage{id: json.RawMessage(`5`)})
	must(h.auth.Refresh(h.basic(c), refresh))(t)
	must(h.auth.Login(h.basic(c), login))(t)
}

// second is the error of a call.
func second[T any](_ T, err error) error { return err }
