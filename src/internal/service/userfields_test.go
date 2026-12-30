package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// fieldInput is a valid new field; mod changes it.
func fieldInput(name, typ string, mod func(*service.UserFieldInput)) service.UserFieldInput {
	in := service.UserFieldInput{Name: &name, Label: ptr("A label"), Type: &typ}
	if mod != nil {
		mod(&in)
	}
	return in
}

func (w *world) field(name, typ string, mod func(*service.UserFieldInput)) *domain.UserField {
	w.t.Helper()
	f, err := w.Svc.CreateUserField(ctx, w.tenant.ID, fieldInput(name, typ, mod), meta)
	must(w.t, err)
	return f
}

func userEditable(in *service.UserFieldInput) { in.Edit = ptr(domain.UserFieldEditUser) }

// wantOnlyField wants a validation error on key and on nothing else.
func wantOnlyField(t *testing.T, err error, key string) {
	t.Helper()
	wantField(t, err, key)
	var de *domain.Error
	if errors.As(err, &de); de.Code != "validation_failed" || len(de.Details) != 1 {
		t.Fatalf("got %v with %v, want validation_failed on %q only", err, de.Details, key)
	}
}

func numbered(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprint("option ", i)
	}
	return out
}

func TestCreateUserFieldValidation(t *testing.T) {
	const str, num, yes = domain.UserFieldString, domain.UserFieldInteger, domain.UserFieldBoolean
	type in = service.UserFieldInput
	options := func(max int, o ...string) func(*in) {
		return func(i *in) {
			i.Options = &o
			if max > 0 {
				i.MaxLength = &max
			}
		}
	}
	for _, c := range []struct {
		name string
		typ  string
		mod  func(*in)
		key  string // of the error; "" when the field is accepted
	}{
		{"defaults", str, nil, ""},
		{"no name", str, func(i *in) { i.Name = nil }, "name"},
		{"empty name", str, func(i *in) { i.Name = ptr("") }, "name"},
		{"name of 1", str, func(i *in) { i.Name = ptr("a") }, ""},
		{"name of 40", str, func(i *in) { i.Name = ptr("a_9" + strings.Repeat("x", 37)) }, ""},
		{"name of 41", str, func(i *in) { i.Name = ptr(strings.Repeat("x", 41)) }, "name"},
		{"name with a capital", str, func(i *in) { i.Name = ptr("aB") }, "name"},
		{"name with a digit first", str, func(i *in) { i.Name = ptr("1a") }, "name"},
		{"name with _ first", str, func(i *in) { i.Name = ptr("_a") }, "name"},
		{"name with -", str, func(i *in) { i.Name = ptr("a-b") }, "name"},
		{"name with a line end", str, func(i *in) { i.Name = ptr("ab\n") }, "name"},
		{"name with a space", str, func(i *in) { i.Name = ptr(" ab") }, "name"},

		{"no label", str, func(i *in) { i.Label = nil }, "label"},
		{"blank label", str, func(i *in) { i.Label = ptr(" \t ") }, "label"},
		{"label of 80 characters", str, func(i *in) { i.Label = ptr(" " + strings.Repeat("é", 80) + " ") }, ""},
		{"label of 81 characters", str, func(i *in) { i.Label = ptr(strings.Repeat("é", 81)) }, "label"},
		{"label with a line end", str, func(i *in) { i.Label = ptr("a\nb") }, "label"},
		{"label with DEL", str, func(i *in) { i.Label = ptr("a\x7fb") }, "label"},
		{"label with a C1 control", str, func(i *in) { i.Label = ptr("a\u0090b") }, "label"},
		{"label not in UTF-8", str, func(i *in) { i.Label = ptr("a\xff") }, "label"},

		{"no type", str, func(i *in) { i.Type = nil }, "type"},
		{"unknown type", "number", nil, "type"},
		{"integer", num, nil, ""},
		{"boolean", yes, nil, ""},

		{"no options", str, options(0), ""},
		{"50 options", str, options(0, numbered(50)...), ""},
		{"51 options", str, options(0, numbered(51)...), "options"},
		{"the same option twice", str, options(0, "a", "b", "a"), "options"},
		{"options that differ in case and spaces", str, options(0, "a", "A", " a"), ""},
		{"empty option", str, options(0, "a", ""), "options"},
		{"option of the default length", str, options(0, strings.Repeat("é", 200)), ""},
		{"option over the default length", str, options(0, strings.Repeat("é", 201)), "options"},
		{"option of max_length", str, options(3, "ééé"), ""},
		{"option over max_length", str, options(3, "éééé"), "options"},
		{"option with a tab", str, options(0, "a\tb"), "options"},
		{"option not in UTF-8", str, options(0, "\xff"), "options"},
		{"options of an integer", num, options(0, "1"), "options"},
		{"options of a boolean", yes, options(0, "true"), "options"},
		{"empty options of an integer", num, options(0), ""},

		{"max_length 0", str, func(i *in) { i.MaxLength = ptr(0) }, "max_length"},
		{"max_length -1", str, func(i *in) { i.MaxLength = ptr(-1) }, "max_length"},
		{"max_length 1", str, func(i *in) { i.MaxLength = ptr(1) }, ""},
		{"max_length 500", str, func(i *in) { i.MaxLength = ptr(500) }, ""},
		{"max_length 501", str, func(i *in) { i.MaxLength = ptr(501) }, "max_length"},
		{"max_length of an integer", num, func(i *in) { i.MaxLength = ptr(5) }, "max_length"},
		{"max_length 0 of a boolean", yes, func(i *in) { i.MaxLength = ptr(0) }, "max_length"},

		{"edit user", str, userEditable, ""},
		{"edit admin", str, func(i *in) { i.Edit = ptr("admin") }, ""},
		{"unknown edit", str, func(i *in) { i.Edit = ptr("User") }, "edit"},
		{"empty edit", str, func(i *in) { i.Edit = ptr("") }, "edit"},
		{"required, edit user", yes, func(i *in) { userEditable(i); i.RequiredAtSignUp = ptr(true) }, ""},
		{"required, edit admin", yes, func(i *in) { i.RequiredAtSignUp = ptr(true) }, "required_at_sign_up"},
		{"not required, edit admin", yes, func(i *in) { i.RequiredAtSignUp = ptr(false) }, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t, nil)
			f, err := w.Svc.CreateUserField(ctx, w.tenant.ID, fieldInput("department", c.typ, c.mod), meta)
			list, lerr := w.Svc.ListUserFields(ctx, w.tenant.ID)
			must(t, lerr)
			if c.key != "" {
				wantOnlyField(t, err, c.key)
				if len(list) != 0 {
					t.Fatalf("a refused field was stored: %+v", list[0])
				}
				return
			}
			must(t, err)
			if len(list) != 1 || !reflect.DeepEqual(list[0], f) {
				t.Fatalf("stored %+v, returned %+v", list, f)
			}
		})
	}

	w := newWorld(t, nil)
	got := w.field("department", str, func(i *in) { i.Label = ptr(" Department ") })
	want := &domain.UserField{ID: got.ID, TenantID: w.tenant.ID, Name: "department", Label: "Department", Type: str,
		Options: []string{}, MaxLength: 200, Edit: "admin", CreatedAt: got.CreatedAt, UpdatedAt: got.CreatedAt}
	if got.ID == "" || !got.CreatedAt.Equal(w.Clock.Now()) || !reflect.DeepEqual(got, want) {
		t.Fatalf("defaults: %+v, want %+v", got, want)
	}
	if n := w.field("badge", num, nil).MaxLength; n != 0 {
		t.Fatalf("max_length of an integer is %d, want 0", n)
	}
	_, err := w.Svc.CreateUserField(ctx, w.tenant.ID, fieldInput("department", num, nil), meta)
	wantCode(t, err, domain.KindConflict, "name_taken")
	_, err = w.Svc.CreateUserField(ctx, "nope", fieldInput("department", num, nil), meta)
	wantErr(t, err, domain.ErrNotFound)
}

func TestUpdateUserField(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	f := w.field("department", domain.UserFieldString, func(i *service.UserFieldInput) {
		i.Options, i.MaxLength = &[]string{"Sales", "Support"}, ptr(10)
	})
	update := func(in service.UserFieldInput) (*domain.UserField, error) {
		return w.Svc.UpdateUserField(ctx, tid, f.ID, in, meta)
	}

	for _, c := range []struct {
		name string
		in   service.UserFieldInput
		key  string
	}{
		{"blank label", service.UserFieldInput{Label: ptr(" ")}, "label"},
		{"empty option", service.UserFieldInput{Options: &[]string{""}}, "options"},
		{"long option", service.UserFieldInput{Options: &[]string{"Accounting & more"}}, "options"},
		{"max_length below the options", service.UserFieldInput{MaxLength: ptr(6)}, "max_length"},
		{"max_length 0", service.UserFieldInput{MaxLength: ptr(0)}, "max_length"},
		{"edit", service.UserFieldInput{Edit: ptr("nobody")}, "edit"},
		{"required", service.UserFieldInput{RequiredAtSignUp: ptr(true)}, "required_at_sign_up"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := update(c.in)
			wantOnlyField(t, err, c.key)
			got, err := w.Svc.GetUserField(ctx, tid, f.ID)
			must(t, err)
			if !reflect.DeepEqual(got, f) {
				t.Fatalf("a refused update wrote %+v", got)
			}
		})
	}

	got, err := update(service.UserFieldInput{Label: ptr(" Team "), Options: &[]string{}, MaxLength: ptr(1)})
	must(t, err)
	want := *f
	want.Label, want.Options, want.MaxLength, want.UpdatedAt = "Team", []string{}, 1, got.UpdatedAt
	if !reflect.DeepEqual(got, &want) || !got.UpdatedAt.After(f.UpdatedAt) {
		t.Fatalf("updated %+v, want %+v", got, want)
	}
	stored, err := w.Svc.GetUserField(ctx, tid, f.ID)
	must(t, err)
	if !reflect.DeepEqual(stored, got) {
		t.Fatalf("stored %+v, returned %+v", stored, got)
	}
}

func TestUserFieldNameAndTypeCannotChange(t *testing.T) {
	w := newWorld(t, nil)
	f := w.field("badge", domain.UserFieldInteger, nil)
	for _, c := range []struct {
		in  service.UserFieldInput
		key string
	}{
		{service.UserFieldInput{Name: ptr("number")}, "name"},
		{service.UserFieldInput{Name: ptr("badge")}, "name"},
		{service.UserFieldInput{Type: ptr(domain.UserFieldString)}, "type"},
		{service.UserFieldInput{Type: ptr(domain.UserFieldInteger)}, "type"},
	} {
		c.in.Label = ptr("Changed")
		_, err := w.Svc.UpdateUserField(ctx, w.tenant.ID, f.ID, c.in, meta)
		wantOnlyField(t, err, c.key)
	}
	got, err := w.Svc.GetUserField(ctx, w.tenant.ID, f.ID)
	must(t, err)
	if !reflect.DeepEqual(got, f) {
		t.Fatalf("a refused update wrote %+v", got)
	}
}

func TestUserEditableFieldIsAlwaysVisible(t *testing.T) {
	w := newWorld(t, nil)
	tid := w.tenant.ID
	type in = service.UserFieldInput
	stored := func(id string, visible bool, edit string) {
		t.Helper()
		f, err := w.Svc.GetUserField(ctx, tid, id)
		must(t, err)
		if f.VisibleToUser != visible || f.Edit != edit {
			t.Fatalf("stored visible %v, edit %q; want %v, %q", f.VisibleToUser, f.Edit, visible, edit)
		}
	}
	update := func(id string, i in) error {
		_, err := w.Svc.UpdateUserField(ctx, tid, id, i, meta)
		return err
	}

	phone := w.field("phone", domain.UserFieldString, userEditable)
	stored(phone.ID, true, "user")
	_, err := w.Svc.CreateUserField(ctx, tid, fieldInput("city", domain.UserFieldString, func(i *in) {
		userEditable(i)
		i.VisibleToUser = ptr(false)
	}), meta)
	wantOnlyField(t, err, "visible_to_user")

	badge := w.field("badge", domain.UserFieldInteger, nil)
	stored(badge.ID, false, "admin")
	wantOnlyField(t, update(badge.ID, in{Edit: ptr("user"), VisibleToUser: ptr(false)}), "visible_to_user")
	stored(badge.ID, false, "admin")
	must(t, update(badge.ID, in{Edit: ptr("user"), RequiredAtSignUp: ptr(true)}))
	stored(badge.ID, true, "user")
	wantOnlyField(t, update(badge.ID, in{VisibleToUser: ptr(false)}), "visible_to_user")
	stored(badge.ID, true, "user")

	// Back to administrators only: not while it is asked for at sign-up.
	wantOnlyField(t, update(badge.ID, in{Edit: ptr("admin")}), "required_at_sign_up")
	stored(badge.ID, true, "user")
	must(t, update(badge.ID, in{Edit: ptr("admin"), RequiredAtSignUp: ptr(false)}))
	stored(badge.ID, true, "admin") // it stays visible until it is hidden
	must(t, update(badge.ID, in{VisibleToUser: ptr(false)}))
	stored(badge.ID, false, "admin")
	must(t, update(phone.ID, in{Edit: ptr("admin"), VisibleToUser: ptr(false)}))
	stored(phone.ID, false, "admin")
}

func TestUserFieldLimit(t *testing.T) {
	w := newWorld(t, nil)
	var first *domain.UserField
	for i := range 30 {
		f := w.field(fmt.Sprint("f", i), domain.UserFieldBoolean, nil)
		if i == 0 {
			first = f
		}
	}
	more := fieldInput("one_more", domain.UserFieldBoolean, nil)
	_, err := w.Svc.CreateUserField(ctx, w.tenant.ID, more, meta)
	wantCode(t, err, domain.KindConflict, "user_field_limit_reached")
	other, _, _ := w.newTenant("globex")
	_, err = w.Svc.CreateUserField(ctx, other.ID, more, meta)
	must(t, err)
	must(t, w.Svc.DeleteUserField(ctx, w.tenant.ID, first.ID, meta))
	_, err = w.Svc.CreateUserField(ctx, w.tenant.ID, more, meta)
	must(t, err)
	_, err = w.Svc.CreateUserField(ctx, w.tenant.ID, fieldInput("another", domain.UserFieldBoolean, nil), meta)
	wantErr(t, err, domain.ErrUserFieldLimitReached)
}

func TestUserFieldOfAnotherTenant(t *testing.T) {
	w := newWorld(t, nil)
	f := w.field("badge", domain.UserFieldInteger, nil)
	other, _, _ := w.newTenant("globex")
	for _, c := range []struct{ name, tenantID, id string }{
		{"another tenant", other.ID, f.ID},
		{"unknown", w.tenant.ID, "nope"},
	} {
		_, err := w.Svc.GetUserField(ctx, c.tenantID, c.id)
		if !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("%s: get: %v", c.name, err)
		}
		_, err = w.Svc.UpdateUserField(ctx, c.tenantID, c.id, service.UserFieldInput{Label: ptr("Mine")}, meta)
		if !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("%s: update: %v", c.name, err)
		}
		if err := w.Svc.DeleteUserField(ctx, c.tenantID, c.id, meta); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("%s: delete: %v", c.name, err)
		}
	}
	list, err := w.Svc.ListUserFields(ctx, other.ID)
	must(t, err)
	if len(list) != 0 {
		t.Fatalf("the other tenant lists %+v", list)
	}
	got, err := w.Svc.GetUserField(ctx, w.tenant.ID, f.ID)
	must(t, err)
	if !reflect.DeepEqual(got, f) {
		t.Fatalf("the field changed: %+v", got)
	}
	// The name is free in the other tenant.
	_, err = w.Svc.CreateUserField(ctx, other.ID, fieldInput("badge", domain.UserFieldInteger, nil), meta)
	must(t, err)
}

func TestUserFieldConditionalUpdate(t *testing.T) {
	b := &barrierStore{Store: memory.New()}
	w := &world{Env: testutil.NewEnv(t, b, nil), t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	tid := w.tenant.ID
	f := w.field("team", domain.UserFieldString, nil)
	tag := service.ETag(f)
	got, err := w.Svc.UpdateUserField(ctx, tid, f.ID, service.UserFieldInput{Label: ptr("Team")}, ifMatch(tag))
	must(t, err)
	_, err = w.Svc.UpdateUserField(ctx, tid, f.ID, service.UserFieldInput{Label: ptr("Stale")}, ifMatch(tag))
	wantPrecondition(t, err)
	now, err := w.Svc.GetUserField(ctx, tid, f.ID)
	must(t, err)
	if now.Label != "Team" || service.ETag(now) != service.ETag(got) {
		t.Fatalf("a refused update wrote %+v", now)
	}

	// Two updates that read the same version, without If-Match: both apply.
	b.arm("user_field", 2)
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i, in := range []service.UserFieldInput{{Label: ptr("Squad")}, {MaxLength: ptr(7)}} {
		wg.Go(func() { _, errs[i] = w.Svc.UpdateUserField(ctx, tid, f.ID, in, meta) })
	}
	wg.Wait()
	must(t, errors.Join(errs...))
	now, err = w.Svc.GetUserField(ctx, tid, f.ID)
	must(t, err)
	if now.Label != "Squad" || now.MaxLength != 7 {
		t.Fatalf("one of two updates was lost: %+v", now)
	}
}

func TestUserFieldCreateIsIdempotent(t *testing.T) {
	w := newWorld(t, nil)
	in := fieldInput("team", domain.UserFieldString, nil)
	f, err := w.Svc.CreateUserField(ctx, w.tenant.ID, in, keyed("k"))
	must(t, err)
	in.Options = &[]string{} // none and an empty list are the same request
	m, r := replayed("k")
	again, err := w.Svc.CreateUserField(ctx, w.tenant.ID, in, m)
	must(t, err)
	if !*r || !reflect.DeepEqual(again, f) {
		t.Fatalf("replayed %v: %+v, want %+v", *r, again, f)
	}
	for name, change := range map[string]func(*service.UserFieldInput){
		"name":                func(i *service.UserFieldInput) { i.Name = ptr("squad") },
		"label":               func(i *service.UserFieldInput) { i.Label = ptr("Other") },
		"type":                func(i *service.UserFieldInput) { i.Type = ptr(domain.UserFieldInteger) },
		"options":             func(i *service.UserFieldInput) { i.Options = &[]string{"a"} },
		"max_length":          func(i *service.UserFieldInput) { i.MaxLength = ptr(5) },
		"edit":                userEditable,
		"visible_to_user":     func(i *service.UserFieldInput) { i.VisibleToUser = ptr(true) },
		"required_at_sign_up": func(i *service.UserFieldInput) { i.RequiredAtSignUp = ptr(true) },
	} {
		t.Run("another "+name, func(t *testing.T) {
			other := in
			change(&other)
			_, err := w.Svc.CreateUserField(ctx, w.tenant.ID, other, keyed("k"))
			wantCode(t, err, domain.KindUnprocessable, "idempotency_key_reused")
		})
	}
	if n := eventsIn(w, w.tenant.ID, "user_field.created"); n != 1 {
		t.Fatalf("%d user_field.created events, want 1", n)
	}
}

func TestUserFieldAudit(t *testing.T) {
	type in = service.UserFieldInput
	type md = map[string]string
	w := newWorld(t, nil)
	tid := w.tenant.ID
	const canary = "CANARY"
	f := w.field("team", domain.UserFieldString, func(i *in) {
		i.Label, i.Options = ptr(canary), &[]string{canary}
	})
	w.wantEvent("user_field.created", f.ID, md{"name": "team"})

	for _, c := range []struct {
		name string
		in   in
		want md
	}{
		{"label and options", in{Label: ptr(canary + "2"), Options: &[]string{canary, canary + "2"}, MaxLength: ptr(100)},
			md{"changed": "label options max_length"}},
		{"only what differs", in{Label: ptr(canary), MaxLength: ptr(100), Edit: ptr("admin")}, md{"changed": "label"}},
		{"nothing", in{Label: ptr(canary)}, md{"changed": ""}},
		{"visible", in{VisibleToUser: ptr(true)}, md{"changed": "visible_to_user", "visible_to_user": "false->true"}},
		{"hidden", in{VisibleToUser: ptr(false)}, md{"changed": "visible_to_user"}},
		{"editable, and so visible", in{Edit: ptr("user"), RequiredAtSignUp: ptr(true)},
			md{"changed": "edit visible_to_user required_at_sign_up", "edit": "admin->user", "visible_to_user": "false->true"}},
		{"not editable", in{Edit: ptr("admin"), RequiredAtSignUp: ptr(false)}, md{"changed": "edit required_at_sign_up"}},
		{"editable again", in{Edit: ptr("user")}, md{"changed": "edit", "edit": "admin->user"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			seen := map[string]bool{}
			for _, e := range w.auditEvents(tid, "user_field.updated") {
				seen[e.ID] = true
			}
			_, err := w.Svc.UpdateUserField(ctx, tid, f.ID, c.in, meta)
			must(t, err)
			events := slices.DeleteFunc(w.auditEvents(tid, "user_field.updated"), func(e *domain.AuditEvent) bool { return seen[e.ID] })
			c.want["name"] = "team"
			if len(events) != 1 || events[0].TargetID != f.ID || !reflect.DeepEqual(events[0].Metadata, c.want) {
				t.Fatalf("got %+v, want one event with %v", events, c.want)
			}
		})
	}

	before := len(w.trail(tid))
	_, err := w.Svc.UpdateUserField(ctx, tid, f.ID, in{Label: ptr("")}, meta)
	wantOnlyField(t, err, "label")
	if n := len(w.trail(tid)); n != before {
		t.Errorf("a refused update left %d events", n-before)
	}
	must(t, w.Svc.DeleteUserField(ctx, tid, f.ID, meta))
	w.wantEvent("user_field.deleted", f.ID, md{"name": "team"})
	for _, e := range w.trail(tid) {
		if strings.Contains(fmt.Sprint(e.Metadata), canary) {
			t.Errorf("%s holds a label or an option: %v", e.Type, e.Metadata)
		}
	}
}

func TestSignUpFieldsShowsOnlyUserFields(t *testing.T) {
	w := newWorld(t, nil)
	type in = service.UserFieldInput
	list, err := w.Svc.SignUpFields(ctx, w.app)
	must(t, err)
	if list == nil || len(list) != 0 {
		t.Fatalf("without fields: %#v, want an empty list", list)
	}
	w.field("rating", domain.UserFieldInteger, nil)
	w.field("badge", domain.UserFieldInteger, func(i *in) { i.VisibleToUser = ptr(true) })
	w.field("team", domain.UserFieldString, func(i *in) {
		userEditable(i)
		i.Options, i.MaxLength, i.RequiredAtSignUp = &[]string{"red", "blue"}, ptr(20), ptr(true)
	})
	w.Clock.Advance(time.Second)
	w.field("newsletter", domain.UserFieldBoolean, userEditable)
	other, otherApp, _ := w.newTenant("globex")
	_, err = w.Svc.CreateUserField(ctx, other.ID, fieldInput("elsewhere", domain.UserFieldString, userEditable), meta)
	must(t, err)

	want := []service.SignUpField{
		{Name: "team", Label: "A label", Type: "string", Options: []string{"red", "blue"}, MaxLength: 20, RequiredAtSignUp: true},
		{Name: "newsletter", Label: "A label", Type: "boolean", Options: []string{}},
	}
	check := func() {
		t.Helper()
		if list, err = w.Svc.SignUpFields(ctx, w.app); err != nil || !reflect.DeepEqual(list, want) {
			t.Fatalf("got %+v, %v; want %+v", list, err, want)
		}
	}
	check()
	b, err := json.Marshal(list[1])
	must(t, err)
	// No ID, and nothing about who edits or sees it.
	if string(b) != `{"name":"newsletter","label":"A label","type":"boolean","options":[],"max_length":0,"required_at_sign_up":false}` {
		t.Fatalf("a client gets %s", b)
	}
	list, err = w.Svc.SignUpFields(ctx, otherApp)
	must(t, err)
	if len(list) != 1 || list[0].Name != "elsewhere" {
		t.Fatalf("the other tenant's: %+v", list)
	}

	// Closing sign-up does not change the list.
	_, err = w.Svc.UpdateTenantPolicy(ctx, w.tenant.ID, service.TenantPolicyInput{SignUp: ptr(domain.SignUpInvited)}, meta)
	must(t, err)
	check()
}

// listBarrier holds the first two reads of the declarations until both have
// read, so that neither create sees the other's field.
type listBarrier struct {
	store.Store
	armed atomic.Bool
	left  atomic.Int64
	both  sync.WaitGroup
}

func (b *listBarrier) ListUserFields(c context.Context, tenantID string) ([]*domain.UserField, error) {
	l, err := b.Store.ListUserFields(c, tenantID)
	if b.armed.Load() && b.left.Add(-1) >= 0 {
		b.both.Done()
		b.both.Wait()
	}
	return l, err
}

// TestSimultaneousFieldsOfOneName: two creates that have both found the name
// free give one field.
func TestSimultaneousFieldsOfOneName(t *testing.T) {
	b := &listBarrier{Store: memory.New()}
	w := newWorldOn(t, b, nil)
	b.left.Store(2)
	b.both.Add(2)
	b.armed.Store(true)
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := w.Svc.CreateUserField(ctx, w.tenant.ID, fieldInput("team", domain.UserFieldString, nil), meta)
			errs <- err
		}()
	}
	first, second := <-errs, <-errs
	if first != nil {
		first, second = second, first
	}
	must(t, first)
	wantCode(t, second, domain.KindConflict, "name_taken")
	list, err := w.Svc.ListUserFields(ctx, w.tenant.ID)
	must(t, err)
	if len(list) != 1 || w.events("user_field.created") != 1 {
		t.Fatalf("%d fields and %d events, want 1 and 1", len(list), w.events("user_field.created"))
	}
}
