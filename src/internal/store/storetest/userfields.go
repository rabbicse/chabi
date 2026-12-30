package storetest

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

func newUserField(tenantID, name string, at time.Time) *domain.UserField {
	return &domain.UserField{ID: security.NewID(), TenantID: tenantID, Name: name, Label: "The " + name,
		Type: domain.UserFieldBoolean, Options: []string{}, Edit: domain.UserFieldEditAdmin, CreatedAt: at, UpdatedAt: at}
}

func testUserFields(t *testing.T, f fixture) {
	tn, other := f.tenant("acme"), f.tenant("beta")
	at := ts(0).Add(123 * time.Millisecond)
	stored := func(want *domain.UserField) {
		t.Helper()
		got, err := f.st.GetUserField(ctx, want.TenantID, want.ID)
		must(t, err)
		sameJSON(t, "a user field (GetUserField)", want, got)
	}
	listed := func(tenantID string, want ...*domain.UserField) {
		t.Helper()
		got, err := f.st.ListUserFields(ctx, tenantID)
		must(t, err)
		if want == nil {
			want = []*domain.UserField{} // no list is nil
		}
		sameJSON(t, "the user fields (ListUserFields)", want, got)
	}
	listed(tn.ID)

	// Every member has a value here that is not its zero value.
	department := &domain.UserField{ID: security.NewID(), TenantID: tn.ID, Name: "department", Label: "Département <b>",
		Type: domain.UserFieldString, Options: []string{"R&D", "Sales \"é\"", "a;b"}, MaxLength: 40, Edit: domain.UserFieldEditUser,
		VisibleToUser: true, RequiredAtSignUp: true, CreatedAt: at.Add(time.Second), UpdatedAt: at.Add(2 * time.Second)}
	must(t, f.st.CreateUserField(ctx, department))
	stored(department)

	// A list that was never set reads as an empty one.
	noOptions := newUserField(tn.ID, "staff", at.Add(3*time.Second))
	noOptions.Options = nil
	must(t, f.st.CreateUserField(ctx, noOptions))
	noOptions.Options = []string{}
	stored(noOptions)

	// Oldest first, and by ID for those of the same millisecond.
	first, second := newUserField(tn.ID, "zeta", at), newUserField(tn.ID, "alpha", at)
	if first.ID > second.ID {
		first.ID, second.ID = second.ID, first.ID
	}
	must(t, f.st.CreateUserField(ctx, second))
	must(t, f.st.CreateUserField(ctx, first))
	listed(tn.ID, first, second, department, noOptions)

	// A read returns a copy.
	got, err := f.st.GetUserField(ctx, tn.ID, department.ID)
	must(t, err)
	got.Label, got.Options[0] = "changed", "changed"
	stored(department)

	// The name is unique in the tenant only; the ID is unique everywhere.
	wantErr(t, f.st.CreateUserField(ctx, newUserField(tn.ID, "department", at)), domain.ErrConflict)
	theirs := newUserField(other.ID, "department", at)
	must(t, f.st.CreateUserField(ctx, theirs))
	listed(other.ID, theirs)
	sameID := newUserField(other.ID, "unused", at)
	sameID.ID = department.ID
	wantErr(t, f.st.CreateUserField(ctx, sameID), domain.ErrConflict)
	wantErr(t, f.st.CreateUserField(ctx, newUserField("no-such-tenant", "department", at)), domain.ErrNotFound)
	listed("no-such-tenant")

	// Through another tenant the field does not exist.
	_, err = f.st.GetUserField(ctx, other.ID, department.ID)
	wantErr(t, err, domain.ErrNotFound)
	crossed := *department
	crossed.TenantID, crossed.Label = other.ID, "crossed"
	wantErr(t, f.st.UpdateUserField(ctx, &crossed, time.Time{}), domain.ErrNotFound)
	wantErr(t, f.st.UpdateUserField(ctx, &crossed, department.UpdatedAt), domain.ErrNotFound)
	wantErr(t, f.st.DeleteUserField(ctx, other.ID, department.ID), domain.ErrNotFound)
	stored(department)

	// An update writes everything but the name, the type and the creation time.
	changed := *department
	changed.Name, changed.Type, changed.CreatedAt = "renamed", domain.UserFieldInteger, at.Add(time.Hour)
	changed.Label, changed.Options, changed.MaxLength, changed.Edit = "Team", []string{}, 500, domain.UserFieldEditAdmin
	changed.VisibleToUser, changed.RequiredAtSignUp, changed.UpdatedAt = false, false, at.Add(time.Minute)
	for _, stale := range []time.Time{at, department.UpdatedAt.Add(time.Millisecond)} {
		wantErr(t, f.st.UpdateUserField(ctx, &changed, stale), store.ErrStale)
		stored(department)
	}
	must(t, f.st.UpdateUserField(ctx, &changed, department.UpdatedAt))
	changed.Name, changed.Type, changed.CreatedAt = department.Name, department.Type, department.CreatedAt
	stored(&changed)
	listed(tn.ID, first, second, &changed, noOptions)
	changed.Label, changed.Options, changed.UpdatedAt = "Unit", []string{"b", "a"}, at.Add(2*time.Minute)
	must(t, f.st.UpdateUserField(ctx, &changed, time.Time{})) // a zero expect always writes
	stored(&changed)

	// A deleted field frees its name, for a field with another ID.
	must(t, f.st.DeleteUserField(ctx, tn.ID, department.ID))
	_, err = f.st.GetUserField(ctx, tn.ID, department.ID)
	wantErr(t, err, domain.ErrNotFound)
	wantErr(t, f.st.DeleteUserField(ctx, tn.ID, department.ID), domain.ErrNotFound)
	wantErr(t, f.st.UpdateUserField(ctx, &changed, time.Time{}), domain.ErrNotFound)
	wantErr(t, f.st.UpdateUserField(ctx, &changed, changed.UpdatedAt), domain.ErrNotFound)
	again := newUserField(tn.ID, "department", at.Add(time.Hour))
	must(t, f.st.CreateUserField(ctx, again))
	stored(again)
	listed(tn.ID, first, second, noOptions, again)
	stored(theirs)
}

// wantFields compares the values byte for byte. No map and an empty one are
// the same.
func wantFields(t *testing.T, what string, got, want map[string]json.RawMessage) {
	t.Helper()
	if !maps.EqualFunc(got, want, func(a, b json.RawMessage) bool { return string(a) == string(b) }) {
		t.Fatalf("%s: got the values %q, want %q", what, got, want)
	}
}

// testUserFieldValues compares User.Fields itself: it is not in the JSON of a
// user, so sameJSON would not notice that it is gone.
func testUserFieldValues(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	text, number, flag, escaped := security.NewID(), security.NewID(), security.NewID(), security.NewID()
	values := func() map[string]json.RawMessage {
		return map[string]json.RawMessage{text: json.RawMessage(`"Sales \"é\" <b>"`), number: json.RawMessage(`9007199254740991`),
			flag: json.RawMessage(`false`), escaped: json.RawMessage(`"a\u2028b\t& c"`)}
	}
	g := f.group(tn.ID, "staff")
	u := &domain.User{ID: security.NewID(), TenantID: tn.ID, Email: "ada@example.com", Name: "Ada", PasswordHash: "h",
		Status: domain.StatusActive, CreatedAt: ts(0), UpdatedAt: ts(0), Fields: values()}
	must(t, f.st.CreateUser(ctx, u))
	must(t, f.st.AddGroupMember(ctx, tn.ID, g.ID, u.ID, ts(0)))
	stored := func(want map[string]json.RawMessage) {
		t.Helper()
		got, err := f.st.GetUser(ctx, tn.ID, u.ID)
		must(t, err)
		wantFields(t, "GetUser", got.Fields, want)
		got, err = f.st.GetUserByEmail(ctx, tn.ID, u.Email)
		must(t, err)
		wantFields(t, "GetUserByEmail", got.Fields, want)
		users, _, err := f.st.ListUsers(ctx, tn.ID, store.UserFilter{Email: u.Email}, store.Page{Limit: 10})
		must(t, err)
		members, _, err := f.st.ListGroupMembers(ctx, tn.ID, g.ID, store.Page{Limit: 10})
		must(t, err)
		if len(users) != 1 || len(members) != 1 {
			t.Fatalf("%d users and %d members, want 1 of each", len(users), len(members))
		}
		wantFields(t, "ListUsers", users[0].Fields, want)
		wantFields(t, "ListGroupMembers", members[0].Fields, want)
	}
	stored(values())

	// The store shares neither the map nor the bytes with its callers.
	spoil := func(m map[string]json.RawMessage) {
		copy(m[number], "1")
		delete(m, text)
		m["other"] = json.RawMessage(`1`)
	}
	spoil(u.Fields)
	stored(values())
	got, err := f.st.GetUser(ctx, tn.ID, u.ID)
	must(t, err)
	spoil(got.Fields)
	stored(values())

	// The writes that change only a part of the user keep the values.
	_, err = f.st.IncrementFailedLogins(ctx, tn.ID, u.ID)
	must(t, err)
	last := ts(time.Minute)
	must(t, f.st.ClearLoginFailures(ctx, tn.ID, u.ID, &last))
	stored(values())
	must(t, f.st.LockUser(ctx, tn.ID, u.ID, ts(time.Hour)))
	stored(values())
	must(t, f.st.RecordLogin(ctx, tn.ID, u.ID, ts(2*time.Minute)))
	stored(values())
	must(t, f.st.SetOPAQUERecord(ctx, f.opaqueRecord(u, 1), ts(0), ts(0))) // leaves updated_at at ts(0) for the updates below
	stored(values())
	f.mfa(u)
	stored(values())
	mfa, err := f.st.GetMFA(ctx, tn.ID, u.ID)
	must(t, err)
	confirmed := ts(time.Minute)
	mfa.ConfirmedAt, mfa.LastStep, mfa.RecoveryHashes = &confirmed, 1, []string{"hash"}
	must(t, f.st.UpdateMFA(ctx, mfa))
	stored(values())
	mfa, err = f.st.GetMFA(ctx, tn.ID, u.ID)
	must(t, err)
	must(t, f.st.DeleteMFA(ctx, mfa))
	stored(values())

	// An update replaces them all, unless it is stale.
	got, err = f.st.GetUser(ctx, tn.ID, u.ID)
	must(t, err)
	got.Fields, got.UpdatedAt = map[string]json.RawMessage{flag: json.RawMessage(`true`)}, ts(time.Minute)
	wantErr(t, f.st.UpdateUser(ctx, got, ts(time.Second)), store.ErrStale)
	stored(values())
	must(t, f.st.UpdateUser(ctx, got, ts(0)))
	stored(map[string]json.RawMessage{flag: json.RawMessage(`true`)})
	got.Fields = nil
	must(t, f.st.UpdateUser(ctx, got, time.Time{}))
	stored(nil)
	got.Fields = values()
	must(t, f.st.UpdateUser(ctx, got, time.Time{}))
	stored(values())
	got.Fields = map[string]json.RawMessage{}
	must(t, f.st.UpdateUser(ctx, got, time.Time{}))
	stored(nil)

	// A user created without any has none.
	none := f.user(tn.ID, "bob@example.com")
	got, err = f.st.GetUser(ctx, tn.ID, none.ID)
	must(t, err)
	wantFields(t, "a user without values", got.Fields, nil)
}

// testApplicationTokenFields compares Application.TokenFields itself, as
// testUserFieldValues does with the values.
func testApplicationTokenFields(t *testing.T, f fixture) {
	tn := f.tenant("acme")
	ids := make([]string, 10) // the most that an application can list
	for i := range ids {
		ids[i] = security.NewID()
	}
	stored := func(a *domain.Application, want []string) {
		t.Helper()
		check := func(what string, got *domain.Application) {
			t.Helper()
			if got.TokenFields == nil {
				t.Fatalf("%s: TokenFields is nil, want an empty list", what)
			}
			if !slices.Equal(got.TokenFields, want) {
				t.Fatalf("%s: TokenFields = %q, want %q", what, got.TokenFields, want)
			}
		}
		got, err := f.st.GetApplication(ctx, tn.ID, a.ID)
		must(t, err)
		check("GetApplication", got)
		got, err = f.st.GetApplicationByClientID(ctx, a.ClientID)
		must(t, err)
		check("GetApplicationByClientID", got)
		list, _, err := f.st.ListApplications(ctx, tn.ID, store.Page{Limit: 10})
		must(t, err)
		i := slices.IndexFunc(list, func(x *domain.Application) bool { return x.ID == a.ID })
		if i < 0 {
			t.Fatal("ListApplications does not list the application")
		}
		check("ListApplications", list[i])
	}
	plain := f.app(tn.ID, "plain")
	stored(plain, nil)

	a := *plain
	a.ID, a.ClientID, a.Name, a.TokenFields = security.NewID(), "app_"+security.NewID(), "web", slices.Clone(ids)
	must(t, f.st.CreateApplication(ctx, &a))
	stored(&a, ids)
	stored(plain, nil)

	// The store does not share the list with its callers.
	a.TokenFields[0] = "changed"
	stored(&a, ids)
	got, err := f.st.GetApplication(ctx, tn.ID, a.ID)
	must(t, err)
	got.TokenFields[0] = "changed"
	stored(&a, ids)

	slices.Reverse(ids)
	a.TokenFields, a.UpdatedAt = slices.Clone(ids), ts(time.Minute)
	must(t, f.st.UpdateApplication(ctx, &a, ts(0)))
	stored(&a, ids)
	a.TokenFields = ids[:1]
	wantErr(t, f.st.UpdateApplication(ctx, &a, ts(0)), store.ErrStale)
	stored(&a, ids)
	must(t, f.st.SetApplicationSSO(ctx, tn.ID, a.ID, true, ts(2*time.Minute)))
	stored(&a, ids)
	for i, none := range [][]string{nil, {}} {
		a.TokenFields = none
		must(t, f.st.UpdateApplication(ctx, &a, time.Time{}))
		stored(&a, nil)
		a.TokenFields = []string{fmt.Sprintf("id-%d", i)}
		must(t, f.st.UpdateApplication(ctx, &a, time.Time{}))
		stored(&a, a.TokenFields)
	}
}
