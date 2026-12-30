package service_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// fieldStore counts the reads of the declarations, and fails them while err is
// set.
type fieldStore struct {
	store.Store
	reads int
	err   error
}

func (s *fieldStore) ListUserFields(ctx context.Context, tenantID string) ([]*domain.UserField, error) {
	s.reads++
	if s.err != nil {
		return nil, s.err
	}
	return s.Store.ListUserFields(ctx, tenantID)
}

func newFieldWorld(t *testing.T) (*world, *fieldStore) {
	t.Helper()
	st := &fieldStore{Store: memory.New()}
	w := &world{Env: testutil.NewEnv(t, st, nil), t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	return w, st
}

func (w *world) declare(name string, visible bool) *domain.UserField {
	w.t.Helper()
	f := &domain.UserField{ID: security.NewID(), TenantID: w.tenant.ID, Name: name, Label: name, Type: domain.UserFieldString,
		Options: []string{}, MaxLength: 200, Edit: domain.UserFieldEditAdmin, VisibleToUser: visible,
		CreatedAt: w.Clock.Now(), UpdatedAt: w.Clock.Now()}
	must(w.t, w.Store.CreateUserField(ctx, f))
	return f
}

// setFields replaces the user's values in the store.
func (w *world) setFields(userID string, values map[string]json.RawMessage) *domain.User {
	w.t.Helper()
	u, err := w.Store.GetUser(ctx, w.tenant.ID, userID)
	must(w.t, err)
	read := u.UpdatedAt
	u.Fields = values
	must(w.t, w.Store.UpdateUser(ctx, u, read))
	return u
}

// hrUser is a user with a value in a visible field, one in a hidden field and
// one whose declaration is gone.
func (w *world) hrUser(email string) *domain.User {
	w.t.Helper()
	team, rating := w.declare("team", true), w.declare("rating", false)
	return w.setFields(w.register(email).ID, map[string]json.RawMessage{
		team.ID: json.RawMessage(`"R&D <b>"`), rating.ID: json.RawMessage(`"secret-low"`), security.NewID(): json.RawMessage(`"orphan"`)})
}

func wantValues(t *testing.T, what string, v *service.UserView, want map[string]string) {
	t.Helper()
	got := map[string]string{}
	for name, raw := range v.Fields {
		got[name] = string(raw)
	}
	if v.Fields == nil || !maps.Equal(got, want) {
		t.Fatalf("%s: fields = %v, want %v", what, got, want)
	}
}

var (
	seenByUser  = map[string]string{"team": `"R&D <b>"`}
	seenByAdmin = map[string]string{"team": `"R&D <b>"`, "rating": `"secret-low"`}
)

func TestUserViewHidesHiddenFields(t *testing.T) {
	w := newWorld(t, nil)
	u := w.hrUser("ada@example.com")
	v, err := service.UserViewOf(w.Svc, ctx, u)
	must(t, err)
	wantValues(t, "userView", v, seenByUser)
	v, err = service.AdminUserViewOf(w.Svc, ctx, u)
	must(t, err)
	wantValues(t, "adminUserView", v, seenByAdmin)

	// Without values, the answer has an empty object.
	v, err = service.UserViewOf(w.Svc, ctx, &domain.User{ID: "u", TenantID: w.tenant.ID})
	must(t, err)
	if b, _ := json.Marshal(v); !strings.Contains(string(b), `"fields":{}`) {
		t.Fatalf("no empty fields object in %s", b)
	}
}

func TestRawUserShowsNoFields(t *testing.T) {
	for _, v := range []any{
		&domain.User{Fields: map[string]json.RawMessage{"the-id": json.RawMessage(`"the-value"`)}},
		&domain.Application{TokenFields: []string{"the-id"}},
	} {
		b, err := json.Marshal(v)
		must(t, err)
		if s := string(b); strings.Contains(s, "the-id") || strings.Contains(s, "the-value") {
			t.Fatalf("the JSON of %T shows a field: %s", v, s)
		}
	}
}

func TestUserViewsReadDeclarationsOnce(t *testing.T) {
	w, st := newFieldWorld(t)
	f := w.declare("team", true)
	var with, without []*domain.User
	for i := range 20 {
		u := domain.User{ID: fmt.Sprint(i), TenantID: w.tenant.ID}
		without = append(without, &u)
		filled := u
		filled.Fields = map[string]json.RawMessage{f.ID: json.RawMessage(`"x"`)}
		with = append(with, &filled)
	}
	for _, c := range []struct {
		name  string
		users []*domain.User
		reads int
	}{{"with values", with, 1}, {"without values", without, 0}, {"no users", nil, 0}} {
		st.reads = 0
		vs, err := service.AdminUserViewsOf(w.Svc, ctx, w.tenant.ID, c.users)
		must(t, err)
		if len(vs) != len(c.users) || vs == nil || st.reads != c.reads {
			t.Fatalf("%s: %d views with %d reads, want %d with %d", c.name, len(vs), st.reads, len(c.users), c.reads)
		}
	}
}

func TestUserViewTagIsStable(t *testing.T) {
	w := newWorld(t, nil)
	values := map[string]json.RawMessage{}
	for i := range 10 {
		values[w.declare(fmt.Sprintf("field_%d", i), true).ID] = json.RawMessage(fmt.Sprint(i))
	}
	u := &domain.User{ID: "u", TenantID: w.tenant.ID, Fields: values}
	tags := map[string]bool{}
	for range 100 {
		v, err := service.UserViewOf(w.Svc, ctx, u)
		must(t, err)
		if len(v.Fields) != 10 {
			t.Fatalf("%d fields, want 10", len(v.Fields))
		}
		tags[service.ETag(v)] = true
	}
	if len(tags) != 1 {
		t.Fatalf("100 tags of one user gave %d different ones", len(tags))
	}
}

// TestExitsShowWhatTheirReaderMaySee calls one exit of each kind; every
// sign-in ends in the signIn that Login uses.
func TestExitsShowWhatTheirReaderMaySee(t *testing.T) {
	w := newWorld(t, nil)
	u := w.hrUser("ada@example.com")
	g, err := w.Svc.CreateGroup(ctx, w.tenant.ID, "staff", "", meta)
	must(t, err)
	must(t, w.Svc.AddGroupMember(ctx, w.tenant.ID, g.ID, u.ID, meta))

	tok, v, err := w.Svc.Login(ctx, w.app, "ada@example.com", password, meta)
	must(t, err)
	wantValues(t, "Login", v, seenByUser)
	if v.LastLoginAt == nil {
		t.Fatal("the sign-in's own time is not in its answer")
	}
	p, err := w.Svc.Authenticate(ctx, tok.AccessToken)
	must(t, err)
	pr, err := w.Svc.GetProfile(ctx, p)
	must(t, err)
	wantValues(t, "GetProfile", pr.UserView, seenByUser)
	pr, err = w.Svc.UpdateProfile(ctx, p, "Ada L", service.Meta{IfMatch: service.ProfileETag(pr)})
	must(t, err)
	wantValues(t, "UpdateProfile", pr.UserView, seenByUser)

	v, err = w.Svc.GetUser(ctx, w.tenant.ID, u.ID)
	must(t, err)
	wantValues(t, "GetUser", v, seenByAdmin)
	v, err = w.Svc.UpdateUser(ctx, w.tenant.ID, u.ID, service.UserInput{Name: ptr("Ada")}, service.Meta{IfMatch: service.ETag(v)})
	must(t, err)
	wantValues(t, "UpdateUser", v, seenByAdmin)
	v, err = w.Svc.UnlockUser(ctx, w.tenant.ID, u.ID, meta)
	must(t, err)
	wantValues(t, "UnlockUser", v, seenByAdmin)
	users, _, err := w.Svc.ListUsers(ctx, w.tenant.ID, store.UserFilter{}, service.PageRequest{Limit: 5})
	must(t, err)
	wantValues(t, "ListUsers", users[0], seenByAdmin)
	members, _, err := w.Svc.ListGroupMembers(ctx, w.tenant.ID, g.ID, service.PageRequest{Limit: 5})
	must(t, err)
	wantValues(t, "ListGroupMembers", members[0], seenByAdmin)
}

// TestSignInWithoutDeclarationsOpensNothing: the declarations are read before
// the session is opened.
func TestSignInWithoutDeclarationsOpensNothing(t *testing.T) {
	w, st := newFieldWorld(t)
	u := w.hrUser("ada@example.com")
	st.err = errors.New("no database")
	_, _, err := w.Svc.Login(ctx, w.app, "ada@example.com", password, meta)
	wantErr(t, err, st.err)
	_, n, err := w.Store.ListSessions(ctx, w.tenant.ID, store.SessionFilter{UserID: u.ID, Now: w.Clock.Now()}, store.Page{Limit: 1})
	must(t, err)
	if n != 0 {
		t.Fatalf("the refused sign-in left %d sessions", n)
	}
}

func TestApplicationViewNamesTokenFields(t *testing.T) {
	w, st := newFieldWorld(t)
	team, rating := w.declare("team", true), w.declare("rating", false)
	st.reads = 0
	get := func(want ...string) *service.ApplicationView {
		t.Helper()
		v, err := w.Svc.GetApplication(ctx, w.tenant.ID, w.app.ID)
		must(t, err)
		if v.TokenFields == nil || !slices.Equal(v.TokenFields, want) {
			t.Fatalf("token_fields = %q, want %q", v.TokenFields, want)
		}
		return v
	}
	before := get()
	if b, _ := json.Marshal(before); !strings.Contains(string(b), `"token_fields":[]`) || st.reads != 0 {
		t.Fatalf("%d reads for %s", st.reads, b)
	}

	// In the order of the list, without the one whose declaration is gone.
	a, err := w.Store.GetApplication(ctx, w.tenant.ID, w.app.ID)
	must(t, err)
	a.TokenFields = []string{rating.ID, security.NewID(), team.ID}
	must(t, w.Store.UpdateApplication(ctx, a, a.UpdatedAt))
	v := get("rating", "team")
	if service.ETag(v) == service.ETag(before) {
		t.Fatal("the tag does not cover token_fields")
	}
	st.reads = 0
	vs, err := service.ApplicationViewsOf(w.Svc, ctx, w.tenant.ID, []*domain.Application{a, a, a})
	must(t, err)
	if len(vs) != 3 || st.reads != 1 {
		t.Fatalf("%d views with %d reads, want 3 with 1", len(vs), st.reads)
	}
	v, err = w.Svc.UpdateApplication(ctx, w.tenant.ID, a.ID, service.ApplicationInput{Name: ptr("site")}, service.Meta{IfMatch: service.ETag(v)})
	must(t, err)
	if !slices.Equal(v.TokenFields, []string{"rating", "team"}) {
		t.Fatalf("UpdateApplication: token_fields = %q", v.TokenFields)
	}

	// The new secret is shown once, so nothing that can fail follows the write.
	st.err = errors.New("no database")
	_, _, err = w.Svc.RotateApplicationSecret(ctx, w.tenant.ID, a.ID, meta)
	wantErr(t, err, st.err)
	_, err = w.Svc.AuthenticateClient(ctx, w.app.ClientID, w.secret, "", true)
	must(t, err)
}
