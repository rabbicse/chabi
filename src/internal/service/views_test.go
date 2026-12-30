package service_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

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
func (w *world) hrUser(email string) *domain.User { return w.fill(w.register(email).ID) }

// fill gives the user the values of an hrUser.
func (w *world) fill(userID string) *domain.User {
	w.t.Helper()
	team, rating := w.declare("team", true), w.declare("rating", false)
	return w.setFields(userID, map[string]json.RawMessage{
		team.ID: json.RawMessage(`"R&D <b>"`), rating.ID: json.RawMessage(`"secret-low"`), security.NewID(): json.RawMessage(`"orphan"`)})
}

func wantValues(t *testing.T, what string, fields map[string]json.RawMessage, want map[string]string) {
	t.Helper()
	got := map[string]string{}
	for name, raw := range fields {
		got[name] = string(raw)
	}
	if fields == nil || !maps.Equal(got, want) {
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
	wantValues(t, "userView", v.Fields, seenByUser)
	a, err := service.AdminUserViewOf(w.Svc, ctx, u)
	must(t, err)
	wantValues(t, "adminUserView", a.Fields, seenByAdmin)

	// The user inside a view has no values at all, so that code which converts
	// a view by hand cannot reach a hidden one. The record itself keeps them.
	if v.User.Fields != nil || a.User.Fields != nil {
		t.Fatalf("a view holds the raw values: %d and %d", len(v.User.Fields), len(a.User.Fields))
	}
	if len(u.Fields) != 3 {
		t.Fatalf("the views left the user %d values, want 3", len(u.Fields))
	}

	// Without values, the answer has an empty object, the same for both.
	none := &domain.User{ID: "u", TenantID: w.tenant.ID}
	v, err = service.UserViewOf(w.Svc, ctx, none)
	must(t, err)
	a, err = service.AdminUserViewOf(w.Svc, ctx, none)
	must(t, err)
	vb, err := json.Marshal(v)
	must(t, err)
	ab, err := json.Marshal(a)
	must(t, err)
	if !strings.Contains(string(vb), `"fields":{}`) || string(vb) != string(ab) {
		t.Fatalf("the two views differ, or have no empty fields object: %s and %s", vb, ab)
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
		values[w.declare(fmt.Sprintf("field_%d", i), true).ID] = json.RawMessage(fmt.Sprintf(`"%d"`, i))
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
	wantValues(t, "Login", v.Fields, seenByUser)
	if v.LastLoginAt == nil || !v.LastLoginAt.Equal(w.Clock.Now()) {
		t.Fatal("the sign-in's own time is not in its answer")
	}
	p, err := w.Svc.Authenticate(ctx, tok.AccessToken)
	must(t, err)
	pr, err := w.Svc.GetProfile(ctx, p)
	must(t, err)
	wantValues(t, "GetProfile", pr.Fields, seenByUser)
	pr, err = w.Svc.UpdateProfile(ctx, p, service.ProfileInput{Name: ptr("Ada L")}, service.Meta{IfMatch: service.ProfileETag(pr)})
	must(t, err)
	wantValues(t, "UpdateProfile", pr.Fields, seenByUser)

	a, err := w.Svc.GetUser(ctx, w.tenant.ID, u.ID)
	must(t, err)
	wantValues(t, "GetUser", a.Fields, seenByAdmin)
	a, err = w.Svc.UpdateUser(ctx, w.tenant.ID, u.ID, service.UserInput{Name: ptr("Ada")}, service.Meta{IfMatch: service.ETag(a)})
	must(t, err)
	wantValues(t, "UpdateUser", a.Fields, seenByAdmin)
	a, err = w.Svc.UnlockUser(ctx, w.tenant.ID, u.ID, meta)
	must(t, err)
	wantValues(t, "UnlockUser", a.Fields, seenByAdmin)
	users, _, err := w.Svc.ListUsers(ctx, w.tenant.ID, store.UserFilter{}, service.PageRequest{Limit: 5})
	must(t, err)
	wantValues(t, "ListUsers", users[0].Fields, seenByAdmin)
	members, _, err := w.Svc.ListGroupMembers(ctx, w.tenant.ID, g.ID, service.PageRequest{Limit: 5})
	must(t, err)
	wantValues(t, "ListGroupMembers", members[0].Fields, seenByAdmin)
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
	team, rating, badge := w.declare("team", true), w.declare("rating", true), w.declare("badge", false)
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

	// In the order of the list, without the one whose declaration is gone and the
	// one that users do not see: no token has either.
	a, err := w.Store.GetApplication(ctx, w.tenant.ID, w.app.ID)
	must(t, err)
	a.TokenFields = []string{rating.ID, security.NewID(), badge.ID, team.ID}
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

// TestRememberedSignInAnswersItsOwnTime: this sign-in is recorded only once its
// session is open, which is after the view was made.
func TestRememberedSignInAnswersItsOwnTime(t *testing.T) {
	w := newRememberWorld(t)
	w.fill(w.user.ID)
	device := w.remember("").Device.Token
	w.Clock.Advance(time.Hour)
	_, v, err := w.Svc.Login(ctx, w.app, w.user.Email, password, withDevice(device))
	must(t, err)
	wantValues(t, "Login", v.Fields, seenByUser)
	stored, err := w.Store.GetUser(ctx, w.tenant.ID, w.user.ID)
	must(t, err)
	if v.LastLoginAt == nil || !v.LastLoginAt.Equal(w.Clock.Now()) || !v.LastLoginAt.Equal(*stored.LastLoginAt) {
		t.Fatalf("last_login_at = %v, want %v, as stored (%v)", v.LastLoginAt, w.Clock.Now(), stored.LastLoginAt)
	}
	if v.User.Fields != nil {
		t.Fatal("the answer holds the raw values")
	}
}

// TestFailedReadSpendsNoSecondStep: the fields are read before the second step
// is used up, so the same step works once the read does.
func TestFailedReadSpendsNoSecondStep(t *testing.T) {
	down := errors.New("no database")
	// twice runs step while the fields cannot be read, and again.
	twice := func(t *testing.T, st *fieldStore, step func() (*service.Tokens, *service.UserView, error)) *service.Tokens {
		t.Helper()
		st.err = down
		_, _, err := step()
		wantErr(t, err, down)
		st.err = nil
		tok, v, err := step()
		must(t, err)
		wantValues(t, "the second step", v.Fields, seenByUser)
		return tok
	}
	t.Run("code", func(t *testing.T) {
		st := &fieldStore{Store: memory.New()}
		w := newMFAWorldOn(t, st)
		w.fill(w.user.ID)
		token, code := w.challenge(), w.code()
		twice(t, st, func() (*service.Tokens, *service.UserView, error) {
			return w.Svc.LoginMFA(ctx, w.app, token, code, meta)
		})
	})
	t.Run("recovery code", func(t *testing.T) {
		st := &fieldStore{Store: memory.New()}
		w := newMFAWorldOn(t, st)
		w.fill(w.user.ID)
		token := w.challenge()
		twice(t, st, func() (*service.Tokens, *service.UserView, error) {
			return w.Svc.LoginMFA(ctx, w.app, token, w.recovery[0], meta)
		})
	})
	t.Run("security key", func(t *testing.T) {
		st := &fieldStore{Store: memory.New()}
		w := newWebAuthnWorldOn(t, st)
		w.addKey("key", "key-1")
		w.fill(w.user.ID)
		token := w.challenge()
		start := w.startLogin(w.app, token)
		twice(t, st, func() (*service.Tokens, *service.UserView, error) {
			return w.finishLogin(token, start, assertion(start, "key-1", 1))
		})
	})
	t.Run("enrolment", func(t *testing.T) {
		st := &fieldStore{Store: memory.New()}
		w := newWorldOn(t, st, withMFA)
		u := w.hrUser("ada@example.com")
		w.setPolicy(w.tenant.ID, mfaRule("all"))
		token := w.firstStep(w.app, u.Email, domain.ErrMFAEnrollmentRequired)
		code := w.codeOf(w.enrolSetup(w.app, token))
		tok := twice(t, st, func() (*service.Tokens, *service.UserView, error) {
			return w.Svc.LoginSecondStep(ctx, w.app, enrolIn(token, code), meta)
		})
		if len(tok.RecoveryCodes) == 0 {
			t.Fatal("the recovery codes were lost")
		}
	})
}

// TestFailedReadStopsAnApplicationUpdate: the fields are read before the write.
func TestFailedReadStopsAnApplicationUpdate(t *testing.T) {
	w, st := newFieldWorld(t)
	a, err := w.Store.GetApplication(ctx, w.tenant.ID, w.app.ID)
	must(t, err)
	a.TokenFields = []string{w.declare("team", true).ID}
	must(t, w.Store.UpdateApplication(ctx, a, a.UpdatedAt))
	st.err = errors.New("no database")
	_, err = w.Svc.UpdateApplication(ctx, w.tenant.ID, a.ID, service.ApplicationInput{Name: ptr("renamed")}, meta)
	wantErr(t, err, st.err)
	stored, err := w.Store.GetApplication(ctx, w.tenant.ID, a.ID)
	must(t, err)
	if stored.Name != a.Name {
		t.Fatalf("the refused update renamed the application to %q", stored.Name)
	}
}

// TestTagPanicHasNoValue: a value that is not JSON has no tag, and the panic,
// which the transports log, repeats no part of it.
func TestTagPanicHasNoValue(t *testing.T) {
	defer func() {
		if got := recover(); got != "service: cannot compute the entity tag: a value is not JSON" {
			t.Fatalf("the panic is %v", got)
		}
	}()
	t.Fatalf("a damaged value got the tag %s", service.ETag(raws{"team": json.RawMessage(`Zebra`)}))
}

// damage is what only a corrupted store holds, by the type of its field.
var damage = map[string][]string{
	domain.UserFieldString: {`Zebra`, `"Zebra`, ``, `null`, `7654321`, `true`, `{"a":"Zebra"}`, `["Zebra"]`,
		"\"Zebra\xff\"", `"Zebra\ud83d"`},
	domain.UserFieldInteger: {`Zebra`, ``, `null`, `7654321.5`, `7e6`, `9007199254740992`, `"7654321"`, `true`, `{"a":7654321}`, `[7654321]`},
	domain.UserFieldBoolean: {`Zebra`, ``, `null`, `True`, `1`, `"true"`, `{"a":true}`, `[true]`},
}

// wantDamaged wants an internal error that names the user and the field and
// does not repeat the value.
func wantDamaged(t *testing.T, what string, err error, userID, fieldID, raw string) {
	t.Helper()
	var de *domain.Error
	if err == nil || errors.As(err, &de) {
		t.Fatalf("%s: got %v, want an internal error", what, err)
	}
	s := err.Error()
	if !strings.Contains(s, userID) || !strings.Contains(s, fieldID) || (len(raw) > 4 && strings.Contains(s, raw)) || strings.Contains(s, "Zebra") {
		t.Fatalf("%s: the error for %q is %q", what, raw, s)
	}
}

// newLoggedWorld is newWorld with a log that the test can read.
func newLoggedWorld(t *testing.T) (*world, *bytes.Buffer) {
	t.Helper()
	var opt service.Options
	env := testutil.NewEnv(t, memory.New(), func(o *service.Options) { opt = *o })
	opt.Clock = env.Clock.Now
	logs := &bytes.Buffer{}
	svc, err := service.New(env.Store, testutil.KeyRing(t), env.Mail, opt, slog.New(slog.NewTextHandler(logs, nil)))
	must(t, err)
	env.Svc = svc
	w := &world{Env: env, t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	return w, logs
}

// wantLeftOut wants n lines in the log, each with the user and the field of a
// value that was left out, and no part of the value. It empties the log.
func wantLeftOut(t *testing.T, what string, logs *bytes.Buffer, n int, userID, fieldID string) {
	t.Helper()
	out := logs.String()
	logs.Reset()
	if strings.Count(out, "\n") != n || strings.Count(out, "user_id="+userID+" field_id="+fieldID) != n ||
		strings.Contains(out, "Zebra") || strings.Contains(out, "7654321") {
		t.Fatalf("%s: want %d lines about user %s and field %s, got the log %s", what, n, userID, fieldID, out)
	}
}

// wrongPassword counts one wrong password for the user.
func (w *world) wrongPassword(email string) {
	w.t.Helper()
	_, _, err := w.Svc.Login(ctx, w.app, email, "wrong-password-123", meta)
	wantErr(w.t, err, domain.ErrInvalidCredentials)
}

func (w *world) storedUser(id string) *domain.User {
	w.t.Helper()
	u, err := w.Store.GetUser(ctx, w.tenant.ID, id)
	must(w.t, err)
	return u
}

// TestDamagedValueStopsAtTheService: no value of a wrong kind leaves, and what
// is refused for one changes nothing.
func TestDamagedValueStopsAtTheService(t *testing.T) {
	w, logs := newLoggedWorld(t)
	ada, bob := w.register("ada@example.com"), w.register("bob@example.com")
	g := w.group(w.tenant.ID, "staff")
	must(t, w.Svc.AddGroupMember(ctx, w.tenant.ID, g.ID, ada.ID, meta))
	good := w.field("good", domain.UserFieldString, visible)
	w.setFields(bob.ID, raws{good.ID: json.RawMessage(`"bob"`)})

	for typ, values := range damage {
		f := w.field("of_"+typ, typ, visible)
		for _, raw := range values {
			w.setFields(ada.ID, raws{good.ID: json.RawMessage(`"ada"`), f.ID: json.RawMessage(raw)})
			w.wrongPassword(ada.Email)

			// A page is shown without the value, and the log says where it is.
			logs.Reset()
			page, _, err := w.Svc.ListUsers(ctx, w.tenant.ID, store.UserFilter{}, service.PageRequest{Limit: 5})
			must(t, err)
			members, _, err := w.Svc.ListGroupMembers(ctx, w.tenant.ID, g.ID, service.PageRequest{Limit: 5})
			must(t, err)
			if len(page) != 2 || len(members) != 1 {
				t.Fatalf("%q: %d users, %d members", raw, len(page), len(members))
			}
			for _, v := range append(page, members...) {
				want := map[string]string{ada.ID: `"ada"`, bob.ID: `"bob"`}[v.ID]
				wantValues(t, "a list", v.Fields, map[string]string{"good": want})
			}
			wantLeftOut(t, fmt.Sprintf("the lists for %q", raw), logs, 2, ada.ID, f.ID)

			before, sessions, events := w.storedUser(ada.ID), w.sessionsOf(ada.ID), len(w.trail(w.tenant.ID))
			w.Clock.Advance(time.Second)
			for what, call := range map[string]func() error{
				"Login":      func() error { _, _, err := w.Svc.Login(ctx, w.app, ada.Email, password, meta); return err },
				"GetProfile": func() error { _, err := w.Svc.GetProfile(ctx, w.self(ada)); return err },
				"GetUser":    func() error { _, err := w.Svc.GetUser(ctx, w.tenant.ID, ada.ID); return err },
				"UpdateUser with If-Match": func() error {
					_, err := w.Svc.UpdateUser(ctx, w.tenant.ID, ada.ID, service.UserInput{Name: ptr("New")}, ifMatch(service.ETag(members[0])))
					return err
				},
				"UpdateProfile with If-Match *": func() error {
					_, err := w.Svc.UpdateProfile(ctx, w.self(ada), service.ProfileInput{Name: ptr("New")}, ifMatch("*"))
					return err
				},
				"UpdateProfile": func() error {
					_, err := w.Svc.UpdateProfile(ctx, w.self(ada), service.ProfileInput{Name: ptr("New")}, meta)
					return err
				},
			} {
				wantDamaged(t, what, call(), ada.ID, f.ID, raw)
			}
			if after := w.storedUser(ada.ID); !reflect.DeepEqual(after, before) || after.FailedLogins != 1 ||
				w.sessionsOf(ada.ID) != sessions || len(w.trail(w.tenant.ID)) != events {
				t.Fatalf("%q: a refused call changed something: %+v, was %+v", raw, after, before)
			}

			// An administrator can still change and unlock the user. "*" in If-Match
			// compares nothing, so it is as none.
			for _, m := range []service.Meta{meta, ifMatch("*")} {
				logs.Reset()
				v, err := w.Svc.UpdateUser(ctx, w.tenant.ID, ada.ID, service.UserInput{Fields: sent("good", `"new"`)}, m)
				must(t, err)
				wantValues(t, "UpdateUser", v.Fields, map[string]string{"good": `"new"`})
				wantLeftOut(t, "UpdateUser", logs, 1, ada.ID, f.ID)
			}
			v, err := w.Svc.UnlockUser(ctx, w.tenant.ID, ada.ID, meta)
			must(t, err)
			wantValues(t, "UnlockUser", v.Fields, map[string]string{"good": `"new"`})
			wantLeftOut(t, "UnlockUser", logs, 1, ada.ID, f.ID)
			w.wantStored("the damaged value", ada.ID, map[string]string{good.ID: `"new"`, f.ID: raw})
		}
		// Clearing the field repairs the user.
		must(t, w.adminSets(ada, sent("of_"+typ, "null")))
		_, err := w.Svc.GetUser(ctx, w.tenant.ID, ada.ID)
		must(t, err)
	}

	// A hidden one does not concern the user; an administrator is told.
	secret := w.field("secret", domain.UserFieldInteger, nil)
	w.setFields(ada.ID, raws{secret.ID: json.RawMessage(`Zebra`)})
	w.login(ada.Email)
	_, err := w.Svc.GetProfile(ctx, w.self(ada))
	must(t, err)
	_, err = w.Svc.GetUser(ctx, w.tenant.ID, ada.ID)
	wantDamaged(t, "GetUser", err, ada.ID, secret.ID, `Zebra`)

	t.Run("tokens", damagedValueSpendsNoGrant)
}

// TestAdministratorHandlesADamagedUser: a damaged value does not keep an
// administrator from stopping, unlocking or repairing the user.
func TestAdministratorHandlesADamagedUser(t *testing.T) {
	t.Run("disable", func(t *testing.T) {
		w, logs := newLoggedWorld(t)
		ada := w.register("ada@example.com")
		secret := w.field("secret", domain.UserFieldInteger, hidden)
		w.setFields(ada.ID, raws{secret.ID: json.RawMessage(`7654321.5`)})
		tok := w.login(ada.Email)
		logs.Reset()
		v, err := w.Svc.UpdateUser(ctx, w.tenant.ID, ada.ID, service.UserInput{Status: ptr(domain.StatusDisabled)}, meta)
		must(t, err)
		if v.Status != domain.StatusDisabled {
			t.Fatalf("the answer has the status %q", v.Status)
		}
		wantValues(t, "UpdateUser", v.Fields, map[string]string{})
		wantLeftOut(t, "UpdateUser", logs, 1, ada.ID, secret.ID)
		w.wantStored("the damaged value", ada.ID, map[string]string{secret.ID: `7654321.5`})
		_, _, err = w.Svc.Login(ctx, w.app, ada.Email, password, meta)
		wantErr(t, err, domain.ErrAccountDisabled)
		_, n, err := w.Store.ListSessions(ctx, w.tenant.ID, store.SessionFilter{UserID: ada.ID, ActiveOnly: true, Now: w.Clock.Now()}, store.Page{})
		must(t, err)
		if n != 0 {
			t.Fatalf("%d sessions are still active", n)
		}
		if _, err := w.Svc.Refresh(ctx, w.app, tok.RefreshToken, meta); err == nil {
			t.Fatal("the disabled user got new tokens")
		}
	})
	t.Run("unlock", func(t *testing.T) {
		w, _ := newLoggedWorld(t)
		ada := w.register("ada@example.com")
		secret := w.field("secret", domain.UserFieldInteger, hidden)
		w.setFields(ada.ID, raws{secret.ID: json.RawMessage(`7654321.5`)})
		for i := 0; w.storedUser(ada.ID).LockedUntil == nil; i++ {
			w.wrongPassword(ada.Email)
			if i == 10 {
				t.Fatal("the account is not locked")
			}
		}
		v, err := w.Svc.UnlockUser(ctx, w.tenant.ID, ada.ID, meta)
		must(t, err)
		if v.LockedUntil != nil {
			t.Fatalf("the answer is locked until %v", v.LockedUntil)
		}
		w.login(ada.Email)
	})
	t.Run("two repairs", func(t *testing.T) {
		w, logs := newLoggedWorld(t)
		ada := w.register("ada@example.com")
		a, b := w.field("a", domain.UserFieldInteger, visible), w.field("b", domain.UserFieldBoolean, hidden)
		w.setFields(ada.ID, raws{a.ID: json.RawMessage(`7654321.5`), b.ID: json.RawMessage(`"Zebra"`)})
		logs.Reset()
		must(t, w.adminSets(ada, sent("a", "7")))
		wantLeftOut(t, "the first repair", logs, 1, ada.ID, b.ID)
		w.wantStored("the first repair", ada.ID, map[string]string{a.ID: "7", b.ID: `"Zebra"`})
		must(t, w.adminSets(ada, sent("b", "true")))
		wantLeftOut(t, "the second repair", logs, 0, ada.ID, b.ID)
		v, err := w.Svc.GetUser(ctx, w.tenant.ID, ada.ID)
		must(t, err)
		wantValues(t, "the repaired user", v.Fields, map[string]string{"a": "7", "b": "true"})
	})
	// "*" compares no representation, so it does not stop an administrator. A tag
	// does: it covers every value, and there is none for a damaged one.
	t.Run("If-Match", func(t *testing.T) {
		w, logs := newLoggedWorld(t)
		ada := w.register("ada@example.com")
		secret := w.field("secret", domain.UserFieldInteger, hidden)
		w.setFields(ada.ID, raws{secret.ID: json.RawMessage(`7654321.5`)})
		update := func(in service.UserInput, tag string) (*service.AdminUserView, error) {
			return w.Svc.UpdateUser(ctx, w.tenant.ID, ada.ID, in, ifMatch(tag))
		}
		logs.Reset()
		v, err := update(service.UserInput{Status: ptr(domain.StatusDisabled)}, "*")
		must(t, err)
		if v.Status != domain.StatusDisabled {
			t.Fatalf("the answer has the status %q", v.Status)
		}
		wantValues(t, "UpdateUser", v.Fields, map[string]string{})
		wantLeftOut(t, "UpdateUser", logs, 1, ada.ID, secret.ID)
		w.wantStored("the damaged value", ada.ID, map[string]string{secret.ID: `7654321.5`})

		repair := service.UserInput{Fields: sent("secret", "7")}
		for _, tag := range []string{service.ETag(v), `"stale"`, `"stale", ` + service.ETag(v)} {
			_, err := update(repair, tag)
			wantDamaged(t, "UpdateUser with "+tag, err, ada.ID, secret.ID, `7654321.5`)
			w.wantStored("the damaged value", ada.ID, map[string]string{secret.ID: `7654321.5`})
		}
		logs.Reset()
		v, err = update(repair, "*")
		must(t, err)
		wantValues(t, "the repair", v.Fields, map[string]string{"secret": "7"})
		wantLeftOut(t, "the repair", logs, 0, ada.ID, secret.ID)
	})
}

// damagedValueSpendsNoGrant is TestDamagedValueStopsAtTheService for the
// application that lists the field: no token has the value, and what a refused
// call was given works once the value is repaired.
func damagedValueSpendsNoGrant(t *testing.T) {
	var opt service.Options
	w := newSSOWorldWith(t, func(o *service.Options) { opt = *o })
	opt.Clock = w.Clock.Now
	logs := &bytes.Buffer{}
	svc, err := service.New(w.Store, testutil.KeyRing(t), w.Mail, opt, slog.New(slog.NewTextHandler(logs, nil)))
	must(t, err)
	w.Svc = svc
	ada := w.user
	repaired := map[string]string{domain.UserFieldString: `"fine"`, domain.UserFieldInteger: `5`, domain.UserFieldBoolean: `true`}

	for typ, values := range damage {
		f := w.field("of_"+typ, typ, visible)
		w.list(w.target, f.Name)
		good := raws{f.ID: json.RawMessage(repaired[typ])}
		want := map[string]string{f.Name: repaired[typ]}
		for _, raw := range values {
			w.setFields(ada.ID, good)
			tok, _, err := w.Svc.Login(ctx, w.target, ada.Email, password, meta)
			must(t, err)
			p := w.principal(tok)
			code := w.linkedCode(nil, "openid")
			shared := w.start(ada).SSOToken
			w.Clock.Advance(time.Second) // a use would move last_used_at
			sessions, events, used := w.sessionsOf(ada.ID), len(w.trail(w.tenant.ID)), w.shared(shared).LastUsedAt
			refresh := func() (*service.Tokens, error) { return w.Svc.Refresh(ctx, w.target, tok.RefreshToken, meta) }

			w.setFields(ada.ID, raws{f.ID: json.RawMessage(raw)})
			for what, call := range map[string]func() error{
				"Login": func() error { _, _, err := w.Svc.Login(ctx, w.target, ada.Email, password, meta); return err },
				"AuthorizeWithPassword": func() error {
					_, err := w.Svc.AuthorizeWithPassword(ctx, ssoRequest(w.target, "openid"), ada.Email, password, "", meta)
					return err
				},
				"Refresh":                 func() error { _, err := refresh(); return err },
				"ExchangeCode":            func() error { _, err := w.exchange(code); return err },
				"shared sign-in":          func() error { _, err := w.sso(w.req(), creds(ada)); return err },
				"use of a shared sign-in": func() error { _, err := w.use(shared); return err },
				"UserInfo":                func() error { _, err := w.Svc.UserInfo(ctx, p); return err },
			} {
				wantDamaged(t, what, call(), ada.ID, f.ID, raw)
			}
			if w.sessionsOf(ada.ID) != sessions || len(w.trail(w.tenant.ID)) != events || !w.shared(shared).LastUsedAt.Equal(used) {
				t.Fatalf("%q: a refused call changed something", raw)
			}
			if line := logs.String(); strings.Contains(line, "Zebra") || strings.Contains(line, "7654321") {
				t.Fatalf("%q: the log holds a value: %s", raw, line)
			}

			w.setFields(ada.ID, good)
			next, err := refresh()
			must(t, err)
			wantTokenFields(t, "Refresh", next.AccessToken, want)
			wantTokenFields(t, "ExchangeCode", w.redeem(code).AccessToken, want)
			a, err := w.use(shared)
			must(t, err)
			wantTokenFields(t, "use of a shared sign-in", w.redeem(a.Code).AccessToken, want)
			wantUserInfo(t, "repaired", w.userInfo(next), want)
		}
	}

	// The tokens of an application that lists nothing do not meet the value.
	f := w.field("badge", domain.UserFieldInteger, visible)
	w.setFields(ada.ID, raws{f.ID: json.RawMessage(`Zebra`)})
	w.list(w.target)
	tok := w.redeem(w.linkedCode(nil, "openid"))
	wantTokenFields(t, "an application without a list", tok.AccessToken, nil)
	wantUserInfo(t, "an application without a list", w.userInfo(tok), nil)
}

// TestDamagedValueSpendsNoSignIn: a second step is not used up, and no way to
// sign in leaves a session, a time of the last sign-in or a cleared count of
// wrong passwords.
func TestDamagedValueSpendsNoSignIn(t *testing.T) {
	// refused runs step for a user with a damaged value and wants nothing
	// recorded.
	refused := func(t *testing.T, w *world, userID string, step func() error) {
		t.Helper()
		f := w.field("badge", domain.UserFieldInteger, visible)
		w.setFields(userID, raws{f.ID: json.RawMessage(`7654321.5`)})
		w.wrongPassword(w.storedUser(userID).Email)
		w.Clock.Advance(time.Second)
		sessions, before := w.sessionsOf(userID), w.storedUser(userID)
		if before.FailedLogins == 0 {
			t.Fatal("no wrong password was counted")
		}
		wantDamaged(t, "the sign-in", step(), userID, f.ID, `7654321.5`)
		if n := w.sessionsOf(userID); n != sessions {
			t.Fatalf("the refused sign-in left %d sessions", n-sessions)
		}
		after := w.storedUser(userID)
		if strings.HasPrefix(before.PasswordHash, domain.OPAQUEHashPrefix) {
			after.FailedLogins = before.FailedLogins // a right proof always clears the count (verifyOPAQUE)
		}
		if !reflect.DeepEqual(after, before) {
			t.Fatalf("the refused sign-in changed the user to %+v from %+v", after, before)
		}
		w.setFields(userID, nil)
	}
	t.Run("password", func(t *testing.T) {
		w := newWorld(t, nil)
		u := w.register("ada@example.com")
		step := func() error { _, _, err := w.Svc.Login(ctx, w.app, u.Email, password, meta); return err }
		refused(t, w, u.ID, step)
		must(t, step())
		if got := w.storedUser(u.ID); got.FailedLogins != 0 || got.LastLoginAt == nil || !got.LastLoginAt.Equal(w.Clock.Now()) {
			t.Fatalf("the sign-in after the repair is not recorded: %+v", got)
		}
	})
	t.Run("remembered device", func(t *testing.T) {
		w := newRememberWorld(t)
		device := w.remember("").Device.Token
		step := func() error {
			_, _, err := w.Svc.Login(ctx, w.app, w.user.Email, password, withDevice(device))
			return err
		}
		refused(t, w.world, w.user.ID, step)
		must(t, step())
	})
	t.Run("passkey", func(t *testing.T) {
		w := newPasskeyWorld(t, false)
		pk := w.addPasskey("pk-1")
		refused(t, w.world, w.user.ID, func() error { _, _, err := w.signIn(pk); return err })
	})
	t.Run("code", func(t *testing.T) {
		w := newMFAWorldOn(t, memory.New())
		token, code := w.challenge(), w.code()
		step := func() error { _, _, err := w.Svc.LoginMFA(ctx, w.app, token, code, meta); return err }
		refused(t, w.world, w.user.ID, step)
		must(t, step())
	})
	t.Run("OPAQUE", func(t *testing.T) {
		w := newOPAQUEWorld(t)
		u, rec := w.registered("ada@example.com")
		refused(t, w.world, u.ID, func() error { _, _, err := w.finish(w.start(u.Email), proof(rec.Record, ke1)); return err })
		w.signIn(u.Email, rec)
	})
	t.Run("provider", func(t *testing.T) {
		w := newSocialSignInWorld(t)
		w.configure(w.tenant.ID, "google", true)
		_, u, err := w.signInWith(w.app, googleAda)
		must(t, err)
		refused(t, w.world, u.ID, func() error { _, _, err := w.signInWith(w.app, googleAda); return err })
	})
}

// TestSecondStepAnswersAClearedLock: the view is made before the second step,
// which clears a lock that wrong passwords set in between.
func TestSecondStepAnswersAClearedLock(t *testing.T) {
	w := newMFAWorld(t)
	token := w.challenge()
	for range 5 {
		_, _, err := w.Svc.Login(ctx, w.app, w.user.Email, "wrong-password-123", meta)
		wantErr(t, err, domain.ErrInvalidCredentials)
	}
	if u, err := w.Store.GetUser(ctx, w.tenant.ID, w.user.ID); err != nil || u.LockedUntil == nil {
		t.Fatalf("the account is not locked: %v", err)
	}
	_, v, err := w.Svc.LoginMFA(ctx, w.app, token, w.code(), meta)
	must(t, err)
	stored, err := w.Store.GetUser(ctx, w.tenant.ID, w.user.ID)
	must(t, err)
	if v.LockedUntil != nil || stored.LockedUntil != nil {
		t.Fatalf("locked_until = %v, stored %v; want none", v.LockedUntil, stored.LockedUntil)
	}
}
