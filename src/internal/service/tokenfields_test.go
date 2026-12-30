package service_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/jwt"
)

// list makes app list these fields and nothing else.
func (w *world) list(app *domain.Application, names ...string) {
	w.t.Helper()
	v, err := w.Svc.UpdateApplication(ctx, app.TenantID, app.ID, service.ApplicationInput{TokenFields: &names}, meta)
	must(w.t, err)
	*app = *v.Application
}

// storeList writes the list of app into the store, unchecked.
func (w *world) storeList(app *domain.Application, ids ...string) {
	w.t.Helper()
	a, err := w.Store.GetApplication(ctx, app.TenantID, app.ID)
	must(w.t, err)
	a.TokenFields = ids
	must(w.t, w.Store.UpdateApplication(ctx, a, a.UpdatedAt))
	*app = *a
}

// tokenFieldsOf is the fields claim of a token as it is on the wire, and
// whether there is one.
func tokenFieldsOf(t *testing.T, token string) (map[string]json.RawMessage, bool) {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	must(t, err)
	var all map[string]json.RawMessage
	must(t, json.Unmarshal(raw, &all))
	claim, ok := all["fields"]
	if !ok {
		return nil, false
	}
	fields := map[string]json.RawMessage{}
	must(t, json.Unmarshal(claim, &fields))
	return fields, true
}

func wantTokenFields(t *testing.T, what, token string, want map[string]string) {
	t.Helper()
	fields, ok := tokenFieldsOf(t, token)
	if len(want) == 0 {
		if ok {
			t.Fatalf("%s has a fields claim: %s", what, fields)
		}
		return
	}
	wantValues(t, what, fields, want)
}

func (w *world) userInfo(tok *service.Tokens) *service.UserInfo {
	w.t.Helper()
	info, err := w.Svc.UserInfo(ctx, w.principal(tok))
	must(w.t, err)
	return info
}

func wantUserInfo(t *testing.T, what string, info *service.UserInfo, want map[string]string) {
	t.Helper()
	if len(want) == 0 {
		if b, err := json.Marshal(info); err != nil || strings.Contains(string(b), "fields") {
			t.Fatalf("%s: UserInfo = %s, %v; want no fields member", what, b, err)
		}
		return
	}
	wantValues(t, what+": UserInfo", info.Fields, want)
}

// tokenWorld has an application for each way to an access token: the target of
// the shared sign-in for all but the legacy protocol, and legacy for that and
// for client credentials. Its two users have the same values.
type tokenWorld struct {
	*ssoWorld
	legacy         *domain.Application
	legacyVerifier []byte
	legacyUser     *domain.User
	fields         map[string]*domain.UserField
}

// tokenValues are the values of both users of a tokenWorld, in visible fields.
var tokenValues = map[string]string{"team": `"R&D <b>"`, "badge": `9007199254740991`, "remote": `true`}

func newTokenWorld(t *testing.T) *tokenWorld {
	t.Helper()
	w := &tokenWorld{ssoWorld: newSSOWorld(t), legacyVerifier: []byte("0123456789abcdef0123456789abcdef"),
		fields: map[string]*domain.UserField{}}
	app, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("legacy"),
		RedirectURIs: &[]string{oauthCallback}}, meta)
	must(t, err)
	w.legacy = app.Application
	u, err := w.Svc.LegacyRegister(ctx, w.legacy, "bob", "bob@example.com",
		base64.RawURLEncoding.EncodeToString([]byte("salt-salt-salt-1")), base64.RawURLEncoding.EncodeToString(w.legacyVerifier), meta)
	must(t, err)
	w.legacyUser = u.User
	values := map[string]json.RawMessage{}
	for name, typ := range map[string]string{"team": domain.UserFieldString, "badge": domain.UserFieldInteger, "remote": domain.UserFieldBoolean} {
		f := w.field(name, typ, func(in *service.UserFieldInput) { in.VisibleToUser = ptr(true) })
		w.fields[name], values[f.ID] = f, json.RawMessage(tokenValues[name])
	}
	w.setFields(w.user.ID, values)
	w.setFields(w.legacyUser.ID, values)
	return w
}

// each calls check with new tokens of every way to get a user's.
func (w *tokenWorld) each(check func(way string, tok *service.Tokens)) {
	w.t.Helper()
	tok, _, err := w.Svc.Login(ctx, w.target, w.user.Email, password, meta)
	must(w.t, err)
	check("sign-in", tok)
	tok, err = w.Svc.Refresh(ctx, w.target, tok.RefreshToken, meta)
	must(w.t, err)
	check("refresh", tok)
	check("code exchange", w.redeem(w.linkedCode(nil, "openid profile email")))
	a := w.start(w.user)
	check("shared sign-in", w.redeem(a.Code))
	a, err = w.use(a.SSOToken)
	must(w.t, err)
	check("use of a shared sign-in", w.redeem(a.Code))

	id, challenge, _, err := w.Svc.LegacyChallenge(ctx, w.legacy, "bob")
	must(w.t, err)
	mac := hmac.New(sha256.New, w.legacyVerifier)
	mac.Write(challenge)
	login, err := w.Svc.LegacyVerify(ctx, w.legacy, "bob", id, mac.Sum(nil), meta)
	must(w.t, err)
	code, err := w.Svc.LegacyAuthorize(ctx, login, service.AuthorizeRequest{ClientID: w.legacy.ClientID,
		RedirectURI: oauthCallback, ResponseType: "code"}, meta)
	must(w.t, err)
	tok, _, err = w.Svc.LegacyExchangeCode(ctx, w.legacy, code, oauthCallback, meta)
	must(w.t, err)
	check("legacy", tok)
}

func TestTokensCarryNoFieldByDefault(t *testing.T) {
	w := newTokenWorld(t)
	w.each(func(way string, tok *service.Tokens) {
		wantTokenFields(t, way, tok.AccessToken, nil)
		wantUserInfo(t, way, w.userInfo(tok), nil)
	})

	// Nothing is read for a list that is empty.
	fw, st := newFieldWorld(t)
	fw.hrUser("ada@example.com")
	tok := fw.login("ada@example.com")
	st.reads = 0
	_, err := fw.Svc.Refresh(ctx, fw.app, tok.RefreshToken, meta)
	must(t, err)
	fw.userInfo(tok)
	if st.reads != 0 {
		t.Fatalf("the declarations were read %d times", st.reads)
	}
}

func TestTokenCarriesListedFieldsOnly(t *testing.T) {
	w := newTokenWorld(t)
	w.list(w.target, "badge", "team")
	w.list(w.legacy, "badge", "team")
	want := map[string]string{"badge": tokenValues["badge"], "team": tokenValues["team"]}
	idTokens := 0
	w.each(func(way string, tok *service.Tokens) {
		wantTokenFields(t, way, tok.AccessToken, want)
		wantUserInfo(t, way, w.userInfo(tok), want)
		if tok.IDToken != "" {
			idTokens++
			wantTokenFields(t, "the ID token of a "+way, tok.IDToken, nil)
		}
		for _, asker := range []*domain.Application{w.target, w.legacy, w.app} {
			in := w.world.introspect(asker, tok.AccessToken)
			b, err := json.Marshal(in)
			must(t, err)
			if !in.Active || strings.Contains(string(b), "fields") || strings.Contains(string(b), "R\\u0026D") {
				t.Fatalf("%s: introspection answers %s", way, b)
			}
		}
	})
	if idTokens == 0 {
		t.Fatal("no ID token was looked at")
	}
	machine, _, err := w.Svc.ClientCredentialsGrant(ctx, w.legacy, "", meta)
	must(t, err)
	wantTokenFields(t, "a client-credentials token", machine.AccessToken, nil)

	// Another application of the tenant lists nothing, and gets nothing.
	tok := w.login(w.user.Email)
	wantTokenFields(t, "another application", tok.AccessToken, nil)
	wantUserInfo(t, "another application", w.userInfo(tok), nil)
}

func TestTokenFieldsAreUnderOneClaim(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	must(t, w.Svc.AssignRole(ctx, w.tenant.ID, u.ID, w.role(w.tenant.ID, "editor", "docs:read").ID, meta))
	names := []string{"sub", "tid", "permissions", "roles"}
	values, want := map[string]json.RawMessage{}, map[string]string{}
	for _, name := range names {
		values[w.declare(name, true).ID], want[name] = json.RawMessage(`"chabi:admin"`), `"chabi:admin"`
	}
	w.setFields(u.ID, values)
	w.list(w.app, names...)
	tok := w.login(u.Email)
	wantTokenFields(t, "the token", tok.AccessToken, want)
	c := w.claims(tok.AccessToken)
	if c.Subject != u.ID || c.TenantID != w.tenant.ID || !slices.Equal(c.Permissions, []string{"docs:read"}) || !slices.Equal(c.Roles, []string{"editor"}) {
		t.Fatalf("a field changed a claim: %+v", c)
	}
	info := w.userInfo(tok)
	wantUserInfo(t, "the token", info, want)
	if info.Subject != u.ID {
		t.Fatalf("a field changed sub to %q", info.Subject)
	}
}

// TestHiddenFieldNeverInATokenDespiteARace: one request hides a field while
// another lists it, and both pass their check.
func TestHiddenFieldNeverInATokenDespiteARace(t *testing.T) {
	w := newTokenWorld(t)
	f, err := w.Store.GetUserField(ctx, w.tenant.ID, w.fields["team"].ID)
	must(t, err)
	f.VisibleToUser = false
	must(t, w.Store.UpdateUserField(ctx, f, f.UpdatedAt))
	for _, app := range []*domain.Application{w.target, w.legacy} {
		w.storeList(app, w.fields["team"].ID, w.fields["remote"].ID)
	}
	want := map[string]string{"remote": "true"} // which shows that the list is used
	w.each(func(way string, tok *service.Tokens) {
		wantTokenFields(t, way, tok.AccessToken, want)
		wantUserInfo(t, way, w.userInfo(tok), want)
	})
}

// appStore changes the writes of applications: hook runs before the next one,
// and err refuses them all.
type appStore struct {
	store.Store
	hook func()
	err  error
}

func (s *appStore) UpdateApplication(c context.Context, a *domain.Application, expect time.Time) error {
	if hook := s.hook; hook != nil {
		s.hook = nil
		hook()
	}
	if s.err != nil {
		return s.err
	}
	return s.Store.UpdateApplication(c, a, expect)
}

func newAppStoreWorld(t *testing.T) (*world, *appStore) {
	t.Helper()
	st := &appStore{Store: memory.New()}
	w := &world{Env: testutil.NewEnv(t, st, nil), t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	return w, st
}

func TestRecreatedFieldIsNotInTheToken(t *testing.T) {
	for _, cleanUp := range []error{nil, errors.New("no database")} {
		t.Run(fmt.Sprint("clean-up error ", cleanUp), func(t *testing.T) {
			w, st := newAppStoreWorld(t)
			u := w.register("ada@example.com")
			visible := func(in *service.UserFieldInput) { in.VisibleToUser = ptr(true) }
			stored := func() []string {
				t.Helper()
				a, err := w.Store.GetApplication(ctx, w.tenant.ID, w.app.ID)
				must(t, err)
				*w.app = *a
				return a.TokenFields
			}
			want := func(what string, want map[string]string) {
				t.Helper()
				tok := w.login(u.Email)
				wantTokenFields(t, what, tok.AccessToken, want)
				wantUserInfo(t, what, w.userInfo(tok), want)
			}

			old := w.field("team", domain.UserFieldString, visible)
			w.setFields(u.ID, map[string]json.RawMessage{old.ID: json.RawMessage(`"old"`)})
			w.list(w.app, "team")
			want("listed", map[string]string{"team": `"old"`})

			st.err = cleanUp
			must(t, w.Svc.DeleteUserField(ctx, w.tenant.ID, old.ID, meta))
			st.err = nil
			if left := len(stored()); left != 0 && cleanUp == nil || left != 1 && cleanUp != nil {
				t.Fatalf("the application has %d fields listed", left)
			}
			want("deleted", nil)

			f := w.field("team", domain.UserFieldString, visible)
			w.setFields(u.ID, map[string]json.RawMessage{old.ID: json.RawMessage(`"old"`), f.ID: json.RawMessage(`"new"`)})
			want("declared again", nil)

			// The next update drops what the clean-up left.
			_, err := w.Svc.UpdateApplication(ctx, w.tenant.ID, w.app.ID, service.ApplicationInput{Name: ptr("site")}, meta)
			must(t, err)
			if ids := stored(); len(ids) != 0 {
				t.Fatalf("after an update the application lists %q", ids)
			}
			want("declared again, application updated", nil)
			w.list(w.app, "team")
			want("listed again", map[string]string{"team": `"new"`})
		})
	}
}

func TestTokenFieldsSetting(t *testing.T) {
	w := newWorld(t, nil)
	var names []string
	for i := range 11 {
		names = append(names, w.declare(fmt.Sprintf("field_%d", i), true).Name)
	}
	hidden := w.declare("rating", false)
	other, _, _ := w.newTenant("globex")
	_, err := w.Svc.CreateUserField(ctx, other.ID, fieldInput("theirs", domain.UserFieldString,
		func(in *service.UserFieldInput) { in.VisibleToUser = ptr(true) }), meta)
	must(t, err)

	update := func(list []string, m service.Meta) (*service.ApplicationView, error) {
		return w.Svc.UpdateApplication(ctx, w.tenant.ID, w.app.ID, service.ApplicationInput{TokenFields: &list}, m)
	}
	reversed := slices.Clone(names[:10])
	slices.Reverse(reversed)
	before, err := w.Svc.GetApplication(ctx, w.tenant.ID, w.app.ID)
	must(t, err)
	v, err := update(reversed, ifMatch(service.ETag(before)))
	must(t, err)
	if !slices.Equal(v.TokenFields, reversed) {
		t.Fatalf("token_fields = %q, want %q", v.TokenFields, reversed)
	}
	if got, err := w.Svc.GetApplication(ctx, w.tenant.ID, w.app.ID); err != nil || service.ETag(got) != service.ETag(v) {
		t.Fatalf("the tag of the update is not that of a read: %v", err)
	}
	_, err = update(names[:1], ifMatch(service.ETag(before)))
	wantPrecondition(t, err)
	w.wantEvent("application.updated", w.app.ID, map[string]string{"token_fields": strings.Join(reversed, " ")})

	messages := map[string]bool{}
	for name, bad := range map[string][]string{
		"11": names, "duplicate": {"field_1", "field_2", "field_1"}, "unknown": {"field_1", "nope"},
		"hidden": {"field_1", hidden.Name}, "another tenant's": {"theirs"}, "an ID": {hidden.ID}, "empty": {""},
	} {
		_, err := update(bad, meta)
		wantOnlyField(t, err, "token_fields")
		var de *domain.Error
		errors.As(err, &de)
		messages[de.Details["token_fields"]] = true
		_, _, err = w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("new"), TokenFields: &bad}, meta)
		wantOnlyField(t, err, "token_fields")
		if got, err := w.Svc.GetApplication(ctx, w.tenant.ID, w.app.ID); err != nil || !slices.Equal(got.TokenFields, reversed) {
			t.Fatalf("%s: the refused update left %q, %v", name, got.TokenFields, err)
		}
	}
	if len(messages) != 4 {
		t.Fatalf("%d messages, want one each for too many, duplicate, unknown and hidden: %v", len(messages), messages)
	}

	// An update without the list keeps it, and its event does not name it.
	v, err = w.Svc.UpdateApplication(ctx, w.tenant.ID, w.app.ID, service.ApplicationInput{Name: ptr("site")}, meta)
	must(t, err)
	if !slices.Equal(v.TokenFields, reversed) {
		t.Fatalf("an update of the name left %q", v.TokenFields)
	}
	named := 0
	for _, e := range w.auditEvents(w.tenant.ID, "application.updated") {
		if _, ok := e.Metadata["token_fields"]; ok {
			named++
		}
	}
	if named != 1 {
		t.Fatalf("%d events name token_fields, want 1", named)
	}

	// A listed field cannot be hidden, but can be changed otherwise.
	list, err := w.Svc.ListUserFields(ctx, w.tenant.ID)
	must(t, err)
	listed := list[slices.IndexFunc(list, func(f *domain.UserField) bool { return f.Name == "field_1" })]
	hide := func() error {
		_, err := w.Svc.UpdateUserField(ctx, w.tenant.ID, listed.ID, service.UserFieldInput{VisibleToUser: ptr(false)}, meta)
		return err
	}
	wantErr(t, hide(), domain.ErrUserFieldInToken)
	if f, err := w.Svc.GetUserField(ctx, w.tenant.ID, listed.ID); err != nil || !f.VisibleToUser {
		t.Fatalf("the refused update hid the field: %v", err)
	}
	_, err = w.Svc.UpdateUserField(ctx, w.tenant.ID, listed.ID, service.UserFieldInput{Label: ptr("New")}, meta)
	must(t, err)
	v, err = update([]string{}, meta)
	must(t, err)
	if v.TokenFields == nil || len(v.TokenFields) != 0 {
		t.Fatalf("cleared token_fields = %#v", v.TokenFields)
	}
	must(t, hide())
}

// TestHiddenFieldIsLeftOutOfTheTokenFields: listing and hiding a field at the
// same moment can leave an application with a field that no token carries. The
// view does not name it, and only an update that sends a list takes it off.
func TestHiddenFieldIsLeftOutOfTheTokenFields(t *testing.T) {
	w := newWorld(t, nil)
	team, badge := w.field("team", domain.UserFieldString, visible), w.field("badge", domain.UserFieldString, visible)
	show := func(yes bool) {
		t.Helper()
		f, err := w.Store.GetUserField(ctx, w.tenant.ID, badge.ID)
		must(t, err)
		f.VisibleToUser = yes
		must(t, w.Store.UpdateUserField(ctx, f, f.UpdatedAt)) // past the check
	}
	want := func(what string, names []string, ids ...string) *service.ApplicationView {
		t.Helper()
		v, err := w.Svc.GetApplication(ctx, w.tenant.ID, w.app.ID)
		must(t, err)
		list, _, err := w.Svc.ListApplications(ctx, w.tenant.ID, service.PageRequest{})
		must(t, err)
		if len(list) != 1 || !slices.Equal(v.TokenFields, names) || !slices.Equal(list[0].TokenFields, names) {
			t.Fatalf("%s: read %q, listed %q, want %q", what, v.TokenFields, list[0].TokenFields, names)
		}
		if a, err := w.Store.GetApplication(ctx, w.tenant.ID, w.app.ID); err != nil || !slices.Equal(a.TokenFields, ids) {
			t.Fatalf("%s: stored %q, %v, want %q", what, a.TokenFields, err, ids)
		}
		return v
	}
	update := func(in service.ApplicationInput, m service.Meta) *service.ApplicationView {
		t.Helper()
		v, err := w.Svc.UpdateApplication(ctx, w.tenant.ID, w.app.ID, in, m)
		must(t, err)
		return v
	}
	w.list(w.app, "badge", "team")
	show(false)
	v := want("hidden", []string{"team"}, badge.ID, team.ID)

	// An update without a list keeps what is stored, so the field counts again
	// when it is shown again.
	v = update(service.ApplicationInput{Name: ptr("site")}, service.Meta{IfMatch: service.ETag(v)})
	if !slices.Equal(v.TokenFields, []string{"team"}) {
		t.Fatalf("the update answers %q", v.TokenFields)
	}
	want("another update", []string{"team"}, badge.ID, team.ID)
	show(true)
	want("shown again", []string{"badge", "team"}, badge.ID, team.ID)
	show(false)

	// An administrator who sends back the list that they read is not refused, and
	// the application then lists just that.
	v = want("hidden again", []string{"team"}, badge.ID, team.ID)
	update(service.ApplicationInput{TokenFields: &v.TokenFields}, service.Meta{IfMatch: service.ETag(v)})
	want("sent back", []string{"team"}, team.ID)
	events := w.auditEvents(w.tenant.ID, "application.updated")
	named := 0
	for _, e := range events {
		if e.Metadata["token_fields"] == "team" {
			named++
		}
	}
	if named != 1 {
		t.Fatalf("%d of %d events have the new list, want 1", named, len(events))
	}
	show(true)
	want("shown after that", []string{"team"}, team.ID)
}

func TestCreateApplicationWithTokenFields(t *testing.T) {
	w := newWorld(t, nil)
	w.declare("team", true)
	in := service.ApplicationInput{Name: ptr("site"), TokenFields: &[]string{"team"}}
	a, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, in, meta)
	must(t, err)
	if !slices.Equal(a.TokenFields, []string{"team"}) {
		t.Fatalf("token_fields = %q", a.TokenFields)
	}
	w.wantEvent("application.created", a.ID, map[string]string{"client_id": a.ClientID, "type": a.Type, "token_fields": "team"})

	// None and an empty list are the same request; a list is another.
	m, _ := replayed("key-1")
	first, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("shop")}, m)
	must(t, err)
	m, again := replayed("key-1")
	second, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("shop"), TokenFields: &[]string{}}, m)
	must(t, err)
	if !*again || second.ID != first.ID {
		t.Fatal("an empty list was not the same request as none")
	}
	m, _ = replayed("key-1")
	if _, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("shop"), TokenFields: &[]string{"team"}}, m); err == nil {
		t.Fatal("the key was accepted for another list")
	}
	// A key used before the upgrade must still match.
	if b, err := json.Marshal(service.ApplicationInput{}); err != nil || strings.Contains(string(b), "token_fields") {
		t.Fatalf("the fingerprint of a create without a list names it: %s, %v", b, err)
	}
}

func TestDeletedFieldLeavesTheApplications(t *testing.T) {
	w, st := newAppStoreWorld(t)
	gone, kept := w.declare("team", true), w.declare("badge", true)
	var apps []*domain.Application
	for _, name := range []string{"one", "two", "three"} {
		a, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr(name),
			TokenFields: &[]string{"badge", "team"}}, meta)
		must(t, err)
		apps = append(apps, a.Application)
	}
	// Another request changes the first one between the read and the write.
	changed := ""
	st.hook = func() {
		all, _, err := w.Store.ListApplications(ctx, w.tenant.ID, store.Page{})
		must(t, err)
		for _, a := range all {
			if slices.Contains(a.TokenFields, gone.ID) {
				changed = a.ID
				read := a.UpdatedAt
				a.AccessTokenTTL, a.UpdatedAt = 120, read.Add(time.Second)
				must(t, st.Store.UpdateApplication(ctx, a, read))
			}
		}
	}
	must(t, w.Svc.DeleteUserField(ctx, w.tenant.ID, gone.ID, meta))
	if changed == "" {
		t.Fatal("no application changed meanwhile")
	}
	for i, a := range apps {
		got, err := w.Store.GetApplication(ctx, w.tenant.ID, a.ID)
		must(t, err)
		if !slices.Equal(got.TokenFields, []string{kept.ID}) {
			t.Errorf("application %d lists %q, want only %q", i, got.TokenFields, kept.ID)
		}
		if got.AccessTokenTTL != 120 || got.Name != a.Name || !got.UpdatedAt.After(a.UpdatedAt) {
			t.Errorf("application %d: the clean-up undid another change: %+v", i, got)
		}
	}
}

// fillTokenBut gives u roles that leave an access token of w.app this many
// bytes for more claims, at most 95 fewer.
func (w *world) fillTokenBut(u *domain.User, spare int) {
	w.t.Helper()
	parts := strings.Split(w.login(u.Email).AccessToken, ".")
	room := base64.RawURLEncoding.DecodedLen(jwt.MaxTokenBytes - len(parts[0]) - len(parts[2]) - 2)
	left := room - base64.RawURLEncoding.DecodedLen(len(parts[1])) - len(`,"roles":["big"],"permissions":[]`) - spare
	var names []string
	for ; left > 0; left -= 93 {
		names = append(names, fmt.Sprintf("p%03d:", len(names))+strings.Repeat("x", 85))
	}
	must(w.t, w.Svc.AssignRole(ctx, u.TenantID, u.ID, w.role(u.TenantID, "big", names...).ID, meta))
}

func TestTokenFieldsCountTowardsTheSize(t *testing.T) {
	w := newSSOWorldWith(t, withMFA)
	u := w.user
	f := w.field("note", domain.UserFieldString, func(in *service.UserFieldInput) { in.VisibleToUser, in.MaxLength = ptr(true), ptr(500) })
	w.setFields(u.ID, map[string]json.RawMessage{f.ID: json.RawMessage(`"` + strings.Repeat("v", 500) + `"`)})
	tok := w.login(u.Email)
	w.fillTokenBut(u, 400)
	sessions := w.sessionsOf(u.ID)
	refused := func(what string, err error) {
		t.Helper()
		if !errors.Is(err, domain.ErrTokenTooLarge) {
			t.Fatalf("%s: got %v, want token_too_large", what, err)
		}
		if n := w.sessionsOf(u.ID); n != sessions {
			t.Fatalf("%s: %d sessions, want %d", what, n, sessions)
		}
	}

	w.list(w.app, "note")
	_, _, err := w.Svc.Login(ctx, w.app, u.Email, password, meta)
	refused("sign-in", err)
	for range 2 {
		_, err = w.Svc.Refresh(ctx, w.app, tok.RefreshToken, meta)
		refused("refresh", err)
	}
	_, _, err = w.Svc.Login(ctx, w.target, u.Email, password, meta)
	must(t, err) // another application lists nothing
	w.list(w.app)
	tok, err = w.Svc.Refresh(ctx, w.app, tok.RefreshToken, meta)
	must(t, err)

	// A shared sign-in is measured for its target: what the sign-in app lists
	// does not count, and what the target lists does before anything starts.
	w.list(w.signIn, "note")
	a := w.start(u)
	w.list(w.target, "note")
	sessions = w.sessionsOf(u.ID)
	_, err = w.use(a.SSOToken)
	refused("use of a shared sign-in", err)
	started := w.events("sso.started")
	_, err = w.sso(w.req(), creds(u))
	refused("shared sign-in", err)
	if n := w.events("sso.started"); n != started {
		t.Fatalf("a refused shared sign-in was started: %d events, want %d", n, started)
	}

	secret := w.enrolMFA(u)
	_, _, err = w.Svc.Login(ctx, w.app, u.Email, password, meta)
	mfaToken, code := challengeFrom(t, true, err), totp(secret, w)
	_, err = w.sso(w.req(), creds(u))
	refusedOnly := err
	w.list(w.target)
	_, err = w.sso(w.req(), creds(u))
	var de *domain.Error
	if !errors.Is(refusedOnly, domain.ErrTokenTooLarge) || !errors.As(err, &de) || de.Code != "mfa_required" {
		t.Fatalf("shared sign-in with MFA: %v, then %v", refusedOnly, err)
	}
	ssoStep := service.SSOInput{SignIn: service.SignInInput{MFAToken: de.Details["mfa_token"], MFACode: code}}
	w.list(w.app, "note")
	w.list(w.target, "note")
	sessions = w.sessionsOf(u.ID)
	_, _, err = w.Svc.LoginMFA(ctx, w.app, mfaToken, code, meta)
	refused("second step", err)
	_, err = w.sso(w.req(), ssoStep)
	refused("second step of a shared sign-in", err)
	// The token and the code still work.
	w.list(w.app)
	_, _, err = w.Svc.LoginMFA(ctx, w.app, mfaToken, code, meta)
	must(t, err)
}

// TestUserFieldValuesNeedNoMoreRoomInAToken: a user who fills their fields with
// characters that HTML escapes does not lock themselves out.
func TestUserFieldValuesNeedNoMoreRoomInAToken(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	values, want, names := map[string]json.RawMessage{}, map[string]string{}, []string{}
	for i := range 4 {
		f := w.declare(fmt.Sprintf("note_%d", i), true)
		value := `"` + strings.Repeat("<", 510) + `"`
		values[f.ID], want[f.Name], names = json.RawMessage(value), value, append(names, f.Name)
	}
	w.setFields(u.ID, values)
	w.list(w.app, names...)
	wantTokenFields(t, "the token", w.login(u.Email).AccessToken, want)
}

func TestUserInfoFieldsAreLive(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	team, badge := w.declare("team", true), w.declare("badge", true)
	w.setFields(u.ID, map[string]json.RawMessage{team.ID: json.RawMessage(`"old"`), badge.ID: json.RawMessage(`"b1"`)})
	w.list(w.app, "team", "badge")
	tok := w.login(u.Email)
	w.setFields(u.ID, map[string]json.RawMessage{team.ID: json.RawMessage(`"new"`), badge.ID: json.RawMessage(`"b1"`)})
	wantUserInfo(t, "value changed", w.userInfo(tok), map[string]string{"team": `"new"`, "badge": `"b1"`})
	wantTokenFields(t, "the token", tok.AccessToken, map[string]string{"team": `"old"`, "badge": `"b1"`})
	w.list(w.app, "team")
	wantUserInfo(t, "badge delisted", w.userInfo(tok), map[string]string{"team": `"new"`})

	// An application that is gone, or is another tenant's, lists nothing.
	other, theirs, _ := w.newTenant("globex")
	w.storeList(theirs, team.ID)
	for _, clientID := range []string{theirs.ClientID, "app_gone", ""} {
		info, err := w.Svc.UserInfo(ctx, &service.Principal{TenantID: w.tenant.ID, UserID: u.ID, ClientID: clientID})
		must(t, err)
		wantUserInfo(t, "client "+clientID+" of "+other.Slug, info, nil)
	}
}

// TestFailedReadSpendsNoGrant: the fields of a token are read before its
// refresh token or code is used up.
func TestFailedReadSpendsNoGrant(t *testing.T) {
	w, st := newFieldWorld(t)
	u := w.hrUser("ada@example.com")
	app := w.codeApp()
	w.list(app, "team")
	want := map[string]string{"team": seenByUser["team"]}
	down := errors.New("no database")

	req, verifier := authRequest(app)
	a, err := w.Svc.AuthorizeWithPassword(ctx, req, u.Email, password, "", meta)
	must(t, err)
	st.err = down
	_, _, err = w.Svc.ExchangeCode(ctx, app, a.Code, a.RedirectURI, verifier, meta)
	wantErr(t, err, down)
	st.err = nil
	tok, _, err := w.Svc.ExchangeCode(ctx, app, a.Code, a.RedirectURI, verifier, meta)
	must(t, err)
	wantTokenFields(t, "code exchange", tok.AccessToken, want)

	st.err = down
	_, err = w.Svc.Refresh(ctx, app, tok.RefreshToken, meta)
	wantErr(t, err, down)
	st.err = nil
	tok, err = w.Svc.Refresh(ctx, app, tok.RefreshToken, meta)
	must(t, err)
	wantTokenFields(t, "refresh", tok.AccessToken, want)
}

// TestSharedEnrolmentIgnoresTheSignInAppsFields: a user who must turn MFA on in
// a shared sign-in gets a token for the target only, so what the sign-in app
// lists stops no step.
func TestSharedEnrolmentIgnoresTheSignInAppsFields(t *testing.T) {
	w := newSSOWorldWith(t, withMFA)
	f := w.field("note", domain.UserFieldString, func(in *service.UserFieldInput) { in.VisibleToUser, in.MaxLength = ptr(true), ptr(500) })
	w.setFields(w.user.ID, map[string]json.RawMessage{f.ID: json.RawMessage(`"` + strings.Repeat("v", 500) + `"`)})
	w.fillTokenBut(w.user, 400)
	w.list(w.signIn, "note")
	w.setPolicy(w.tenant.ID, mfaRule("all"))

	_, err := w.sso(w.req(), creds(w.user))
	token := enrollmentFrom(t, true, err)
	code := w.codeOf(w.enrolSetup(w.signIn, token))
	// The target's do: before MFA is on, and without using the token up.
	w.list(w.target, "note")
	finish := service.SSOInput{SignIn: enrolIn(token, code)}
	_, err = w.sso(w.req(), finish)
	wantErr(t, err, domain.ErrTokenTooLarge)
	if rec := w.mfaRecordOf(w.user); rec == nil || rec.ConfirmedAt != nil {
		t.Fatal("a refused enrolment turned MFA on")
	}
	w.list(w.target)
	a, err := w.sso(w.req(), finish)
	must(t, err)
	wantTokenFields(t, "the target's token", w.redeem(a.Code).AccessToken, nil)
}

// TestSharedFirstStepMeasuresTheTarget: the password step of a shared sign-in
// is refused for the target's token, before a shared sign-in starts.
func TestSharedFirstStepMeasuresTheTarget(t *testing.T) {
	refused := func(t *testing.T, w *ssoWorld) {
		t.Helper()
		_, err := w.sso(w.req(), creds(w.user))
		wantErr(t, err, domain.ErrTokenTooLarge)
		events := w.auditEvents(w.tenant.ID, "token.refused")
		if len(events) != 1 || events[0].Metadata["client_id"] != w.target.ClientID {
			t.Fatalf("token.refused events: %+v, want one for the target %s", events, w.target.ClientID)
		}
		// A refusal after the first step has started one, and ends it.
		if n := w.events("sso.ended"); n != 0 {
			t.Fatalf("%d shared sign-ins were started and ended", n)
		}
	}
	t.Run("roles", func(t *testing.T) {
		w := newSSOWorld(t)
		must(t, w.Svc.AssignRole(ctx, w.tenant.ID, w.user.ID, w.hugeRole().ID, meta))
		refused(t, w)
	})
	t.Run("require_dpop", func(t *testing.T) {
		w := newSSOWorld(t)
		w.fillToken(w.user) // fits, but not with the cnf claim of a bound token
		w.start(w.user)
		w.requireDPoP(w.target, true)
		refused(t, w)
	})
}

// TestEverySignInGivesTheListedFields: the ways to sign in other than with the
// password alone.
func TestEverySignInGivesTheListedFields(t *testing.T) {
	// ready gives u a visible and a hidden value and lists the visible one.
	ready := func(w *world, u *domain.User) {
		w.fill(u.ID)
		w.list(w.app, "team")
	}
	check := func(t *testing.T, tok *service.Tokens, err error) {
		t.Helper()
		must(t, err)
		wantTokenFields(t, "the token", tok.AccessToken, seenByUser)
	}
	t.Run("code", func(t *testing.T) {
		w := newMFAWorld(t)
		ready(w.world, w.user)
		tok, _, err := w.Svc.LoginMFA(ctx, w.app, w.challenge(), w.code(), meta)
		check(t, tok, err)
	})
	t.Run("recovery code", func(t *testing.T) {
		w := newMFAWorld(t)
		ready(w.world, w.user)
		tok, _, err := w.Svc.LoginMFA(ctx, w.app, w.challenge(), w.recovery[0], meta)
		check(t, tok, err)
	})
	t.Run("security key", func(t *testing.T) {
		w := newWebAuthnWorld(t)
		w.addKey("key", "key-1")
		ready(w.world, w.user)
		token := w.challenge()
		start := w.startLogin(w.app, token)
		tok, _, err := w.finishLogin(token, start, assertion(start, "key-1", 1))
		check(t, tok, err)
	})
	t.Run("enrolment", func(t *testing.T) {
		w := newWorld(t, withMFA)
		u := w.register("ada@example.com")
		ready(w, u)
		w.setPolicy(w.tenant.ID, mfaRule("all"))
		token := w.firstStep(w.app, u.Email, domain.ErrMFAEnrollmentRequired)
		tok, _, err := w.Svc.LoginSecondStep(ctx, w.app, enrolIn(token, w.codeOf(w.enrolSetup(w.app, token))), meta)
		check(t, tok, err)
	})
	t.Run("passkey", func(t *testing.T) {
		w := newPasskeyWorld(t, false)
		pk := w.addPasskey("pk-1")
		ready(w.world, w.user)
		tok, _, err := w.signIn(pk)
		check(t, tok, err)
	})
	t.Run("OPAQUE", func(t *testing.T) {
		w := newOPAQUEWorld(t)
		u, rec := w.registered("ada@example.com")
		ready(w.world, u)
		check(t, w.signIn(u.Email, rec), nil)
	})
	t.Run("provider", func(t *testing.T) {
		w := newGenericWorld(t)
		w.configureOIDC("acme-sso", signUpOn)
		u, p := w.signedIn("ada@example.com")
		_, err := w.linkAt(p, "acme-sso", oidcAda)
		must(t, err)
		ready(w.world, u)
		tok, _, err := w.signInAt(w.app, "acme-sso", oidcAda)
		check(t, tok, err)
	})
}
