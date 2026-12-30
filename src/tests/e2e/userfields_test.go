package e2e

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// Custom user fields (new, not independently reviewed) against real server
// processes, through REST.

// fieldsStory is a tenant with one application and one user. Its values are not
// secret, so a failure shows them; it never shows a token or a password.
type fieldsStory struct {
	t        *testing.T
	ctx      context.Context
	c        *apiClient
	adminKey string
	tenant   string // path of the tenant
	app      struct {
		ID       string
		ClientID string `json:"client_id"`
	}
	email, password string
}

func newFieldsStory(ctx context.Context, t *testing.T, c *apiClient, on instance, adminKey string) *fieldsStory {
	t.Helper()
	s := &fieldsStory{t: t, ctx: ctx, c: c, adminKey: adminKey, email: "ada-" + randomHex(t, 6) + "@e2e.test", password: randomHex(t, 16)}
	var tn struct{ ID string }
	c.want(ctx, "create the tenant", on, "POST", "/api/v1/tenants", adminKey,
		map[string]string{"slug": "fields-" + randomHex(t, 6), "name": "Fields"}, http.StatusCreated, &tn)
	s.tenant = "/api/v1/tenants/" + tn.ID
	c.want(ctx, "create the application", on, "POST", s.tenant+"/applications", adminKey,
		map[string]string{"name": "web", "type": "public"}, http.StatusCreated, &s.app)
	return s
}

// asJSON writes values by name with sorted names; "" when there is no object.
func (s *fieldsStory) asJSON(values map[string]json.RawMessage) string {
	s.t.Helper()
	if values == nil {
		return ""
	}
	raw, err := json.Marshal(values)
	if err != nil {
		s.t.Fatal("cannot encode the fields")
	}
	return string(raw)
}

func (s *fieldsStory) same(step, what string, got map[string]json.RawMessage, want string) {
	s.t.Helper()
	if g := s.asJSON(got); g != want {
		s.t.Errorf("%s: fields %s = %q, want %q", step, what, g, want)
	}
}

// admin sends a request with the root key to a path below the tenant.
func (s *fieldsStory) admin(step string, on instance, method, path string, body any, want int, out any) {
	s.t.Helper()
	s.c.want(s.ctx, step, on, method, s.tenant+path, s.adminKey, body, want, out)
}

// declare makes a field and returns its path below the tenant.
func (s *fieldsStory) declare(step string, on instance, body map[string]any) string {
	s.t.Helper()
	var f struct{ ID string }
	s.admin(step, on, "POST", "/user-fields", body, http.StatusCreated, &f)
	return "/user-fields/" + f.ID
}

// lists sets the application's token_fields.
func (s *fieldsStory) lists(step string, on instance, names ...string) {
	s.t.Helper()
	s.admin(step, on, "PATCH", "/applications/"+s.app.ID, map[string]any{"token_fields": names}, http.StatusOK, nil)
}

// refused wants a refusal with this code; key is the detail it must have, if any.
func (s *fieldsStory) refused(step string, on instance, method, path, bearer string, body any, status int, code, key string) {
	s.t.Helper()
	got, raw, ok := s.c.send(s.ctx, on, method, path, bearer, body)
	var out struct {
		Error struct {
			Code    string
			Details map[string]string
		}
	}
	if !ok || json.Unmarshal(raw, &out) != nil {
		s.t.Fatalf("%s: no readable answer from %s", step, on.name)
	}
	if got != status || out.Error.Code != code || (key != "" && out.Error.Details[key] == "") {
		s.t.Errorf("%s: got %d %s about %v, want %d %s about %q", step, got, out.Error.Code,
			slices.Sorted(maps.Keys(out.Error.Details)), status, code, key)
	}
}

func (s *fieldsStory) register(step string, on instance, fields map[string]any, want string) {
	s.t.Helper()
	var u struct{ Fields map[string]json.RawMessage }
	s.c.want(s.ctx, step, on, "POST", "/api/v1/auth/register", "", map[string]any{"client_id": s.app.ClientID,
		"email": s.email, "password": s.password, "fields": fields}, http.StatusCreated, &u)
	s.same(step, "of the answer", u.Fields, want)
}

// claim compares the fields claim of an access token; "" means that it has none.
func (s *fieldsStory) claim(step, access, want string) {
	s.t.Helper()
	parts := strings.Split(access, ".")
	if len(parts) != 3 {
		s.t.Fatalf("%s: the access token has %d parts", step, len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	var claims struct{ Fields map[string]json.RawMessage }
	if err != nil || json.Unmarshal(raw, &claims) != nil {
		s.t.Fatalf("%s: the access token is not readable", step)
	}
	s.same(step, "in the token", claims.Fields, want)
}

// signIn compares the fields of the user in the answer and of the access token.
func (s *fieldsStory) signIn(step string, on instance, user, token string) tokenPair {
	s.t.Helper()
	var out struct {
		tokenPair
		User struct{ Fields map[string]json.RawMessage }
	}
	s.c.want(s.ctx, step, on, "POST", "/api/v1/auth/login", "",
		map[string]string{"client_id": s.app.ClientID, "email": s.email, "password": s.password}, http.StatusOK, &out)
	s.same(step, "of the user", out.User.Fields, user)
	s.claim(step, out.Access, token)
	return out.tokenPair
}

func (s *fieldsStory) refresh(step string, on instance, refreshToken, token string) tokenPair {
	s.t.Helper()
	var out tokenPair
	s.c.want(s.ctx, step, on, "POST", "/api/v1/auth/refresh", "",
		map[string]string{"client_id": s.app.ClientID, "refresh_token": refreshToken}, http.StatusOK, &out)
	s.claim(step, out.Access, token)
	return out
}

// userInfo compares the fields of UserInfo, whose answer has no envelope.
func (s *fieldsStory) userInfo(step string, on instance, access, want string) {
	s.t.Helper()
	status, raw, ok := s.c.send(s.ctx, on, "GET", "/api/v1/oauth/userinfo", access, nil)
	var out struct{ Fields map[string]json.RawMessage }
	if !ok || status != http.StatusOK || json.Unmarshal(raw, &out) != nil {
		s.t.Fatalf("%s: UserInfo on %s returned %d", step, on.name, status)
	}
	s.same(step, "in UserInfo", out.Fields, want)
}

// me compares the fields of the user's own profile.
func (s *fieldsStory) me(step string, on instance, access, want string) {
	s.t.Helper()
	var u struct{ Fields map[string]json.RawMessage }
	s.c.want(s.ctx, step, on, "GET", "/api/v1/users/me", access, nil, http.StatusOK, &u)
	s.same(step, "of the profile", u.Fields, want)
}

// TestUserFieldsEndToEnd follows fields through a real server on SQLite: from
// their declaration and the sign-up form to the token and UserInfo, and until one
// is deleted and declared again.
func TestUserFieldsEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	c := &apiClient{t: t, http: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	defer c.http.CloseIdleConnections()
	p := startProcess(t, nil)
	on := instance{"the server", p}
	s := newFieldsStory(ctx, t, c, on, p.AdminKey)
	p.hide(s.password)

	// Two fields that users fill in, and two for administrators, one hidden.
	team := s.declare("declare team", on, map[string]any{"name": "team", "label": "Team", "type": "string",
		"options": []string{"red", "blue"}, "edit": "user", "required_at_sign_up": true})
	s.declare("declare points", on, map[string]any{"name": "points", "label": "Points", "type": "integer", "edit": "user"})
	grade := s.declare("declare grade", on, map[string]any{"name": "grade", "label": "Grade", "type": "integer", "visible_to_user": true})
	s.declare("declare risk", on, map[string]any{"name": "risk", "label": "Risk", "type": "boolean"})

	// What the sign-up form is drawn from.
	status, raw, ok := c.send(ctx, on, "GET", "/api/v1/auth/sign-up-fields?client_id="+s.app.ClientID, "", nil)
	var form struct{ Data json.RawMessage }
	if !ok || status != http.StatusOK || json.Unmarshal(raw, &form) != nil {
		t.Fatalf("the sign-up list: status %d", status)
	}
	const wantForm = `[{"name":"team","label":"Team","type":"string","options":["red","blue"],"max_length":200,"required_at_sign_up":true},` +
		`{"name":"points","label":"Points","type":"integer","options":[],"max_length":0,"required_at_sign_up":false}]`
	if string(form.Data) != wantForm {
		t.Errorf("the sign-up list is %s, want %s", form.Data, wantForm)
	}

	signUp := func(fields map[string]any) map[string]any {
		return map[string]any{"client_id": s.app.ClientID, "email": s.email, "password": s.password, "fields": fields}
	}
	s.refused("register without team", on, "POST", "/api/v1/auth/register", "", signUp(nil), 400, "validation_failed", "fields.team")
	s.refused("register with a value outside the options", on, "POST", "/api/v1/auth/register", "",
		signUp(map[string]any{"team": "green"}), 400, "validation_failed", "fields.team")
	s.register("register", on, map[string]any{"team": "red", "points": json.Number("9007199254740991")}, `{"points":9007199254740991,"team":"red"}`)
	first := s.signIn("sign in", on, `{"points":9007199254740991,"team":"red"}`, "")

	// The user and an administrator each change what they may.
	s.c.want(ctx, "change the own profile", on, "PATCH", "/api/v1/users/me", first.Access,
		map[string]any{"fields": map[string]any{"team": "blue", "points": nil}}, http.StatusOK, nil)
	s.me("after the user's change", on, first.Access, `{"team":"blue"}`)
	s.refused("the user sets grade", on, "PATCH", "/api/v1/users/me", first.Access,
		map[string]any{"fields": map[string]any{"grade": 9}}, 400, "validation_failed", "fields.grade")
	var users []struct{ ID string }
	s.admin("list the users", on, "GET", "/users", nil, http.StatusOK, &users)
	if len(users) != 1 {
		t.Fatalf("%d users, want 1", len(users))
	}
	var asAdmin struct{ Fields map[string]json.RawMessage }
	s.admin("the administrator's change", on, "PATCH", "/users/"+users[0].ID,
		map[string]any{"fields": map[string]any{"grade": 3, "risk": true}}, http.StatusOK, &asAdmin)
	s.same("the administrator's change", "of the answer", asAdmin.Fields, `{"grade":3,"risk":true,"team":"blue"}`)
	s.me("after the administrator's change", on, first.Access, `{"grade":3,"team":"blue"}`)

	// Into the application's tokens and UserInfo.
	s.userInfo("before the application lists fields", on, first.Access, "")
	application := s.tenant + "/applications/" + s.app.ID
	s.refused("list a hidden field", on, "PATCH", application, p.AdminKey,
		map[string]any{"token_fields": []string{"team", "risk"}}, 400, "validation_failed", "token_fields")
	s.lists("list team and grade", on, "team", "grade")
	listed := s.signIn("sign in with listed fields", on, `{"grade":3,"team":"blue"}`, `{"grade":3,"team":"blue"}`)
	s.refused("hide a listed field", on, "PATCH", s.tenant+grade, p.AdminKey,
		map[string]any{"visible_to_user": false}, 409, "user_field_in_token", "")
	s.c.want(ctx, "change team", on, "PATCH", "/api/v1/users/me", listed.Access,
		map[string]any{"fields": map[string]any{"team": "red"}}, http.StatusOK, nil)
	s.userInfo("after the change of team", on, listed.Access, `{"grade":3,"team":"red"}`)
	listed = s.refresh("refresh after the change of team", on, listed.Refresh, `{"grade":3,"team":"red"}`)

	// Deleted, and declared again under the same name: it starts empty and is
	// not listed.
	s.admin("delete team", on, "DELETE", team, nil, http.StatusNoContent, nil)
	s.userInfo("after the deletion", on, listed.Access, `{"grade":3}`)
	s.me("after the deletion", on, listed.Access, `{"grade":3}`)
	s.declare("declare team again", on, map[string]any{"name": "team", "label": "Team", "type": "string", "edit": "user"})
	s.userInfo("team declared again", on, listed.Access, `{"grade":3}`)
	s.signIn("sign in with team declared again", on, `{"grade":3}`, `{"grade":3}`)
	var app struct {
		TokenFields []string `json:"token_fields"`
	}
	s.admin("read the application", on, "GET", "/applications/"+s.app.ID, nil, http.StatusOK, &app)
	if !slices.Equal(app.TokenFields, []string{"grade"}) {
		t.Errorf("the application lists %v, want grade only", app.TokenFields)
	}
}

// TestUserFieldsAcrossInstances runs two servers on one SQLite database, so that
// the checks also run where there is no database server and no Redis.
func TestUserFieldsAcrossInstances(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{
		"CHABI_DB_DSN":    "file:" + filepath.Join(dir, "chabi.db"),
		"CHABI_KEYS_DIR":  filepath.Join(dir, "keys"),
		"CHABI_ISSUER":    sharedIssuer,
		"CHABI_ADMIN_KEY": randomHex(t, 24),
	}
	a := startProcess(t, env) // A migrates the database and creates the keys first
	b := startProcess(t, env)
	checkInstancesShareUserFields(t, a, b, env["CHABI_ADMIN_KEY"])
}

// checkUserFieldsWithRedis starts two more servers with the settings in env,
// whose database is ready, and with Redis in front of it.
func checkUserFieldsWithRedis(t *testing.T, env map[string]string) {
	t.Helper()
	env = maps.Clone(env)
	withRedis(t, env, "cache-aside")
	a, b := startProcess(t, env), startProcess(t, env)
	checkInstancesShareUserFields(t, a, b, env["CHABI_ADMIN_KEY"])
	client := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil}}
	defer client.CloseIdleConnections()
	for _, on := range []instance{{"A", a}, {"B", b}} {
		if m := metrics(t, client, on); m["chabi_redis_available"] != "1" || m[`chabi_cache_lookups_total{result="hit"}`] == "0" {
			t.Errorf("%s did not use Redis: %v", on.name, m)
		}
	}
}

// checkInstancesShareUserFields hides a field on one server and deletes one on
// the other. The very next requests to the server that did not make the change
// must not show it: UserInfo, sign-in, token and refresh. No check waits or tries
// again. Just before each change, that server has answered with the field, so
// anything it kept of the declarations would show.
func checkInstancesShareUserFields(t *testing.T, pa, pb *process, adminKey string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	A, B := instance{"A", pa}, instance{"B", pb}
	c := &apiClient{t: t, http: &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{Proxy: nil}}}
	defer c.http.CloseIdleConnections()
	s := newFieldsStory(ctx, t, c, A, adminKey)
	pa.hide(s.password)
	pb.hide(s.password)
	team := s.declare("declare team", A, map[string]any{"name": "team", "label": "Team", "type": "string", "edit": "user"})
	grade := s.declare("declare grade", A, map[string]any{"name": "grade", "label": "Grade", "type": "integer", "visible_to_user": true})
	var u struct{ ID string }
	s.admin("create the user", A, "POST", "/users", map[string]any{"email": s.email, "password": s.password,
		"fields": map[string]any{"team": "red", "grade": 3}}, http.StatusCreated, &u)
	s.lists("list both fields on A", A, "team", "grade")

	const both = `{"grade":3,"team":"red"}`
	s.signIn("sign in on B", B, both, both)
	old := s.signIn("sign in on B again", B, both, both)
	s.userInfo("UserInfo on B", B, old.Access, both)

	// Hidden on A. The application must stop listing it first, which B's copy of
	// the application must not outlive.
	s.lists("list team only, on A", A, "team")
	s.signIn("sign in on B after grade was delisted on A", B, both, `{"team":"red"}`)
	s.admin("hide grade on A", A, "PATCH", grade, map[string]any{"visible_to_user": false}, http.StatusOK, nil)
	s.userInfo("UserInfo on B after grade was hidden on A", B, old.Access, `{"team":"red"}`)
	s.me("the profile on B after grade was hidden on A", B, old.Access, `{"team":"red"}`)
	old = s.refresh("refresh on B after grade was hidden on A", B, old.Refresh, `{"team":"red"}`)
	s.signIn("sign in on B after grade was hidden on A", B, `{"team":"red"}`, `{"team":"red"}`)

	// Deleted on B while the application lists it.
	s.signIn("sign in on A", A, `{"team":"red"}`, `{"team":"red"}`)
	s.userInfo("UserInfo on A", A, old.Access, `{"team":"red"}`)
	s.admin("delete team on B", B, "DELETE", team, nil, http.StatusNoContent, nil)
	s.userInfo("UserInfo on A after team was deleted on B", A, old.Access, "")
	s.me("the profile on A after team was deleted on B", A, old.Access, `{}`)
	s.refresh("refresh on A after team was deleted on B", A, old.Refresh, "")
	s.signIn("sign in on A after team was deleted on B", A, `{}`, "")
}
