package httpapi_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/api"
	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// The two fields of every user in TestNoUserSeesAHiddenField, and their values.
const (
	hiddenID, hiddenName, hiddenValue    = "id-of-the-hidden-field", "hidden_note", "HIDDEN-CANARY"
	visibleID, visibleName, visibleValue = "id-of-the-visible-field", "visible_note", "VISIBLE-CANARY"
)

func canaryValues() map[string]json.RawMessage {
	return map[string]json.RawMessage{hiddenID: json.RawMessage(`"` + hiddenValue + `"`), visibleID: json.RawMessage(`"` + visibleValue + `"`)}
}

// declareCanaries declares the two fields for the tenant, unless it has them.
func declareCanaries(ctx context.Context, st store.Store, tenantID string) error {
	declared, err := st.ListUserFields(ctx, tenantID)
	if err != nil || len(declared) > 0 {
		return err
	}
	at := time.Now().UTC().Truncate(time.Millisecond)
	for _, f := range []*domain.UserField{{ID: hiddenID, Name: hiddenName}, {ID: visibleID, Name: visibleName, VisibleToUser: true}} {
		f.TenantID, f.Label, f.Type, f.MaxLength, f.Edit = tenantID, f.Name, domain.UserFieldString, 200, domain.UserFieldEditAdmin
		f.Options, f.CreatedAt, f.UpdatedAt = []string{}, at, at
		if err := st.CreateUserField(ctx, f); err != nil {
			return err
		}
	}
	return nil
}

// canaryStore gives every new user the two values, so that the answer to the
// creation itself has them.
type canaryStore struct{ store.Store }

func (s canaryStore) CreateUser(ctx context.Context, u *domain.User) error {
	if err := declareCanaries(ctx, s.Store, u.TenantID); err != nil {
		return err
	}
	u.Fields = canaryValues()
	return s.Store.CreateUser(ctx, u)
}

// giveCanaries gives a user who exists already the two values.
func (h *harness) giveCanaries(tenantID, userID string) {
	h.t.Helper()
	ctx := context.Background()
	if err := declareCanaries(ctx, h.env.Store, tenantID); err != nil {
		h.t.Fatal(err)
	}
	u, err := h.env.Store.GetUser(ctx, tenantID, userID)
	if err != nil {
		h.t.Fatal(err)
	}
	u.Fields = canaryValues()
	if err := h.env.Store.UpdateUser(ctx, u, u.UpdatedAt); err != nil {
		h.t.Fatal(err)
	}
}

// userExit is an operation that answers with a user, or with what is known
// about one.
type userExit struct {
	admin  bool // an administrator reads the answer
	noUser bool // the answer has no user in it, so no values either
	run    func(t *testing.T) []response
}

// adaWorld is a tenant whose users all have the two values, with ada signed in.
type adaWorld struct {
	*harness
	base, client, id, access string
}

func newAdaWorld(t *testing.T) *adaWorld {
	t.Helper()
	h := newHarnessOn(t, canaryStore{memory.New()}, nil)
	tenantID, client := h.tenant("acme")
	id, access, _ := h.user(client, "ada@example.com")
	return &adaWorld{h, "/api/v1/tenants/" + tenantID, client, id, access}
}

// asAdmin is an exit for administrators that takes one request.
func asAdmin(status int, method string, path func(w *adaWorld) string, body any) userExit {
	return userExit{admin: true, run: func(t *testing.T) []response {
		w := newAdaWorld(t)
		return []response{w.expect(w.do(method, path(w), adminKey, body), status, "")}
	}}
}

func adaPath(w *adaWorld) string { return w.base + "/users/" + w.id }

// userExits is keyed by operationId. TestNoUserSeesAHiddenField wants every
// operation of openapi.yaml that belongs here.
var userExits = map[string]userExit{
	"register": {run: func(t *testing.T) []response {
		w := newAdaWorld(t)
		return []response{w.expect(w.do("POST", "/api/v1/auth/register", w.client, M{"email": "bob@example.com", "password": password}), 201, "")}
	}},
	"login": {run: func(t *testing.T) []response {
		w := newAdaWorld(t)
		return []response{w.expect(w.do("POST", "/api/v1/auth/login", w.client, M{"email": "ada@example.com", "password": password}), 200, "")}
	}},
	"loginMFA":           {run: secondSteps},
	"finishPasskeyLogin": {run: passkeySignIn},
	"opaqueLoginFinish": {run: func(t *testing.T) []response {
		h := newOPAQUEHarness(t, true, nil)
		h.giveCanaries(h.tenantID, h.signUp("ada@example.com"))
		return []response{h.expect(h.finish(h.start("ada@example.com")), 200, "")}
	}},
	"opaqueRegisterFinish": {run: func(t *testing.T) []response {
		h := newOPAQUEHarness(t, true, nil)
		h.audits.Store = canaryStore{h.audits.Store}
		id, record := h.registration(opaqueSignUpStart, h.client, M{"email": "ada@example.com"})
		return []response{h.expect(h.do("POST", opaqueSignUpEnd, h.client, M{"registration_id": id, "record": record}), 201, "")}
	}},
	"finishExternalSignIn": {run: externalSignIn},
	"getMe": {run: func(t *testing.T) []response {
		w := newAdaWorld(t)
		return []response{w.expect(w.do("GET", "/api/v1/users/me", w.access, nil), 200, "")}
	}},
	"updateMe": {run: func(t *testing.T) []response {
		w := newAdaWorld(t)
		return []response{w.expect(w.do("PATCH", "/api/v1/users/me", w.access, M{"name": "Ada L"}), 200, "")}
	}},

	"introspect": {noUser: true, run: func(t *testing.T) []response {
		w := newAdaWorld(t)
		return []response{active(t, w.expect(w.do("POST", "/api/v1/auth/introspect", w.client, M{"token": w.access}), 200, ""))}
	}},
	"oauthIntrospect": {noUser: true, run: func(t *testing.T) []response {
		w := newAdaWorld(t)
		return []response{active(t, w.plainForm("/api/v1/oauth/introspect", url.Values{"token": {w.access}}, w.client))}
	}},

	"createUser": {admin: true, run: func(t *testing.T) []response {
		w := newAdaWorld(t)
		create := func() response {
			return w.expect(w.do("POST", w.base+"/users", adminKey, M{"email": "bob@example.com", "password": password}, "Idempotency-Key", "k1"), 201, "")
		}
		first, replay := create(), create()
		if replay.Header.Get("Idempotent-Replayed") != "true" {
			t.Fatal("the second create is not a replay")
		}
		return []response{first, replay}
	}},
	"listUsers":  asAdmin(200, "GET", func(w *adaWorld) string { return w.base + "/users" }, nil),
	"getUser":    asAdmin(200, "GET", adaPath, nil),
	"updateUser": asAdmin(200, "PATCH", adaPath, M{"name": "Ada L"}),
	"unlockUser": asAdmin(200, "POST", func(w *adaWorld) string { return adaPath(w) + "/unlock" }, nil),
	"listGroupMembers": {admin: true, run: func(t *testing.T) []response {
		w := newAdaWorld(t)
		group := w.base + "/groups/" + w.expect(w.do("POST", w.base+"/groups", adminKey, M{"name": "crew"}), 201, "").get(t, "id")
		w.expect(w.do("PUT", group+"/members/"+w.id, adminKey, nil), 204, "")
		return []response{w.expect(w.do("GET", group+"/members", adminKey, nil), 200, "")}
	}},
}

// secondSteps finishes a sign-in in each way there is: with a code, a recovery
// code, a security key, and by enrolling.
func secondSteps(t *testing.T) []response {
	h := newPasskeyHarness(t, true, nil)
	recovery := h.enrol()
	h.addKey("key", "key-1")
	h.giveCanaries(h.tenantID, h.userID)
	h.env.Clock.Advance(time.Minute)
	out := []response{
		h.expect(h.second(h.challenge(h.login()), h.code()), 200, ""),
		h.expect(h.second(h.challenge(h.login()), recovery[0]), 200, ""),
	}
	token := h.challenge(h.login())
	ch := h.startKeyLogin(h.do("POST", keyLoginPath, h.client, M{"mfa_token": token}))
	out = append(out, h.expect(h.do("POST", "/api/v1/auth/login/mfa", h.client,
		keyFields(M{}, token, ch, h.assertion(ch, rpOrigin, "key-1", 1))), 200, ""))

	h = newMFAHarness(t, nil)
	h.giveCanaries(h.tenantID, h.userID)
	h.expect(h.do("PATCH", "/api/v1/tenants/"+h.tenantID+"/policy", adminKey, M{"mfa_required": "all"}), 200, "")
	token = enrolmentAnswer(t, h.login())
	_, code := totpFrom(h.harness, h.expect(h.do("POST", enrollPath, h.client, M{"enrollment_token": token}), 200, ""))
	return append(out, h.expect(h.do("POST", "/api/v1/auth/login/mfa", h.client,
		M{"enrollment_token": token, "mfa_code": code()}), 200, ""))
}

func passkeySignIn(t *testing.T) []response {
	h := newPasskeyHarness(t, true, nil)
	pk, _ := h.addPasskey("phone", "pk-1")
	h.giveCanaries(h.tenantID, h.userID)
	ch := h.startPasskey()
	return []response{h.expect(h.finishPasskey(ch, h.passkeyAssertion(ch, pk, rpOrigin), rpOrigin), 200, "")}
}

// externalSignIn signs grace up with Google, and then in again: only the second
// answer has values.
func externalSignIn(t *testing.T) []response {
	h := newSocialHarness(t, true, nil)
	h.allowCallbacks()
	h.configure("google", true)
	signIn := func() response {
		st := h.startSignIn("google")
		return h.expect(h.finishSignIn("google", st, h.consent(st, googleGrace)), 200, "")
	}
	grace := data[struct{ User struct{ ID string } }](t, signIn()).User.ID
	h.giveCanaries(h.tenantID, grace)
	return []response{signIn()}
}

// active wants the answer to an introspection to be about a live token.
func active(t *testing.T, r response) response {
	t.Helper()
	if !strings.Contains(r.Raw, `"active":true`) {
		t.Fatalf("the token is not active: %s", r.Raw)
	}
	return r
}

// plainForm posts a form to an endpoint that answers without the envelope.
func (h *harness) plainForm(path string, form url.Values, basic string) response {
	h.t.Helper()
	status, header, raw := h.form(path, form, basic)
	if status != http.StatusOK {
		h.t.Fatalf("POST %s: %d %s", path, status, raw)
	}
	return response{Status: status, Header: header, Raw: string(raw)}
}

// legacyAnswers walks once through the tutorial-compatibility API and returns
// its answers by route.
func legacyAnswers(t *testing.T) map[string]response {
	c := legacySetupOn(t, canaryStore{memory.New()})
	out := map[string]response{}
	call := func(method, path string, status int, auth string, body any) (answer map[string]any) {
		t.Helper()
		r := c.h.do(method, path, auth, body)
		if r.Status != status {
			t.Fatalf("%s %s: %d %s", method, path, r.Status, r.Raw)
		}
		out[method+" "+path] = r
		if err := json.Unmarshal([]byte(r.Raw), &answer); err != nil {
			t.Fatal(err)
		}
		return answer
	}
	key := []byte("argon2id-derived-verifier-32byte")
	call("GET", "/health", 200, "", nil)
	call("POST", "/users/register", 201, "", M{"username": "ada", "email": "ada@example.com",
		"salt": b64url.EncodeToString([]byte("0123456789abcdef")), "verifier": b64url.EncodeToString(key)})
	ch := call("POST", "/login/challenge", 200, "", M{"username": "ada"})
	challenge, _ := b64url.DecodeString(ch["challenge"].(string))
	mac := hmac.New(sha256.New, key)
	mac.Write(challenge)
	login := call("POST", "/login/verify", 200, "", M{"username": "ada", "challenge_id": ch["challenge_id"],
		"proof": b64url.EncodeToString(mac.Sum(nil))})
	redirect := c.authorize(login["login_token"].(string), "s")
	out["GET /authorize"] = response{Status: redirect.StatusCode, Header: redirect.Header}
	to, err := redirect.Location()
	if err != nil {
		t.Fatal(err)
	}
	// Only the text of this answer is looked at, not what is inside its tokens.
	out["POST /token"] = c.h.plainForm("/token", url.Values{"grant_type": {"authorization_code"}, "code": {to.Query().Get("code")},
		"redirect_uri": {"http://localhost:3000/callback"}, "client_id": {c.clientID}, "client_secret": {c.secret}}, "")
	var tokens struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal([]byte(out["POST /token"].Raw), &tokens); err != nil {
		t.Fatal(err)
	}
	call("POST", "/oauth/introspect", 200, c.clientID+":"+c.secret, M{"token": tokens.AccessToken})
	active(t, out["POST /oauth/introspect"])
	return out
}

// check wants the values of the answer to be those that its reader may see.
func (e userExit) check(t *testing.T, r response) {
	t.Helper()
	answer := fmt.Sprintln(r.Header) + r.Raw
	pair := func(name, value string) string { return `"` + name + `":"` + value + `"` }
	if !e.admin {
		for what, secret := range map[string]string{"value": hiddenValue, "name": hiddenName, "ID": hiddenID} {
			if strings.Contains(answer, secret) {
				t.Errorf("the user sees the %s of a hidden field: %s", what, answer)
			}
		}
	} else if !strings.Contains(r.Raw, pair(hiddenName, hiddenValue)) {
		t.Errorf("the administrator does not see the hidden field: %s", answer)
	}
	if !e.noUser && !strings.Contains(r.Raw, pair(visibleName, visibleValue)) {
		t.Errorf("the visible field is missing: %s", answer)
	}
}

// TestNoUserSeesAHiddenField performs every operation that answers with a user,
// for a user with one hidden and one visible value. A new operation without a
// function in userExits fails here by its name.
func TestNoUserSeesAHiddenField(t *testing.T) {
	documented := operationsAnswering(t, "User", "Profile", "Introspection")
	if len(documented) == 0 {
		t.Fatal("no operation was read from openapi.yaml")
	}
	for _, op := range documented {
		t.Run(op, func(t *testing.T) {
			e, ok := userExits[op]
			if !ok {
				t.Fatalf("%s answers with a user, or about one, and has no function in userExits", op)
			}
			for _, r := range e.run(t) {
				e.check(t, r)
			}
		})
	}
	for op := range userExits {
		if !slices.Contains(documented, op) {
			t.Errorf("userExits has %s, which does not answer with a user in openapi.yaml", op)
		}
	}

	// The tutorial-compatibility API is not in openapi.yaml.
	t.Run("legacy", func(t *testing.T) {
		answers := legacyAnswers(t)
		env := testutil.NewEnv(t, memory.New(), nil)
		routes := func(clientID string) []string {
			return httpapi.New(env.Svc, httpapi.Config{LegacyClientID: clientID}, testutil.Logger()).Routes()
		}
		usual, legacy := routes(""), 0
		for _, route := range routes("app_legacy") {
			if slices.Contains(usual, route) {
				continue
			}
			legacy++
			r, ok := answers[route]
			if !ok {
				t.Errorf("legacyAnswers does not call %s", route)
				continue
			}
			userExit{noUser: true}.check(t, r)
		}
		if legacy == 0 {
			t.Error("no route of the compatibility API was found")
		}
	})
}

var (
	specNameRe = regexp.MustCompile(`^    (\w+):$`)
	specRefRe  = regexp.MustCompile(`#/components/((?:schemas|responses)/\w+)`)
)

// operationsAnswering returns the operations of openapi.yaml, by operationId,
// one of whose answers has one of the schemas in it, directly or through others.
func operationsAnswering(t *testing.T, schemas ...string) []string {
	t.Helper()
	known, refs := map[string]bool{}, map[string][]string{} // by component: "schemas/User"
	note := func(from, line string) {
		for _, m := range specRefRe.FindAllStringSubmatch(line, -1) {
			refs[from] = append(refs[from], m[1])
		}
	}
	for _, kind := range []string{"schemas", "responses"} {
		name := ""
		for _, line := range strings.Split(specBlock(t, "  "+kind+":", "  "), "\n") {
			if m := specNameRe.FindStringSubmatch(line); m != nil {
				name = kind + "/" + m[1]
				known[name] = true
				continue
			}
			note(name, line)
		}
	}
	for _, s := range schemas {
		if !known["schemas/"+s] {
			t.Fatalf("openapi.yaml has no schema %s", s)
		}
	}
	var reaches func(ref string, seen map[string]bool) bool
	reaches = func(ref string, seen map[string]bool) bool {
		if kind, name, _ := strings.Cut(ref, "/"); kind == "schemas" && slices.Contains(schemas, name) {
			return true
		}
		if seen[ref] {
			return false
		}
		seen[ref] = true
		return slices.ContainsFunc(refs[ref], func(next string) bool { return reaches(next, seen) })
	}
	var out []string
	_, paths, _ := strings.Cut(string(api.OpenAPI), "\npaths:\n")
	paths, _, _ = strings.Cut(paths, "\ncomponents:\n")
	op, answers := "", false
	for _, line := range strings.Split(paths, "\n") {
		if id, ok := strings.CutPrefix(line, "      operationId: "); ok {
			op, answers = id, false
			continue
		}
		if indent := len(line) - len(strings.TrimLeft(line, " ")); line != "" && indent <= 6 {
			answers = line == "      responses:"
			continue
		}
		if !answers || slices.Contains(out, op) {
			continue
		}
		for _, m := range specRefRe.FindAllStringSubmatch(line, -1) {
			if reaches(m[1], map[string]bool{}) {
				out = append(out, op)
				break
			}
		}
	}
	return out
}
