package httpapi_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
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
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// The two fields of the tenants in TestNoUserSeesAHiddenField, and their values.
const (
	hiddenID, hiddenName, hiddenValue    = "id-of-the-hidden-field", "hidden_note", "HIDDEN-CANARY"
	visibleID, visibleName, visibleValue = "id-of-the-visible-field", "visible_note", "VISIBLE-CANARY"
)

// declareCanaries declares the two fields for the tenant and makes all its
// applications list both of them for their tokens. No request can list the
// hidden one; the list is what a race between listing and hiding could leave.
func (h *harness) declareCanaries(tenantID string) {
	h.t.Helper()
	ctx, at := context.Background(), h.env.Clock.Now()
	for _, f := range []*domain.UserField{
		{ID: hiddenID, Name: hiddenName, Edit: domain.UserFieldEditAdmin},
		{ID: visibleID, Name: visibleName, Edit: domain.UserFieldEditUser, VisibleToUser: true},
	} {
		f.TenantID, f.Label, f.Type, f.MaxLength = tenantID, f.Name, domain.UserFieldString, 200
		f.Options, f.CreatedAt, f.UpdatedAt = []string{}, at, at
		if err := h.env.Store.CreateUserField(ctx, f); err != nil {
			h.t.Fatal(err)
		}
	}
	apps, _, err := h.env.Store.ListApplications(ctx, tenantID, store.Page{})
	if err != nil {
		h.t.Fatal(err)
	}
	for _, a := range apps {
		a.TokenFields = []string{hiddenID, visibleID}
		if err := h.env.Store.UpdateApplication(ctx, a, a.UpdatedAt); err != nil {
			h.t.Fatal(err)
		}
	}
}

// giveCanaries declares the two fields and gives the user a value for both.
func (h *harness) giveCanaries(tenantID, userID string) {
	h.t.Helper()
	h.declareCanaries(tenantID)
	h.setCanaries(tenantID, userID)
}

func (h *harness) setCanaries(tenantID, userID string) {
	h.t.Helper()
	h.expect(h.do("PATCH", "/api/v1/tenants/"+tenantID+"/users/"+userID, adminKey, M{"fields": bothValues()}), 200, "")
}

func bothValues() M  { return M{hiddenName: hiddenValue, visibleName: visibleValue} }
func shownValue() M  { return M{visibleName: visibleValue} }
func hiddenOnly() M  { return M{hiddenName: hiddenValue} }
func unknownOnly() M { return M{"no_such_note": hiddenValue} }

// userExit is an operation that answers with a user, with what is known about
// one, or with tokens for one.
type userExit struct {
	admin  bool // an administrator reads the answer
	noUser bool // the answer has no user in it, so no values outside its tokens
	tokens bool // the answer has an access token of the user
	run    func(t *testing.T) []response
}

// adaWorld is a tenant with ada signed in, who has both values.
type adaWorld struct {
	*harness
	tenantID, base, client, id, access, refresh string
}

func newAdaWorld(t *testing.T) *adaWorld {
	t.Helper()
	h := newHarness(t, nil)
	tenantID, client := h.tenant("acme")
	id, _, _ := h.user(client, "ada@example.com")
	h.giveCanaries(tenantID, id)
	w := &adaWorld{harness: h, tenantID: tenantID, base: "/api/v1/tenants/" + tenantID, client: client, id: id}
	login := h.expect(w.login(password), 200, "")
	w.access, w.refresh = login.get(t, "access_token"), login.get(t, "refresh_token")
	return w
}

func (w *adaWorld) login(pw string) response {
	return w.do("POST", "/api/v1/auth/login", w.client, M{"email": "ada@example.com", "password": pw})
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
		return []response{w.expect(w.do("POST", "/api/v1/auth/register", w.client,
			M{"email": "bob@example.com", "password": password, "fields": shownValue()}), 201, "")}
	}},
	"login": {tokens: true, run: func(t *testing.T) []response {
		w := newAdaWorld(t)
		return []response{w.expect(w.login(password), 200, "")}
	}},
	"loginMFA":           {tokens: true, run: secondSteps},
	"finishPasskeyLogin": {tokens: true, run: passkeySignIn},
	"opaqueLoginFinish": {tokens: true, run: func(t *testing.T) []response {
		h := newOPAQUEHarness(t, true, nil)
		h.giveCanaries(h.tenantID, h.signUp("ada@example.com"))
		return []response{h.expect(h.finish(h.start("ada@example.com")), 200, "")}
	}},
	"opaqueRegisterFinish": {run: func(t *testing.T) []response {
		h := newOPAQUEHarness(t, true, nil)
		h.declareCanaries(h.tenantID)
		id, record := h.registration(opaqueSignUpStart, h.client, M{"email": "ada@example.com", "fields": shownValue()})
		return []response{h.expect(h.do("POST", opaqueSignUpEnd, h.client, M{"registration_id": id, "record": record}), 201, "")}
	}},
	"acceptInvitation": {run: func(t *testing.T) []response {
		w := newInviteWorld(t)
		_, token := w.invite(invitee, M{"fields": bothValues()})
		return []response{w.expect(w.accept(token, nil), 201, "")}
	}},
	"opaqueInvitationFinish": {run: func(t *testing.T) []response {
		w := newInviteWorld(t)
		_, token := w.invite(invitee, M{"fields": bothValues()})
		id, record := w.registration(opaqueInviteStart, w.client, M{"token": token})
		return []response{w.expect(w.opaqueFinish(token, id, record), 201, "")}
	}},
	"finishExternalSignIn": {tokens: true, run: externalSignIn},
	"refresh": {noUser: true, tokens: true, run: func(t *testing.T) []response {
		w := newAdaWorld(t)
		return []response{w.expect(w.do("POST", "/api/v1/auth/refresh", w.client, M{"refresh_token": w.refresh}), 200, "")}
	}},
	"oauthToken": {noUser: true, tokens: true, run: tokenGrants},
	"getMe": {run: func(t *testing.T) []response {
		w := newAdaWorld(t)
		return []response{w.expect(w.do("GET", "/api/v1/users/me", w.access, nil), 200, "")}
	}},
	"updateMe": {run: func(t *testing.T) []response {
		w := newAdaWorld(t)
		return []response{
			w.expect(w.do("PATCH", "/api/v1/users/me", w.access, M{"name": "Ada L"}), 200, ""),
			w.expect(w.do("PATCH", "/api/v1/users/me", w.access, M{"fields": shownValue()}), 200, ""),
		}
	}},

	"userinfo": {run: func(t *testing.T) []response {
		w := newAdaWorld(t)
		return []response{w.expect(w.do("GET", "/api/v1/oauth/userinfo", w.access, nil), 200, "")}
	}},
	"introspect": {noUser: true, run: func(t *testing.T) []response {
		w := newAdaWorld(t)
		return []response{introspected(t, w.expect(w.do("POST", "/api/v1/auth/introspect", w.client, M{"token": w.access}), 200, ""))}
	}},
	"oauthIntrospect": {noUser: true, run: func(t *testing.T) []response {
		w := newAdaWorld(t)
		return []response{introspected(t, w.plainForm("/api/v1/oauth/introspect", url.Values{"token": {w.access}}, w.client))}
	}},

	"createUser": {admin: true, run: func(t *testing.T) []response {
		w := newAdaWorld(t)
		create := func() response {
			return w.expect(w.do("POST", w.base+"/users", adminKey,
				M{"email": "bob@example.com", "password": password, "fields": bothValues()}, "Idempotency-Key", "k1"), 201, "")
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
	h.declareCanaries(h.tenantID)
	signIn := func() response {
		st := h.startSignIn("google")
		return h.expect(h.finishSignIn("google", st, h.consent(st, googleGrace)), 200, "")
	}
	first := signIn()
	userExit{noUser: true}.check(t, first)
	h.setCanaries(h.tenantID, data[struct{ User struct{ ID string } }](t, first).User.ID)
	return []response{signIn()}
}

// tokenGrants redeems a code, for an ID token too, and the refresh token that
// came with it. A client-credentials token has no user, so no fields.
func tokenGrants(t *testing.T) []response {
	h := newMFAHarness(t, nil)
	h.giveCanaries(h.tenantID, h.userID)
	body := authBody(h.spa, "ada@example.com", password)
	body["scope"] = "openid email profile"
	code := h.expect(h.authorize(body), 200, "").get(t, "code")
	first := h.plainForm("/api/v1/oauth/token", exchange(h.spa, code), "")
	var tokens struct {
		RefreshToken string `json:"refresh_token"`
		IDToken      string `json:"id_token"`
	}
	if err := json.Unmarshal([]byte(first.Raw), &tokens); err != nil {
		t.Fatal(err)
	}
	if claims := claimsOf(t, tokens.IDToken); claims["sub"] != h.userID || claims["fields"] != nil {
		t.Errorf("the ID token has fields, or is not ada's: %v", claims)
	}
	refreshed := h.plainForm("/api/v1/oauth/token", url.Values{"grant_type": {"refresh_token"}, "client_id": {h.spa},
		"refresh_token": {tokens.RefreshToken}}, "")
	machine := h.plainForm("/api/v1/oauth/token", url.Values{"grant_type": {"client_credentials"}}, h.client)
	userExit{noUser: true}.check(t, unlisted(t, machine))
	return []response{first, refreshed}
}

// introspected is unlisted for an introspection, which must know the token.
func introspected(t *testing.T, r response) response {
	t.Helper()
	if !strings.Contains(r.Raw, `"active":true`) {
		t.Fatalf("the token is not active: %s", r.Raw)
	}
	return unlisted(t, r)
}

// unlisted wants an answer without any value, also in its tokens: the fields of
// an application are for its own user tokens and UserInfo only.
func unlisted(t *testing.T, r response) response {
	t.Helper()
	for _, text := range append(payloads(t, r), r.Raw) {
		if strings.Contains(text, visibleValue) || strings.Contains(text, `"fields"`) {
			t.Errorf("the answer has fields: %s", text)
		}
	}
	return r
}

var jwtRe = regexp.MustCompile(`eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+`)

// payloads are the claims of every JWT in the answer, as text.
func payloads(t *testing.T, r response) (out []string) {
	t.Helper()
	for _, token := range jwtRe.FindAllString(r.Raw, -1) {
		raw, err := b64url.DecodeString(strings.Split(token, ".")[1])
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, string(raw))
	}
	return out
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

// giveLegacyCanaries gives both values to the one user of the legacy tenant.
func giveLegacyCanaries(t *testing.T, h *harness) {
	t.Helper()
	tenants := data[[]struct{ ID string }](t, h.expect(h.do("GET", "/api/v1/tenants", adminKey, nil), 200, ""))
	users := data[[]struct{ ID string }](t, h.expect(h.do("GET", "/api/v1/tenants/"+tenants[0].ID+"/users", adminKey, nil), 200, ""))
	if len(tenants) != 1 || len(users) != 1 {
		t.Fatalf("%d tenants and %d users, want one of each", len(tenants), len(users))
	}
	h.giveCanaries(tenants[0].ID, users[0].ID)
}

// legacyAnswers walks once through the tutorial-compatibility API and returns
// its answers by route.
func legacyAnswers(t *testing.T) map[string]response {
	c := legacySetup(t)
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
	giveLegacyCanaries(t, c.h)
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

	token := func(form url.Values) (r response, access, refresh string) {
		t.Helper()
		form.Set("client_id", c.clientID)
		form.Set("client_secret", c.secret)
		r = c.h.plainForm("/token", form, "")
		var tokens struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
		}
		if err := json.Unmarshal([]byte(r.Raw), &tokens); err != nil {
			t.Fatal(err)
		}
		return r, tokens.AccessToken, tokens.RefreshToken
	}
	first, _, refresh := token(url.Values{"grant_type": {"authorization_code"}, "code": {to.Query().Get("code")},
		"redirect_uri": {"http://localhost:3000/callback"}})
	userExit{noUser: true, tokens: true}.check(t, first)
	refreshed, access, _ := token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refresh}})
	out["POST /token"] = refreshed
	call("POST", "/oauth/introspect", 200, c.clientID+":"+c.secret, M{"token": access})
	introspected(t, out["POST /oauth/introspect"])
	return out
}

// seesHidden reports what a user could learn of the hidden field from the
// answer: from its headers, its text, or the claims of the tokens in it.
func seesHidden(t *testing.T, r response) {
	t.Helper()
	for _, text := range append(payloads(t, r), fmt.Sprintln(r.Header)+r.Raw) {
		for what, secret := range map[string]string{"value": hiddenValue, "name": hiddenName, "ID": hiddenID} {
			if strings.Contains(text, secret) {
				t.Errorf("the user sees the %s of a hidden field: %s", what, text)
			}
		}
	}
}

// tellsNothing wants an answer that has nothing of either field of ada.
func tellsNothing(t *testing.T, r response) {
	t.Helper()
	seesHidden(t, r)
	for _, secret := range []string{visibleName, visibleValue, visibleID} {
		if strings.Contains(r.Raw, secret) {
			t.Errorf("the refusal tells of ada's values: %s", r.Raw)
		}
	}
}

// check wants the values of the answer to be those that its reader may see.
func (e userExit) check(t *testing.T, r response) {
	t.Helper()
	pair := func(name, value string) string { return `"` + name + `":"` + value + `"` }
	if !e.admin {
		seesHidden(t, r)
	} else if !strings.Contains(r.Raw, pair(hiddenName, hiddenValue)) {
		t.Errorf("the administrator does not see the hidden field: %s", r.Raw)
	}
	if !e.noUser && !strings.Contains(r.Raw, pair(visibleName, visibleValue)) {
		t.Errorf("the visible field is missing: %s", r.Raw)
	}
	if e.tokens && !slices.ContainsFunc(payloads(t, r), func(claims string) bool {
		return strings.Contains(claims, pair(visibleName, visibleValue))
	}) {
		t.Errorf("no token has the visible field: %s", r.Raw)
	}
}

// TestNoUserSeesAHiddenField performs every operation that answers with a user,
// about one, or with tokens, for a user with one hidden and one visible value. A
// new operation without a function in userExits fails here by its name.
//
// It finds the operations in openapi.yaml, so it trusts that document: an answer
// that is described there without the schema User, Profile, UserInfo,
// Introspection or Tokens, or an access_token of its own, is not noticed.
func TestNoUserSeesAHiddenField(t *testing.T) {
	documented := operationsAnswering(t, "User", "Profile", "UserInfo", "Introspection", "Tokens")
	if len(documented) == 0 {
		t.Fatal("no operation was read from openapi.yaml")
	}
	for _, op := range documented {
		t.Run(op, func(t *testing.T) {
			e, ok := userExits[op]
			if !ok {
				t.Fatalf("%s answers with a user, about one or with tokens, and has no function in userExits", op)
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
			userExit{noUser: true, tokens: route == "POST /token"}.check(t, r)
		}
		if legacy == 0 {
			t.Error("no route of the compatibility API was found")
		}
	})
}

// TestRefusalsDoNotTellOfAHiddenField reads the answers without a user that are
// given for ada or to her. She learns nothing of the hidden field from them, and
// one that names it is answered like one that names no field at all.
func TestRefusalsDoNotTellOfAHiddenField(t *testing.T) {
	t.Run("writes", func(t *testing.T) {
		h := newOPAQUEHarness(t, true, nil)
		h.giveCanaries(h.tenantID, h.signUp("ada@example.com"))
		login := h.expect(h.finish(h.start("ada@example.com")), 200, "")
		writes := map[string]func(fields M) response{
			"updateMe": func(fields M) response {
				return h.do("PATCH", "/api/v1/users/me", login.get(t, "access_token"), M{"fields": fields})
			},
			"register": func(fields M) response {
				return h.do("POST", "/api/v1/auth/register", h.client,
					M{"email": "bob@example.com", "password": password, "fields": fields})
			},
			"register taken": func(fields M) response {
				return h.do("POST", "/api/v1/auth/register", h.client,
					M{"email": "ada@example.com", "password": password, "fields": fields})
			},
			"opaqueRegisterStart": func(fields M) response {
				req := b64(regRequest)
				return h.do("POST", opaqueSignUpStart, h.client,
					M{"email": "bob@example.com", "registration_request": req, "fields": fields})
			},
		}
		for what, body := range map[string]M{
			"/api/v1/auth/invitations/accept":      {"password": password},
			"/api/v1/auth/opaque/invitation/start": {"registration_request": b64(regRequest)},
		} {
			token := *data[invited](t, h.expect(h.do("POST", "/api/v1/tenants/"+h.tenantID+"/invitations", adminKey,
				M{"email": strings.ReplaceAll(what, "/", "") + "@example.com", "send_email": false, "fields": bothValues()}), 201, "")).Token
			writes[what] = func(fields M) response {
				sent := M{"token": token, "fields": fields}
				maps.Copy(sent, body)
				return h.do("POST", what, h.client, sent)
			}
		}
		for what, write := range writes {
			hidden, unknown := write(hiddenOnly()), write(unknownOnly())
			h.expect(hidden, 400, "validation_failed")
			if strings.Contains(hidden.Raw, hiddenValue) || strings.Contains(hidden.Raw, hiddenID) {
				t.Errorf("%s repeats the value or shows the ID: %s", what, hidden.Raw)
			}
			// Each names the field that was sent; nothing else may differ.
			got, want := hidden.Body.Error.Details["fields."+hiddenName], unknown.Body.Error.Details["fields.no_such_note"]
			if got == "" || got != want || len(hidden.Body.Error.Details) != 1 ||
				hidden.Body.Error.Message != unknown.Body.Error.Message {
				t.Errorf("%s: a hidden field is refused with %s, an unknown one with %s", what, hidden.Raw, unknown.Raw)
			}
		}
		// A wrong value of the visible field, too: ada's own values are not repeated.
		long := M{visibleName: strings.Repeat("x", 201)}
		for what, write := range writes {
			r := h.expect(write(long), 400, "validation_failed")
			seesHidden(t, r)
			if strings.Contains(r.Raw, visibleValue) || strings.Contains(r.Raw, "xx") {
				t.Errorf("%s: the refusal has a value: %s", what, r.Raw)
			}
		}
	})

	t.Run("sign-in", func(t *testing.T) {
		h := newMFAHarness(t, nil)
		h.giveCanaries(h.tenantID, h.userID)
		none := func(r response, status int, code string) response {
			t.Helper()
			h.expect(r, status, code)
			tellsNothing(t, r)
			return r
		}
		tokens := h.expect(h.login(), 200, "")
		access, refresh := tokens.get(t, "access_token"), tokens.get(t, "refresh_token")
		signIn := func(pw string) response {
			return h.do("POST", "/api/v1/auth/login", h.client, M{"email": "ada@example.com", "password": pw})
		}
		none(signIn("not the password at all"), 401, "invalid_credentials")
		none(h.do("POST", "/api/v1/auth/register", h.client, M{"email": "ada@example.com", "password": password}), 409, "email_taken")
		none(h.do("PATCH", "/api/v1/users/me", access, M{"name": "Ada L"}, "If-Match", `"stale"`), 412, "precondition_failed")
		none(h.do("PATCH", "/api/v1/users/me", access, M{}), 400, "validation_failed")
		h.expect(h.do("POST", "/api/v1/auth/refresh", h.client, M{"refresh_token": refresh}), 200, "")
		h.env.Clock.Advance(time.Minute)
		none(h.do("POST", "/api/v1/auth/refresh", h.client, M{"refresh_token": refresh}), 401, "refresh_token_reused")

		// The OAuth endpoint has errors of its own form.
		body := authBody(h.spa, "ada@example.com", password)
		form := exchange(h.spa, h.expect(h.authorize(body), 200, "").get(t, "code"))
		h.plainForm("/api/v1/oauth/token", form, "")
		for what, form := range map[string]url.Values{
			"a used code":             form,
			"a revoked refresh token": {"grant_type": {"refresh_token"}, "refresh_token": {refresh}},
		} {
			basic := ""
			if form.Get("client_id") == "" {
				basic = h.client
			}
			status, header, raw := h.form("/api/v1/oauth/token", form, basic)
			if status != 400 || !strings.Contains(string(raw), `"invalid_grant"`) {
				t.Errorf("%s: got %d %s, want invalid_grant", what, status, raw)
			}
			tellsNothing(t, response{Status: status, Header: header, Raw: string(raw)})
		}

		h.expect(h.do("PATCH", "/api/v1/tenants/"+h.tenantID+"/policy", adminKey, M{"mfa_required": "all"}), 200, "")
		none(h.login(), 401, "mfa_enrollment_required")
		h.expect(h.do("PATCH", "/api/v1/tenants/"+h.tenantID+"/policy", adminKey, M{"mfa_required": "off"}), 200, "")
		h.enrol()
		token := h.challenge(h.login())
		none(h.login(), 401, "mfa_required")
		none(h.second(token, h.wrongCode()), 401, "invalid_mfa_code")
	})
}

// TestThePlaceholderHasNoValuesOfTheExistingUser: with email verification
// required, registering ada's address looks like any registration, and has the
// values that were sent, not hers.
func TestThePlaceholderHasNoValuesOfTheExistingUser(t *testing.T) {
	verify := func(o *service.Options) { o.RequireEmailVerification = true }
	const sent = "sent by a stranger"
	for _, c := range []struct {
		what string
		new  func(t *testing.T) (h *harness, tenantID, adaID string, register func(fields any) response)
	}{
		{"register", func(t *testing.T) (*harness, string, string, func(any) response) {
			h := newHarnessWith(t, verify, nil)
			tenantID, client := h.tenant("acme")
			register := func(fields any) response {
				return h.expect(h.do("POST", "/api/v1/auth/register", client,
					M{"email": "ada@example.com", "password": password, "fields": fields}), 201, "")
			}
			return h, tenantID, register(nil).get(t, "id"), register
		}},
		{"opaqueRegister", func(t *testing.T) (*harness, string, string, func(any) response) {
			h := newOPAQUEHarnessWith(t, true, verify, nil)
			register := func(fields any) response {
				id, record := h.registration(opaqueSignUpStart, h.client, M{"email": "ada@example.com", "fields": fields})
				return h.expect(h.do("POST", opaqueSignUpEnd, h.client, M{"registration_id": id, "record": record}), 201, "")
			}
			return h.harness, h.tenantID, register(nil).get(t, "id"), register
		}},
	} {
		t.Run(c.what, func(t *testing.T) {
			h, tenantID, adaID, register := c.new(t)
			h.giveCanaries(tenantID, adaID)
			for want, fields := range map[string]any{
				`"fields":{"visible_note":"` + sent + `"}`: M{visibleName: sent},
				`"fields":{}`: nil,
			} {
				r := register(fields)
				seesHidden(t, r)
				if strings.Contains(r.Raw, visibleValue) || strings.Contains(r.Raw, adaID) {
					t.Errorf("the placeholder shows ada: %s", r.Raw)
				}
				if !strings.Contains(r.Raw, want) {
					t.Errorf("no %s in the placeholder: %s", want, r.Raw)
				}
			}
			if r := h.do("GET", "/api/v1/tenants/"+tenantID+"/users/"+adaID, adminKey, nil); !strings.Contains(r.Raw, visibleValue) {
				t.Errorf("ada's values changed: %s", r.Raw)
			}
		})
	}
}

var (
	specNameRe = regexp.MustCompile(`^    (\w+):$`)
	specRefRe  = regexp.MustCompile(`#/components/((?:schemas|responses)/\w+)`)
)

// operationsAnswering returns the operations of openapi.yaml, by operationId,
// one of whose answers has one of the schemas in it, directly or through others,
// or an access_token written out in its own description.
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
		if strings.HasPrefix(strings.TrimSpace(line), "access_token:") {
			out = append(out, op)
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
