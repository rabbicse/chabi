package graphqlapi_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	graphql "github.com/graph-gophers/graphql-go"
	"github.com/graph-gophers/graphql-go/ast"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
	"github.com/rabbicse/chabi/src/internal/pake/paketest"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	graphqlapi "github.com/rabbicse/chabi/src/transport/graphql"
)

// The two fields of every user in these tests, and their values.
const (
	hiddenName, hiddenValue   = "hidden_canary_name", "HIDDEN-CANARY"
	visibleName, visibleValue = "visible_canary_name", "VISIBLE-CANARY"
	exitUser                  = "fay@example.com"
)

// filledStore gives every user it creates a value for each of the two fields,
// so that the answer that creates a user has values too.
type filledStore struct{ store.Store }

func (s *filledStore) CreateUser(ctx context.Context, u *domain.User) error {
	declared, err := s.ListUserFields(ctx, u.TenantID)
	if err != nil {
		return err
	}
	u.Fields = map[string]json.RawMessage{}
	for _, f := range declared {
		u.Fields[f.ID] = json.RawMessage(map[string]string{hiddenName: `"` + hiddenValue + `"`, visibleName: `"` + visibleValue + `"`}[f.Name])
	}
	return s.Store.CreateUser(ctx, u)
}

// exitEnv is a server with every way to sign in, and a tenant with the two
// fields and a user who signed up with a password.
type exitEnv struct {
	*socialHarness
	hiddenID       string
	userID, access string
}

func newExitEnv(t *testing.T) *exitEnv {
	t.Helper()
	e := &exitEnv{socialHarness: newSocialHarness(t, true, func(s *setup) {
		social := s.Service
		s.Store = &filledStore{memory.New()}
		s.Service = func(o *service.Options) {
			social(o)
			o.MFAKey, o.MaxFailedLogins = strings.Repeat("m", 32), 5
			o.WebAuthn, o.Passkeys = fidotest.Verifier{}, true
			o.OPAQUE, o.OPAQUEKey = paketest.Server{}, bytes.Repeat([]byte{7}, 32)
		}
	})}
	e.hiddenID = e.userField(e.tenantID, hiddenName, "string", "admin", false)
	e.userField(e.tenantID, visibleName, "string", "admin", true)
	e.setRP(e.tenantID, "web")
	e.userID, e.access, _ = e.user(e.client, exitUser)
	return e
}

func (e *exitEnv) opaque() *opaqueEnv {
	return &opaqueEnv{harness: e.harness, tenant: e.tenantID, client: e.client, seen: map[string][]string{}}
}

func (e *exitEnv) admin(query string, vars M) result {
	vars["t"] = e.tenantID
	return e.gql(adminKey, query, vars)
}

func (e *exitEnv) signIn(selection string) result {
	return e.gql(e.client, `mutation($e: String!, $p: String!) { login(email: $e, password: $p)`+selection+` }`, M{"e": exitUser, "p": password})
}

func (e *exitEnv) secondStep(selection string, vars M) result {
	return e.gql(e.client, `mutation($t: String, $e: String, $c: String, $id: String, $cred: String) {
		loginMfa(mfaToken: $t, enrollmentToken: $e, mfaCode: $c, webauthnChallengeId: $id, webauthnCredential: $cred)`+selection+` }`, vars)
}

func (e *exitEnv) social(selection string) result {
	st := e.startSignIn("google")
	return e.gql(e.client, `mutation($st: String!, $code: String!, $c: String!) {
		finishExternalLogin(provider: "google", state: $st, code: $code, clientId: $c)`+selection+` }`,
		M{"st": st.state, "code": e.consent(st, googleGrace), "c": e.clientID()})
}

func (e *exitEnv) newUser(selection string) result {
	return e.admin(`mutation($t: ID!) { createUser(tenantId: $t, email: "new@example.com", password: "`+password+`", idempotencyKey: "k")`+selection+` }`, M{})
}

// userExit is one use of a root field whose answer describes a user. selection
// is every field that the answer has.
type userExit struct {
	field, how string
	// noValues marks an answer that has no values, also none that the user may see.
	noValues bool
	call     func(e *exitEnv, selection string) result
}

var userExits = []userExit{
	{field: "register", call: func(e *exitEnv, s string) result {
		return e.gql(e.client, `mutation { register(email: "new@example.com", password: "`+password+`")`+s+` }`, nil)
	}},
	{field: "login", call: func(e *exitEnv, s string) result { return e.signIn(s) }},
	{field: "loginMfa", how: "a code", call: func(e *exitEnv, s string) result {
		secret, _ := e.enrol(e.access)
		return e.secondStep(s, M{"t": e.challenge(e.signIn(s)), "c": totp(e.harness, secret)})
	}},
	{field: "loginMfa", how: "a recovery code", call: func(e *exitEnv, s string) result {
		_, recovery := e.enrol(e.access)
		return e.secondStep(s, M{"t": e.challenge(e.signIn(s)), "c": recovery[0]})
	}},
	{field: "loginMfa", how: "a security key", call: func(e *exitEnv, s string) result {
		secret, _ := e.enrol(e.access)
		e.addKey(e.access, secret, "Key", "key-1")
		token := e.challenge(e.signIn(s))
		id, options := e.startLogin(e.client, M{"t": token})
		return e.secondStep(s, M{"t": token, "id": id, "cred": assertion(options, rpOrigin, "key-1", 1)})
	}},
	{field: "loginMfa", how: "enrolment", call: func(e *exitEnv, s string) result {
		e.ok(e.gql(adminKey, updatePolicyMutation, M{"t": e.tenantID, "in": M{"mfaRequired": "all"}}))
		token := e.fails(e.signIn(s), "mfa_enrollment_required").Errors[0].Extensions.Details["enrollment_token"]
		secret := e.enrollmentSecret(e.ok(e.gql(e.client, enrollMutation, M{"e": token})))
		return e.secondStep(s, M{"e": token, "c": totp(e.harness, secret)})
	}},
	{field: "finishPasskeyLogin", call: func(e *exitEnv, s string) result {
		p := &passkeyEnv{harness: e.harness, tenant: e.tenantID, client: e.client, spa: e.publicApp(e.tenantID), userID: e.userID, access: e.access}
		key, _ := p.add("Laptop", "pk-1")
		id, options := p.start()
		return e.gql("", `mutation($c: String, $id: String!, $cred: String!) { finishPasskeyLogin(clientId: $c, challengeId: $id, credential: $cred)`+s+` }`,
			M{"c": p.spa, "id": id, "cred": passkeyAssertion(key, options, rpOrigin)}, "Origin", rpOrigin)
	}},
	{field: "finishOpaqueRegister", call: func(e *exitEnv, s string) result {
		id, record := e.opaque().registration("new@example.com")
		return e.gql(e.client, `mutation($id: String!, $r: String!) { finishOpaqueRegister(registrationId: $id, record: $r)`+s+` }`, M{"id": id, "r": record})
	}},
	{field: "finishOpaqueLogin", call: func(e *exitEnv, s string) result {
		o := e.opaque()
		o.signUp("new@example.com")
		id, ke3 := o.start(e.client, "new@example.com")
		return e.gql(e.client, `mutation($id: String!, $k: String!) { finishOpaqueLogin(loginId: $id, ke3: $k)`+s+` }`, M{"id": id, "k": ke3})
	}},
	{field: "finishExternalLogin", how: "signing up", call: func(e *exitEnv, s string) result {
		e.configure("google", true)
		return e.social(s)
	}},
	{field: "finishExternalLogin", how: "signing in", call: func(e *exitEnv, s string) result {
		e.configure("google", true)
		e.ok(e.social(s))
		return e.social(s)
	}},
	{field: "me", call: func(e *exitEnv, s string) result { return e.gql(e.access, `{ me`+s+` }`, nil) }},
	{field: "updateMe", call: func(e *exitEnv, s string) result {
		return e.gql(e.access, `mutation { updateMe(name: "Fay")`+s+` }`, nil)
	}},
	{field: "userinfo", noValues: true, call: func(e *exitEnv, s string) result { return e.gql(e.access, `{ userinfo`+s+` }`, nil) }},
	{field: "introspectToken", noValues: true, call: func(e *exitEnv, s string) result {
		return e.gql(e.client, `query($a: String!) { introspectToken(token: $a)`+s+` }`, M{"a": e.access})
	}},

	{field: "createUser", call: func(e *exitEnv, s string) result { return e.newUser(s) }},
	{field: "createUser", how: "a replay", call: func(e *exitEnv, s string) result {
		e.ok(e.newUser(s))
		return e.newUser(s)
	}},
	{field: "user", call: func(e *exitEnv, s string) result {
		return e.admin(`query($t: ID!, $u: ID!) { user(tenantId: $t, id: $u)`+s+` }`, M{"u": e.userID})
	}},
	{field: "users", call: func(e *exitEnv, s string) result {
		return e.admin(`query($t: ID!) { users(tenantId: $t)`+s+` }`, M{})
	}},
	{field: "groupMembers", call: func(e *exitEnv, s string) result {
		g := e.group(e.tenantID, "staff")
		e.ok(e.admin(addGroupMember, M{"g": g, "u": e.userID}))
		return e.admin(`query($t: ID!, $g: ID!) { groupMembers(tenantId: $t, groupId: $g)`+s+` }`, M{"g": g})
	}},
	{field: "updateUser", call: func(e *exitEnv, s string) result {
		return e.admin(`mutation($t: ID!, $u: ID!) { updateUser(tenantId: $t, id: $u, name: "Fay")`+s+` }`, M{"u": e.userID})
	}},
	{field: "unlockUser", call: func(e *exitEnv, s string) result {
		return e.admin(`mutation($t: ID!, $u: ID!) { unlockUser(tenantId: $t, id: $u)`+s+` }`, M{"u": e.userID})
	}},
}

// TestGraphQLNoUserSeesAHiddenField uses every root field whose answer
// describes a user, for a user with a value in a hidden and in a visible field,
// and asks for all that the answer has. The user never gets the hidden value or
// its field's name or ID, in the body, a header or a token; an administrator
// gets both values. A root field that is not in userExits fails the test.
func TestGraphQLNoUserSeesAHiddenField(t *testing.T) {
	types := graphql.MustParseSchema(graphqlapi.Schema, nil, graphql.UseStringDescriptions()).AST().Types
	object := func(of ast.Type) *ast.ObjectTypeDefinition {
		o, _ := types[strings.Trim(of.String(), "[]!")].(*ast.ObjectTypeDefinition)
		return o
	}
	// describesUser: the type is, or reaches, one that describes a user.
	var describesUser func(o *ast.ObjectTypeDefinition) bool
	describesUser = func(o *ast.ObjectTypeDefinition) bool {
		return o != nil && (slices.Contains([]string{"User", "Profile", "UserInfo", "TokenIntrospection"}, o.Name) ||
			slices.ContainsFunc(o.Fields, func(f *ast.FieldDefinition) bool { return describesUser(object(f.Type)) }))
	}
	var selection func(o *ast.ObjectTypeDefinition) string
	selection = func(o *ast.ObjectTypeDefinition) string {
		if o == nil {
			return ""
		}
		s := " {"
		for _, f := range o.Fields {
			s += " " + f.Name + selection(object(f.Type))
		}
		return s + " }"
	}

	roots := map[string]*ast.FieldDefinition{}
	for _, root := range []string{"Query", "Mutation"} {
		for _, f := range types[root].(*ast.ObjectTypeDefinition).Fields {
			if describesUser(object(f.Type)) {
				roots[f.Name] = f
			}
		}
	}
	listed := map[string]bool{}
	for _, x := range userExits {
		listed[x.field] = true
		if roots[x.field] == nil {
			t.Errorf("%s is in userExits, but its answer describes no user", x.field)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(roots)) {
		if !listed[name] {
			t.Errorf("the answer of %s describes a user, and userExits has no use of it", name)
		}
	}
	if t.Failed() {
		return
	}

	for _, x := range userExits {
		t.Run(strings.TrimSpace(x.field+" "+x.how), func(t *testing.T) {
			e := newExitEnv(t)
			r := e.ok(x.call(e, selection(object(roots[x.field].Type))))
			if r.at(x.field) == nil {
				t.Fatalf("no answer: %s", r.Raw)
			}
			answer := fmt.Sprint(r.Raw, r.Header, decodedTokens(t, r))
			hidden, visible := `"`+hiddenName+`":"`+hiddenValue+`"`, `"`+visibleName+`":"`+visibleValue+`"`
			if has := strings.Contains(answer, visible); has == x.noValues {
				t.Errorf("the visible value is there: %v, want %v: %s", has, !x.noValues, r.Raw)
			}
			// The fields that name a tenant are the administrators'.
			if roots[x.field].Arguments.Get("tenantId") != nil {
				if !strings.Contains(answer, hidden) {
					t.Errorf("the administrator does not see the hidden value: %s", r.Raw)
				}
				return
			}
			for _, s := range []string{hiddenValue, hiddenName, e.hiddenID} {
				if strings.Contains(answer, s) {
					t.Errorf("the user sees %s: %s", s, r.Raw)
				}
			}
		})
	}
}

var jwtForm = regexp.MustCompile(`eyJ[\w-]+\.[\w-]+\.[\w-]+`)

// decodedTokens is the header and the payload of every JWT in the answer. An
// answer with an access token has at least one.
func decodedTokens(t *testing.T, r result) string {
	t.Helper()
	found := jwtForm.FindAllString(r.Raw, -1)
	if len(found) == 0 && strings.Contains(r.Raw, `"accessToken"`) {
		t.Fatalf("no token to decode: %s", r.Raw)
	}
	var out strings.Builder
	for _, token := range found {
		for _, part := range strings.Split(token, ".")[:2] {
			b, err := base64.RawURLEncoding.DecodeString(part)
			if err != nil || !json.Valid(b) {
				t.Fatalf("not a JWT: %v", err)
			}
			out.Write(b)
		}
	}
	return out.String()
}

// Where the answer hides that an address is taken, it shows nothing of the
// account that has it.
func TestGraphQLTakenAddressShowsNoValues(t *testing.T) {
	h := newHarness(t, func(s *setup) {
		s.Store = &filledStore{memory.New()}
		s.Service = func(o *service.Options) { o.RequireEmailVerification = true }
	})
	tid, client := h.tenant("acme")
	hiddenID := h.userField(tid, hiddenName, "string", "admin", false)
	h.userField(tid, visibleName, "string", "admin", true)
	register := func() result {
		t.Helper()
		return h.ok(h.gql(client, `mutation { register(email: "`+exitUser+`", password: "`+password+`") { id email fields } }`, nil))
	}
	if first := register(); !strings.Contains(first.Raw, visibleValue) {
		t.Fatalf("the account has no value: %s", first.Raw)
	}
	again := register()
	for _, s := range []string{hiddenValue, hiddenName, hiddenID, visibleValue} {
		if strings.Contains(again.Raw, s) {
			t.Errorf("the answer for a taken address has %s: %s", s, again.Raw)
		}
	}
}
