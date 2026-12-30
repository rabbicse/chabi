package graphqlapi_test

import (
	"bytes"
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

	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/pake/paketest"
	"github.com/rabbicse/chabi/src/internal/service"
	graphqlapi "github.com/rabbicse/chabi/src/transport/graphql"
)

// The two fields of these tests, and their values. Users fill in the visible one
// themselves; only administrators can set the hidden one.
const (
	hiddenName, hiddenValue   = "hidden_canary_name", "HIDDEN-CANARY"
	visibleName, visibleValue = "visible_canary_name", "VISIBLE-CANARY"
	exitUser                  = "fay@example.com"

	hiddenPair, visiblePair = `"` + hiddenName + `":"` + hiddenValue + `"`, `"` + visibleName + `":"` + visibleValue + `"`
)

var (
	ownValues = M{visibleName: visibleValue}
	allValues = M{visibleName: visibleValue, hiddenName: hiddenValue}
)

// exitEnv is a server with every way to sign in, and a tenant with the two
// fields and a user, with both values, who signed up with a password. The
// tokens of the application they use list the visible field.
type exitEnv struct {
	*socialHarness
	hiddenID, appID         string
	userID, access, refresh string
	toUsers                 []result // every answer but those to the root key
}

func newExitEnv(t *testing.T) *exitEnv {
	t.Helper()
	e := &exitEnv{socialHarness: newSocialHarness(t, true, func(s *setup) {
		social := s.Service
		s.Service = func(o *service.Options) {
			social(o)
			o.MFAKey, o.MaxFailedLogins = strings.Repeat("m", 32), 5
			o.WebAuthn, o.Passkeys = fidotest.Verifier{}, true
			o.OPAQUE, o.OPAQUEKey = paketest.Server{}, bytes.Repeat([]byte{7}, 32)
		}
	})}
	e.onAnswer = func(auth string, r result) {
		if auth != adminKey {
			e.toUsers = append(e.toUsers, r)
		}
	}
	e.hiddenID = e.userField(e.tenantID, hiddenName, "string", "admin", false)
	e.userField(e.tenantID, visibleName, "string", "user", true)
	e.setRP(e.tenantID, "web")
	for _, a := range e.ok(e.admin(`query($t: ID!) { applications(tenantId: $t) { items { id clientId } } }`, M{})).at("applications.items").([]any) {
		if a := a.(M); a["clientId"] == e.clientID() {
			e.appID = a["id"].(string)
		}
	}
	e.listFields(visibleName)
	e.userID, e.access, e.refresh = e.user(e.client, exitUser)
	e.fill(e.userID)
	// The first token is from before the values.
	login := e.ok(e.signIn(` { tokens { accessToken refreshToken } }`))
	e.access, e.refresh = login.str("login.tokens.accessToken"), login.str("login.tokens.refreshToken")
	return e
}

// listFields sets the fields that the application's tokens and userinfo have.
func (e *exitEnv) listFields(names ...string) {
	e.t.Helper()
	e.ok(e.admin(`mutation($t: ID!, $id: ID!, $f: [String!]) { updateApplication(tenantId: $t, id: $id, input: {tokenFields: $f}) { id } }`,
		M{"id": e.appID, "f": append([]string{}, names...)}))
}

// fill gives a user both values, as an administrator does.
func (e *exitEnv) fill(userID string) {
	e.t.Helper()
	e.ok(e.admin(`mutation($t: ID!, $u: ID!, $f: UserFields) { updateUser(tenantId: $t, id: $u, fields: $f) { id } }`, M{"u": userID, "f": allValues}))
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
	return e.admin(`mutation($t: ID!, $f: UserFields) {
		createUser(tenantId: $t, email: "new@example.com", password: "`+password+`", fields: $f, idempotencyKey: "k")`+selection+` }`, M{"f": allValues})
}

// opaqueSignUp signs new@example.com up with OPAQUE and a value of their own.
func (e *exitEnv) opaqueSignUp(selection string) result {
	o := e.opaque()
	id, record := o.registered("startOpaqueRegister", e.gql(e.client, `mutation($r: String!, $f: UserFields) {
		startOpaqueRegister(email: "new@example.com", registrationRequest: $r, fields: $f) { registrationId registrationResponse expiresIn } }`,
		M{"r": pake.EncodeText(paketest.RegistrationRequest()), "f": ownValues}))
	return e.gql(e.client, `mutation($id: String!, $r: String!) { finishOpaqueRegister(registrationId: $id, record: $r)`+selection+` }`, M{"id": id, "r": record})
}

// invited invites new@example.com with both values and returns the token.
func (e *exitEnv) invited() string {
	e.t.Helper()
	_, token := e.invite(e.tenantID, "new@example.com", M{"f": allValues})
	return token
}

func (e *exitEnv) token(selection string, input M) result {
	return e.gql(e.client, `mutation($in: TokenInput!) { token(input: $in)`+selection+` }`, M{"in": input})
}

// shown says where an answer has the visible value.
type shown int

const (
	inTheAnswer shown = iota
	inTheToken        // and nowhere else
	nowhere
)

// userExit is one use of a root field whose answer describes a user, itself or
// in a token. selection is every field that the answer has.
type userExit struct {
	field, how string
	visible    shown
	call       func(e *exitEnv, selection string) result
}

var userExits = []userExit{
	{field: "register", call: func(e *exitEnv, s string) result {
		return e.gql(e.client, `mutation($f: UserFields) { register(email: "new@example.com", password: "`+password+`", fields: $f)`+s+` }`, M{"f": ownValues})
	}},
	{field: "login", call: func(e *exitEnv, s string) result {
		e.fails(e.gql(e.client, loginMutation, M{"email": exitUser, "password": "wrong"}), "invalid_credentials")
		return e.signIn(s)
	}},
	{field: "loginMfa", how: "a code", call: func(e *exitEnv, s string) result {
		secret, _ := e.enrol(e.access)
		token := e.challenge(e.signIn(s))
		e.fails(e.secondStep(s, M{"t": token, "c": e.wrongCode(secret)}), "invalid_mfa_code")
		return e.secondStep(s, M{"t": token, "c": totp(e.harness, secret)})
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
	{field: "finishOpaqueRegister", call: func(e *exitEnv, s string) result { return e.opaqueSignUp(s) }},
	{field: "finishOpaqueLogin", call: func(e *exitEnv, s string) result {
		e.fill(e.ok(e.opaqueSignUp(` { id }`)).str("finishOpaqueRegister.id"))
		id, ke3 := e.opaque().start(e.client, "new@example.com")
		return e.gql(e.client, `mutation($id: String!, $k: String!) { finishOpaqueLogin(loginId: $id, ke3: $k)`+s+` }`, M{"id": id, "k": ke3})
	}},
	// A new user from a provider has no values.
	{field: "finishExternalLogin", how: "signing up", visible: nowhere, call: func(e *exitEnv, s string) result {
		e.configure("google", true)
		return e.social(s)
	}},
	{field: "finishExternalLogin", how: "signing in", call: func(e *exitEnv, s string) result {
		e.configure("google", true)
		e.fill(e.ok(e.social(s)).str("finishExternalLogin.user.id"))
		return e.social(s)
	}},
	{field: "acceptInvitation", call: func(e *exitEnv, s string) result {
		token := e.invited()
		e.fails(e.gql(e.client, `mutation($t: String!, $f: UserFields) { acceptInvitation(token: $t, password: "`+password+`", fields: $f)`+s+` }`,
			M{"t": token, "f": M{visibleName: 5}}), "validation_failed")
		e.ok(e.gql(e.client, inspectInvitation, M{"token": token}))
		return e.gql(e.client, `mutation($t: String!) { acceptInvitation(token: $t, password: "`+password+`")`+s+` }`, M{"t": token})
	}},
	{field: "finishOpaqueInvitation", call: func(e *exitEnv, s string) result {
		token, o := e.invited(), e.opaque()
		id, record := o.registered("startOpaqueInvitation", o.startInvitation(e.client, token, nil))
		return e.gql(e.client, `mutation($t: String!, $id: String!, $r: String!) { finishOpaqueInvitation(token: $t, registrationId: $id, record: $r)`+s+` }`,
			M{"t": token, "id": id, "r": record})
	}},
	{field: "me", call: func(e *exitEnv, s string) result { return e.gql(e.access, `{ me`+s+` }`, nil) }},
	{field: "updateMe", call: func(e *exitEnv, s string) result {
		e.fails(e.gql(e.access, `mutation($f: UserFields) { updateMe(fields: $f)`+s+` }`, M{"f": M{visibleName: 5}}), "validation_failed")
		return e.gql(e.access, `mutation { updateMe(name: "Fay")`+s+` }`, nil)
	}},
	{field: "userinfo", call: func(e *exitEnv, s string) result { return e.gql(e.access, `{ userinfo`+s+` }`, nil) }},
	{field: "userinfo", how: "of an application that lists nothing", visible: nowhere, call: func(e *exitEnv, s string) result {
		e.listFields()
		return e.gql(e.access, `{ userinfo`+s+` }`, nil)
	}},
	{field: "introspectToken", visible: nowhere, call: func(e *exitEnv, s string) result {
		r := e.gql(e.client, `query($a: String!) { introspectToken(token: $a)`+s+` }`, M{"a": e.access})
		if r.at("introspectToken.active") != true {
			e.t.Fatalf("not an active token: %s", r.Raw)
		}
		return r
	}},
	{field: "refresh", visible: inTheToken, call: func(e *exitEnv, s string) result {
		return e.gql(e.client, `mutation($rt: String!) { refresh(refreshToken: $rt)`+s+` }`, M{"rt": e.refresh})
	}},
	{field: "token", how: "for a refresh token", visible: inTheToken, call: func(e *exitEnv, s string) result {
		return e.token(s, M{"grantType": "REFRESH_TOKEN", "refreshToken": e.refresh})
	}},
	{field: "token", how: "for a code", visible: inTheToken, call: func(e *exitEnv, s string) result {
		in := authorizeInput(e.clientID())
		in["email"], in["scope"] = exitUser, "openid profile"
		code := e.ok(e.gql(e.client, authorizeMutation, M{"in": in})).str("authorize.code")
		r := e.token(s, M{"grantType": "AUTHORIZATION_CODE", "code": code, "redirectUri": redirectURI, "codeVerifier": verifier})
		if id, _ := json.Marshal(jwtClaims(e.t, e.ok(r).str("token.idToken"))); strings.Contains(string(id), visibleValue) {
			e.t.Errorf("the ID token has a value: %s", id)
		}
		return r
	}},
	{field: "token", how: "for an application itself", visible: nowhere, call: func(e *exitEnv, s string) result {
		return e.token(s, M{"grantType": "CLIENT_CREDENTIALS"})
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
	{field: "createInvitation", call: func(e *exitEnv, s string) result {
		return e.admin(`mutation($t: ID!, $f: UserFields) { createInvitation(tenantId: $t, email: "new@example.com", fields: $f)`+s+` }`, M{"f": allValues})
	}},
	{field: "resendInvitation", call: func(e *exitEnv, s string) result {
		id, _ := e.invite(e.tenantID, "new@example.com", M{"f": allValues})
		return e.admin(`mutation($t: ID!, $i: ID!) { resendInvitation(tenantId: $t, id: $i)`+s+` }`, M{"i": id})
	}},
	{field: "invitation", call: func(e *exitEnv, s string) result {
		id, _ := e.invite(e.tenantID, "new@example.com", M{"f": allValues})
		return e.admin(`query($t: ID!, $i: ID!) { invitation(tenantId: $t, id: $i)`+s+` }`, M{"i": id})
	}},
	{field: "invitations", call: func(e *exitEnv, s string) result {
		e.invited()
		return e.admin(`query($t: ID!) { invitations(tenantId: $t)`+s+` }`, M{})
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
// and asks for all that the answer has. No answer that a user gets on the way,
// a refusal neither, has the hidden value or its field's name or ID, in the
// body, a header or a token; an administrator gets both values. A root field
// that is not in userExits fails the test.
func TestGraphQLNoUserSeesAHiddenField(t *testing.T) {
	types := graphql.MustParseSchema(graphqlapi.Schema, nil, graphql.UseStringDescriptions()).AST().Types
	object := func(of ast.Type) *ast.ObjectTypeDefinition {
		o, _ := types[strings.Trim(of.String(), "[]!")].(*ast.ObjectTypeDefinition)
		return o
	}
	// describesUser goes by what an answer holds, not by the names of types:
	// values of user fields, a user's access token, or whom a token is about.
	var describesUser func(f *ast.FieldDefinition) bool
	describesUser = func(f *ast.FieldDefinition) bool {
		if strings.Trim(f.Type.String(), "[]!") == "UserFields" || slices.Contains([]string{"accessToken", "sub", "subject"}, f.Name) {
			return true
		}
		o := object(f.Type)
		return o != nil && slices.ContainsFunc(o.Fields, describesUser)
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
			if describesUser(f) {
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
			if has := strings.Contains(r.Raw, visiblePair); has != (x.visible == inTheAnswer) {
				t.Errorf("the visible value is in the answer: %v: %s", has, r.Raw)
			}
			// Where the answer has the value, a token can have it or not: that
			// depends on the application.
			if has := strings.Contains(decodedTokens(t, r), visiblePair); has != (x.visible == inTheToken) && x.visible != inTheAnswer {
				t.Errorf("the visible value is in a token: %v: %s", has, decodedTokens(t, r))
			}
			// The fields that name a tenant are the administrators'.
			if roots[x.field].Arguments.Get("tenantId") != nil && !strings.Contains(r.Raw, hiddenPair) {
				t.Errorf("the administrator does not see the hidden value: %s", r.Raw)
			}
			if len(e.toUsers) == 0 {
				t.Error("no answer to a user was recorded")
			}
			for _, r := range e.toUsers {
				answer := fmt.Sprint(r.Raw, r.Header, decodedTokens(t, r))
				for _, s := range []string{hiddenValue, hiddenName, e.hiddenID} {
					if strings.Contains(answer, s) {
						t.Errorf("a user sees %s: %s", s, answer)
					}
				}
			}
			for _, s := range []string{hiddenValue, visibleValue} {
				if strings.Contains(e.logs.String(), s) {
					t.Errorf("the log has %s", s)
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
	if len(found) == 0 && strings.Contains(r.Raw, `"accessToken":"`) {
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

// Where the answer hides that an address is taken, it has the values that were
// sent, as for a new address, and nothing of the account that has it.
func TestGraphQLTakenAddressShowsNoValues(t *testing.T) {
	h := newHarness(t, func(s *setup) {
		s.Service = func(o *service.Options) { o.RequireEmailVerification = true }
	})
	tid, client := h.tenant("acme")
	hiddenID := h.userField(tid, hiddenName, "string", "admin", false)
	h.userField(tid, visibleName, "string", "user", true)
	register := func(value string) result {
		t.Helper()
		return h.ok(h.gql(client, `mutation($f: UserFields) { register(email: "`+exitUser+`", password: "`+password+`", fields: $f) { id email fields } }`,
			M{"f": M{visibleName: value}}))
	}
	first := register(visibleValue)
	if !strings.Contains(first.Raw, visiblePair) {
		t.Fatalf("the account has no value: %s", first.Raw)
	}
	h.ok(h.gql(adminKey, `mutation($t: ID!, $u: ID!, $f: UserFields) { updateUser(tenantId: $t, id: $u, fields: $f) { id } }`,
		M{"t": tid, "u": first.str("register.id"), "f": allValues}))
	again := register("other")
	if got, _ := again.at("register.fields").(M); len(got) != 1 || got[visibleName] != "other" {
		t.Errorf("the answer for a taken address differs from that for a new one: %s", again.Raw)
	}
	for _, s := range []string{hiddenValue, hiddenName, hiddenID, visibleValue} {
		if strings.Contains(again.Raw, s) {
			t.Errorf("the answer for a taken address has %s: %s", s, again.Raw)
		}
	}
}
