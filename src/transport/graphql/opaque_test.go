package graphqlapi_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"maps"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/pake/paketest"
	"github.com/rabbicse/chabi/src/internal/service"
)

// The variables of these documents have the names of the fields' arguments.
const (
	startOpaqueLoginMutation = `mutation($email: String!, $ke1: String!, $clientId: String, $clientSecret: String) {
		startOpaqueLogin(email: $email, ke1: $ke1, clientId: $clientId, clientSecret: $clientSecret) { loginId ke2 expiresIn }
	}`
	finishOpaqueLoginMutation = `mutation($loginId: String!, $ke3: String!, $clientId: String, $clientSecret: String, $deviceToken: String) {
		finishOpaqueLogin(loginId: $loginId, ke3: $ke3, clientId: $clientId, clientSecret: $clientSecret, deviceToken: $deviceToken) {
			tokens { accessToken refreshToken } user { id email } device { id token }
		}
	}`
	startOpaqueRegisterMutation = `mutation($email: String!, $name: String, $registrationRequest: String!, $clientId: String, $clientSecret: String) {
		startOpaqueRegister(email: $email, name: $name, registrationRequest: $registrationRequest, clientId: $clientId, clientSecret: $clientSecret) {
			registrationId registrationResponse expiresIn
		}
	}`
	finishOpaqueRegisterMutation = `mutation($registrationId: String!, $record: String!, $clientId: String, $clientSecret: String) {
		finishOpaqueRegister(registrationId: $registrationId, record: $record, clientId: $clientId, clientSecret: $clientSecret) {
			id tenantId email name status emailVerified lockedUntil lastLoginAt createdAt updatedAt etag
		}
	}`
)

// opaqueOrigin is the one origin of publicApp's application.
const opaqueOrigin = "https://app.example.com"

// withOPAQUE turns OPAQUE on, with a stand-in for the protocol, or leaves it
// off. MaxFailedLogins stays the 3 of testutil.
func withOPAQUE(on bool) func(*setup) {
	return func(s *setup) {
		s.Service = func(o *service.Options) {
			o.MFAKey = strings.Repeat("m", 32)
			if on {
				o.OPAQUE, o.OPAQUEKey = paketest.Server{}, bytes.Repeat([]byte{7}, 32)
			}
		}
	}
}

// opaqueEnv is a tenant with a confidential application.
type opaqueEnv struct {
	*harness
	tenant, client string
}

func newOpaqueEnv(t *testing.T, on bool, mod func(*setup)) *opaqueEnv {
	t.Helper()
	h := newHarness(t, func(s *setup) {
		withOPAQUE(on)(s)
		if mod != nil {
			mod(s)
		}
	})
	e := &opaqueEnv{harness: h}
	e.tenant, e.client = h.tenant("acme")
	return e
}

// decoded is the bytes of a binary value of an answer, which is never padded.
func (e *opaqueEnv) decoded(text string) []byte {
	e.t.Helper()
	b, ok := pake.DecodeText(text)
	if !ok || strings.Contains(text, "=") {
		e.t.Fatalf("%q is not base64url without padding", text)
	}
	return b
}

// registration starts a sign-up and returns the registration ID and the
// record the client would upload.
func (e *opaqueEnv) registration(email string) (id, record string) {
	e.t.Helper()
	r := e.ok(e.gql(e.client, startOpaqueRegisterMutation,
		M{"email": email, "name": "Ada", "registrationRequest": pake.EncodeText(paketest.RegistrationRequest())}))
	upload, ok := paketest.Upload(e.decoded(r.str("startOpaqueRegister.registrationResponse")))
	id = r.str("startOpaqueRegister.registrationId")
	if !ok || id == "" || r.num("startOpaqueRegister.expiresIn") != 300 {
		e.t.Fatalf("not a registration: %s", r.Raw)
	}
	return id, pake.EncodeText(upload)
}

// signUp registers email with OPAQUE and returns the user's ID.
func (e *opaqueEnv) signUp(email string) string {
	e.t.Helper()
	id, record := e.registration(email)
	r := e.ok(e.gql(e.client, finishOpaqueRegisterMutation, M{"registrationId": id, "record": record}))
	if strings.Contains(r.Raw, "opaque") || strings.Contains(r.Raw, "stored:") {
		e.t.Fatalf("the new user shows credential material: %s", r.Raw)
	}
	if r.str("finishOpaqueRegister.email") != email || r.str("finishOpaqueRegister.name") != "Ada" {
		e.t.Fatalf("not the user who signed up: %s", r.Raw)
	}
	return r.str("finishOpaqueRegister.id")
}

// start sends the first sign-in request and returns the login ID and the
// proof the client works out from ke2.
func (e *opaqueEnv) start(auth, email string) (loginID, ke3 string) {
	e.t.Helper()
	r := e.ok(e.gql(auth, startOpaqueLoginMutation, M{"email": email, "ke1": pake.EncodeText(paketest.KE1())}))
	proof, ok := paketest.KE3(e.decoded(r.str("startOpaqueLogin.ke2")), paketest.KE1())
	loginID = r.str("startOpaqueLogin.loginId")
	if !ok || loginID == "" || r.num("startOpaqueLogin.expiresIn") != 120 {
		e.t.Fatalf("not a started sign-in: %s", r.Raw)
	}
	return loginID, pake.EncodeText(proof)
}

func (e *opaqueEnv) finish(auth, loginID, ke3 string) result {
	e.t.Helper()
	return e.gql(auth, finishOpaqueLoginMutation, M{"loginId": loginID, "ke3": ke3})
}

// signIn signs email in with OPAQUE and returns the access token.
func (e *opaqueEnv) signIn(email string) string {
	e.t.Helper()
	loginID, ke3 := e.start(e.client, email)
	r := e.ok(e.finish(e.client, loginID, ke3))
	if r.str("finishOpaqueLogin.user.email") != email || r.str("finishOpaqueLogin.tokens.refreshToken") == "" {
		e.t.Fatalf("sign in: %s", r.Raw)
	}
	return r.str("finishOpaqueLogin.tokens.accessToken")
}

// opaqueField is a well-formed use of one OPAQUE field, and the name of its
// binary argument.
type opaqueField struct {
	name, doc string
	vars      M
	binary    string
}

// with is the field's variables with others added or replaced.
func (f opaqueField) with(extra M) M {
	v := maps.Clone(f.vars)
	maps.Copy(v, extra)
	return v
}

// opaqueClientFields are the fields that take application credentials.
func opaqueClientFields() []opaqueField {
	record := pake.EncodeText([]byte("rec:\xfb\xff"))
	return []opaqueField{
		{"startOpaqueLogin", startOpaqueLoginMutation,
			M{"email": "ada@example.com", "ke1": pake.EncodeText(paketest.KE1())}, "ke1"},
		{"finishOpaqueLogin", finishOpaqueLoginMutation,
			M{"loginId": "chl_x", "ke3": pake.EncodeText(bytes.Repeat([]byte{0xfb}, sha256.Size))}, "ke3"},
		{"startOpaqueRegister", startOpaqueRegisterMutation,
			M{"email": "new@example.com", "registrationRequest": pake.EncodeText(paketest.RegistrationRequest())}, "registrationRequest"},
		{"finishOpaqueRegister", finishOpaqueRegisterMutation,
			M{"registrationId": "x", "record": record}, "record"},
	}
}

// Sign-up, sign-in and the answers to a sign-in that cannot finish.
func TestOPAQUEGraphQLSignUpAndSignIn(t *testing.T) {
	e := newOpaqueEnv(t, true, nil)
	id := e.signUp("ada@example.com")
	access := e.signIn("ada@example.com")
	if me := e.ok(e.gql(access, `{ me { user { id } } }`, nil)); me.str("me.user.id") != id {
		t.Fatalf("the token is not the new user's: %s", me.Raw)
	}
	// The password sign-in has nothing to check for this user.
	e.fails(e.gql(e.client, loginMutation, M{"email": "ada@example.com", "password": password}), "invalid_credentials")

	// A sign-in finishes once.
	loginID, ke3 := e.start(e.client, "ada@example.com")
	first := e.ok(e.finish(e.client, loginID, ke3))
	e.fails(e.finish(e.client, loginID, ke3), "invalid_credentials")
	// The device token goes through, as at login.
	loginID, ke3 = e.start(e.client, "ada@example.com")
	again := e.ok(e.gql(e.client, finishOpaqueLoginMutation,
		M{"loginId": loginID, "ke3": ke3, "deviceToken": first.str("finishOpaqueLogin.device.token")}))
	if again.str("finishOpaqueLogin.device.id") != first.str("finishOpaqueLogin.device.id") || again.at("finishOpaqueLogin.device.token") != nil {
		t.Fatalf("a known device was not reused: %s", again.Raw)
	}

	// A wrong proof, an unknown sign-in and an unknown email all answer as a
	// wrong password does.
	loginID, _ = e.start(e.client, "ada@example.com")
	e.fails(e.finish(e.client, loginID, pake.EncodeText(bytes.Repeat([]byte{1}, sha256.Size))), "invalid_credentials")
	e.fails(e.finish(e.client, "chl_unknown", ke3), "invalid_credentials")
	loginID, ke3 = e.start(e.client, "nobody@example.com")
	e.fails(e.finish(e.client, loginID, ke3), "invalid_credentials")

	// Malformed messages, and what sign-up refuses.
	e.fails(e.gql(e.client, startOpaqueLoginMutation, M{"email": "ada@example.com", "ke1": pake.EncodeText([]byte("not ke1"))}), "invalid_input")
	regID, record := e.registration("ada@example.com")
	e.fails(e.gql(e.client, finishOpaqueRegisterMutation, M{"registrationId": regID, "record": record}), "email_taken")
	e.fails(e.gql(e.client, finishOpaqueRegisterMutation, M{"registrationId": "wrong", "record": record}), "invalid_input")
	e.fails(e.gql(e.client, startOpaqueRegisterMutation,
		M{"email": "not an email", "registrationRequest": pake.EncodeText(paketest.RegistrationRequest())}), "validation_failed")
}

// Every field authenticates the application and checks its origin, and only
// the application that started a sign-in or a sign-up can finish it.
func TestOPAQUEGraphQLClient(t *testing.T) {
	e := newOpaqueEnv(t, true, nil)
	cid, _, _ := strings.Cut(e.client, ":")
	spa := e.publicApp(e.tenant)
	// From the allowed origin each field gets as far as its arguments allow:
	// "" is an answer without errors.
	allowed := map[string]string{"startOpaqueLogin": "", "finishOpaqueLogin": "invalid_credentials",
		"startOpaqueRegister": "", "finishOpaqueRegister": "invalid_input"}
	checked := 0
	for _, f := range opaqueClientFields() {
		checked++
		e.fails(e.gql("", f.doc, f.vars), "invalid_client")
		e.fails(e.gql("", f.doc, f.with(M{"clientId": cid, "clientSecret": "wrong"})), "invalid_client")
		e.fails(e.gql(cid+":wrong", f.doc, f.vars), "invalid_client")
		public := f.with(M{"clientId": spa})
		e.fails(e.gql("", f.doc, public, "Origin", "https://evil.example"), "origin_not_allowed")
		want, known := allowed[f.name]
		if !known {
			t.Fatalf("no expected outcome for %s", f.name)
		}
		if r := e.gql("", f.doc, public, "Origin", opaqueOrigin); want == "" {
			e.ok(r)
		} else if len(r.Errors) != 1 || r.codeAt(f.name) != want || r.at(f.name) != nil {
			t.Errorf("%s from the allowed origin: got %s, want %s", f.name, r.Raw, want)
		}
	}
	if checked != 4 {
		t.Fatalf("checked %d fields, want the 4 that take application credentials", checked)
	}

	e.signUp("ada@example.com")
	_, foreign := e.harness.tenant("other")
	app := e.ok(e.gql(adminKey, `mutation($t: ID!) {
		createApplication(tenantId: $t, input: {name: "second"}) { application { clientId } clientSecret }
	}`, M{"t": e.tenant}))
	sibling := app.str("createApplication.application.clientId") + ":" + app.str("createApplication.clientSecret")
	for who, other := range map[string]string{"another tenant's": foreign, "another of the tenant's": sibling} {
		e.signIn("ada@example.com") // the owner can finish; this also clears the count of attempts
		loginID, ke3 := e.start(e.client, "ada@example.com")
		if r := e.finish(other, loginID, ke3); r.codeAt("finishOpaqueLogin") != "invalid_credentials" || r.at("finishOpaqueLogin") != nil {
			t.Errorf("%s application: got %s, want invalid_credentials", who, r.Raw)
		}
		// That attempt used the sign-in up.
		if r := e.finish(e.client, loginID, ke3); r.codeAt("finishOpaqueLogin") != "invalid_credentials" || r.at("finishOpaqueLogin") != nil {
			t.Errorf("the owner, after %s application: got %s, want invalid_credentials", who, r.Raw)
		}
	}
	for email, other := range map[string]string{"eve@example.com": foreign, "sam@example.com": sibling} {
		id, record := e.registration(email)
		finish := M{"registrationId": id, "record": record}
		if r := e.gql(other, finishOpaqueRegisterMutation, finish); r.codeAt("finishOpaqueRegister") != "invalid_input" || r.at("finishOpaqueRegister") != nil {
			t.Errorf("sign-up of %s by another application: got %s, want invalid_input", email, r.Raw)
		}
		// Only the application was wrong: the owner still finishes it.
		e.ok(e.gql(e.client, finishOpaqueRegisterMutation, finish))
	}
}

// The account lock is checked, and each attempt counted, at the start. A
// locked start answers what a locked password sign-in does.
func TestOPAQUEGraphQLLockedAtStart(t *testing.T) {
	e := newOpaqueEnv(t, true, nil)
	e.signUp("ada@example.com")
	e.user(e.client, "bob@example.com")
	for range 3 { // MaxFailedLogins in testutil
		e.start(e.client, "ada@example.com")
		e.fails(e.gql(e.client, loginMutation, M{"email": "bob@example.com", "password": "not the password"}), "invalid_credentials")
	}
	want := e.fails(e.gql(e.client, loginMutation, M{"email": "bob@example.com", "password": password}), "account_locked").Errors[0].Extensions.Details
	got := e.fails(e.gql(e.client, startOpaqueLoginMutation, M{"email": "ada@example.com", "ke1": pake.EncodeText(paketest.KE1())}), "account_locked").Errors[0].Extensions.Details
	if len(want) == 0 || !maps.Equal(got, want) {
		t.Fatalf("details of a locked start: %v, want those of a locked login: %v", got, want)
	}
}

// Every binary argument is base64url, padding optional; the standard alphabet
// and anything else are refused before the service is called.
func TestOPAQUEGraphQLBase64(t *testing.T) {
	e := newOpaqueEnv(t, true, nil)
	e.signUp("ada@example.com")
	// A ke3 that is not base64url does not use the sign-in up.
	loginID, ke3 := e.start(e.client, "ada@example.com")
	if r := e.finish(e.client, loginID, "a+b/"); r.codeAt("finishOpaqueLogin") != "invalid_input" {
		t.Errorf(`ke3 "a+b/": got %s, want invalid_input`, r.Raw)
	}
	if r := e.finish(e.client, loginID, ke3); len(r.Errors) != 0 {
		t.Errorf("the right ke3 after a bad one: %s", r.Raw)
	}

	text, padded := pake.EncodeText(paketest.KE1()), base64.URLEncoding.EncodeToString(paketest.KE1())
	std := base64.StdEncoding.EncodeToString(paketest.KE1())
	if !strings.HasSuffix(padded, "==") || std == padded {
		t.Fatal("KE1 does not exercise padding and the URL alphabet")
	}
	r := e.ok(e.gql(e.client, startOpaqueLoginMutation, M{"email": "ada@example.com", "ke1": padded}))
	e.decoded(r.str("startOpaqueLogin.ke2")) // not padded either way

	for _, f := range opaqueClientFields() {
		for name, bad := range map[string]string{
			"the standard alphabet, padded":   std,
			"the standard alphabet, unpadded": strings.TrimRight(std, "="),
			"padding cut short":               padded[:len(padded)-1],
			"too much padding":                padded + "=",
			"a line break":                    text[:2] + "\n" + text[2:],
			"padding in the middle":           text[:2] + "=" + text[2:],
		} {
			r := e.gql(e.client, f.doc, f.with(M{f.binary: bad}))
			if len(r.Errors) != 1 || r.codeAt(f.name) != "invalid_input" || r.at(f.name) != nil {
				t.Errorf("%s, %s: got %s, want invalid_input", f.name, name, r.Raw)
			} else if want := f.binary + " must be base64url"; !strings.Contains(r.Errors[0].Message, want) {
				t.Errorf("%s, %s: the message %q does not say %q", f.name, name, r.Errors[0].Message, want)
			}
		}
	}
}

// With no CHABI_OPAQUE_KEY every field is not_found, whoever asks and whatever
// the arguments: wrong application credentials do not show that the server
// knows the field.
func TestOPAQUEGraphQLOff(t *testing.T) {
	e := newOpaqueEnv(t, false, nil)
	_, access, _ := e.user(e.client, "ada@example.com")
	cid, secret, _ := strings.Cut(e.client, ":")
	for who, auth := range map[string]string{"the application": e.client, "nobody": "", "the root key": adminKey, "a user": access} {
		for _, f := range opaqueClientFields() {
			for name, extra := range map[string]M{
				"well formed":    {"clientId": cid, "clientSecret": secret},
				"unknown client": {"clientId": "no-such-client", "clientSecret": "wrong"},
				"wrong secret":   {"clientId": cid, "clientSecret": "wrong"},
				"not base64url":  {"clientId": cid, "clientSecret": secret, f.binary: "+/+/"},
			} {
				r := e.gql(auth, f.doc, f.with(extra))
				if len(r.Errors) != 1 || r.codeAt(f.name) != "not_found" || r.at(f.name) != nil {
					t.Errorf("%s, %s, as %s: got %s, want not_found", f.name, name, who, r.Raw)
				}
			}
		}
	}
}

// The rate limit comes first, whether OPAQUE is on or off.
func TestOPAQUEGraphQLThrottled(t *testing.T) {
	for _, on := range []bool{true, false} {
		for _, f := range opaqueClientFields() {
			e := newOpaqueEnv(t, on, func(s *setup) { s.API.Limiter = fixedLimiter(1) })
			if r := e.gql(e.client, loginMutation, M{"email": "a@example.com", "password": "p"}); r.codeAt("login") != "invalid_credentials" {
				t.Fatalf("first request: %s", r.Raw)
			}
			for who, auth := range map[string]string{"nobody": "", "the application": e.client, "the root key": adminKey} {
				if r := e.gql(auth, f.doc, f.vars); len(r.Errors) != 1 || r.codeAt(f.name) != "rate_limited" {
					t.Errorf("on=%v, %s, as %s: got %s, want rate_limited", on, f.name, who, r.Raw)
				}
			}
		}
	}
}
