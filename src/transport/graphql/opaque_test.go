package graphqlapi_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/pake/paketest"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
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
	startOpaqueResetMutation = `mutation($token: String!, $registrationRequest: String!, $clientId: String, $clientSecret: String) {
		startOpaqueReset(token: $token, registrationRequest: $registrationRequest, clientId: $clientId, clientSecret: $clientSecret) {
			registrationId registrationResponse expiresIn
		}
	}`
	finishOpaqueResetMutation = `mutation($token: String!, $registrationId: String!, $record: String!) {
		finishOpaqueReset(token: $token, registrationId: $registrationId, record: $record)
	}`
	startOpaqueSwitchMutation = `mutation($registrationRequest: String!) {
		startOpaqueSwitch(registrationRequest: $registrationRequest) { registrationId registrationResponse expiresIn }
	}`
	finishOpaqueSwitchMutation = `mutation($registrationId: String!, $record: String!) {
		finishOpaqueSwitch(registrationId: $registrationId, record: $record)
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
	seen           map[string][]string // by kind, values that must never be logged or audited
}

func newOpaqueEnv(t *testing.T, on bool, mod func(*setup)) *opaqueEnv {
	t.Helper()
	h := newHarness(t, func(s *setup) {
		withOPAQUE(on)(s)
		if mod != nil {
			mod(s)
		}
	})
	e := &opaqueEnv{harness: h, seen: map[string][]string{}}
	e.tenant, e.client = h.tenant("acme")
	return e
}

// auditStore records every audit event, to check that nothing secret reaches
// the audit trail. It keeps an event's strings as they are: JSON would replace
// bytes that are not UTF-8, and hide a raw protocol message.
type auditStore struct {
	store.Store
	mu     sync.Mutex
	events []string
}

func (s *auditStore) AppendAuditEvent(ctx context.Context, e *domain.AuditEvent) error {
	s.mu.Lock()
	s.events = append(s.events, fmt.Sprintf("%+v", *e))
	s.mu.Unlock()
	return s.Store.AppendAuditEvent(ctx, e)
}

func (s *auditStore) all() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.events, "\n")
}

// note remembers values of a kind that must never reach the log or the audit
// trail.
func (e *opaqueEnv) note(kind string, values ...string) {
	e.seen[kind] = append(e.seen[kind], values...)
}

// noteBinary is note for a protocol message or a record, sent or received as
// text, in the forms of loggedForms.
func (e *opaqueEnv) noteBinary(kind, text string) {
	e.t.Helper()
	e.note(kind, loggedForms(e.decoded(text))...)
}

// loggedForms are the ways a protocol message or a record could show in the log
// or the audit trail: base64url, standard base64 (how a JSON log writes a
// []byte), hex, decimal (%v of a []byte), the raw bytes, and a string of them as
// JSON writes it, where each byte that is not UTF-8 is U+FFFD, itself or as an
// escape. The base64 forms have no padding, so a search finds the padded forms
// too.
func loggedForms(b []byte) []string {
	raw := string(b)
	quoted := strconv.Quote(raw) // %q
	return []string{
		base64.RawURLEncoding.EncodeToString(b), base64.RawStdEncoding.EncodeToString(b),
		hex.EncodeToString(b), strings.Trim(fmt.Sprint(b), "[]"),
		raw, string([]rune(raw)), inJSONLog(raw), inJSONLog(quoted[1 : len(quoted)-1]),
	}
}

// inJSONLog is s as the server's JSON log writes it, without the quotes.
func inJSONLog(s string) string {
	var b strings.Builder
	slog.New(slog.NewJSONHandler(&b, nil)).Info("", "v", s)
	_, v, _ := strings.Cut(b.String(), `"v":"`)
	return strings.TrimSuffix(v, "\"}\n")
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

// registered reads r, the answer of the field that starts a registration, and
// returns the registration ID and the record the client would upload.
func (e *opaqueEnv) registered(field string, r result) (id, record string) {
	e.t.Helper()
	e.ok(r)
	upload, ok := paketest.Upload(e.decoded(r.str(field + ".registrationResponse")))
	id = r.str(field + ".registrationId")
	if !ok || id == "" || r.num(field+".expiresIn") != 300 {
		e.t.Fatalf("not a registration: %s", r.Raw)
	}
	record = pake.EncodeText(upload)
	e.note("registrationId", id)
	e.noteBinary("registrationRequest", pake.EncodeText(paketest.RegistrationRequest()))
	e.noteBinary("registrationResponse", r.str(field+".registrationResponse"))
	e.noteBinary("record", record)
	stored, err := paketest.Server{}.CheckRecord(upload)
	if err != nil {
		e.t.Fatalf("the record would be refused: %v", err)
	}
	e.noteBinary("stored record", pake.EncodeText(stored))
	return id, record
}

// registration starts a sign-up.
func (e *opaqueEnv) registration(email string) (id, record string) {
	e.t.Helper()
	return e.registered("startOpaqueRegister", e.gql(e.client, startOpaqueRegisterMutation,
		M{"email": email, "name": "Ada", "registrationRequest": pake.EncodeText(paketest.RegistrationRequest())}))
}

func (e *opaqueEnv) startReset(auth, token string) result {
	e.t.Helper()
	return e.gql(auth, startOpaqueResetMutation,
		M{"token": token, "registrationRequest": pake.EncodeText(paketest.RegistrationRequest())})
}

func (e *opaqueEnv) startSwitch(auth string) result {
	e.t.Helper()
	return e.gql(auth, startOpaqueSwitchMutation, M{"registrationRequest": pake.EncodeText(paketest.RegistrationRequest())})
}

// resetToken asks for a password reset and reads the token from the email.
func (e *opaqueEnv) resetToken(email string) string {
	e.t.Helper()
	e.ok(e.gql(e.client, `mutation($email: String!) { forgotPassword(email: $email) }`, M{"email": email}))
	msg, ok := e.env.Mail.Last(email)
	if !ok || !strings.Contains(msg.Body, "chp_") {
		e.t.Fatal("no reset email")
	}
	token := strings.Fields(msg.Body[strings.Index(msg.Body, "chp_"):])[0]
	e.note("reset token", token)
	return token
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
	return e.started(e.gql(auth, startOpaqueLoginMutation, M{"email": email, "ke1": pake.EncodeText(paketest.KE1())}))
}

// startPublic is start for a public application, which sends its clientId.
func (e *opaqueEnv) startPublic(clientID, email string) (loginID, ke3 string) {
	e.t.Helper()
	return e.started(e.gql("", startOpaqueLoginMutation,
		M{"clientId": clientID, "email": email, "ke1": pake.EncodeText(paketest.KE1())}))
}

// started reads r, the answer of startOpaqueLogin.
func (e *opaqueEnv) started(r result) (loginID, ke3 string) {
	e.t.Helper()
	e.ok(r)
	proof, ok := paketest.KE3(e.decoded(r.str("startOpaqueLogin.ke2")), paketest.KE1())
	loginID = r.str("startOpaqueLogin.loginId")
	if !ok || loginID == "" || r.num("startOpaqueLogin.expiresIn") != 120 {
		e.t.Fatalf("not a started sign-in: %s", r.Raw)
	}
	ke3 = pake.EncodeText(proof)
	e.note("loginId", loginID)
	e.noteBinary("ke1", pake.EncodeText(paketest.KE1()))
	e.noteBinary("ke2", r.str("startOpaqueLogin.ke2"))
	e.noteBinary("ke3", ke3)
	return loginID, ke3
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

// opaqueAuthorizeInput is an authorization request for clientID with the
// sign-in fields given and no others.
func opaqueAuthorizeInput(clientID string, signIn M) M {
	in := authorizeInput(clientID)
	delete(in, "email")
	delete(in, "password")
	maps.Copy(in, signIn)
	return in
}

func (e *opaqueEnv) authorize(clientID string, signIn M) result {
	e.t.Helper()
	return e.gql("", authorizeMutation, M{"in": opaqueAuthorizeInput(clientID, signIn)})
}

// redeem exchanges the code of an authorization and requires the tokens to
// be those of the user with this email.
func (e *opaqueEnv) redeem(clientID string, authorization result, email string) {
	e.t.Helper()
	e.ok(authorization)
	tok := e.ok(e.gql("", tokenMutation, M{"in": exchange(clientID, authorization.str("authorize.code"))}))
	if me := e.ok(e.gql(tok.str("token.accessToken"), `{ me { user { email } } }`, nil)); me.str("me.user.email") != email {
		e.t.Fatalf("the code is not for %s: %s", email, me.Raw)
	}
}

// rest sends a request to the REST API of the same server as the confidential
// application. It returns the status, the data, and the error code or "".
func (e *opaqueEnv) rest(path string, body M) (status int, data M, code string) {
	e.t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", e.srv.URL+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	id, secret, _ := strings.Cut(e.client, ":")
	req.SetBasicAuth(id, secret)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	var parsed struct {
		Data  M `json:"data"`
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.NewDecoder(res.Body).Decode(&parsed); err != nil {
		e.t.Fatalf("%s: status %d, not JSON: %v", path, res.StatusCode, err)
	}
	return res.StatusCode, parsed.Data, parsed.Error.Code
}

// Who a field authenticates.
const (
	byApplication = "application"
	byUser        = "user"
	byNobody      = "nobody" // the arguments are enough
)

// opaqueField is a well-formed use of one OPAQUE field, who it authenticates,
// and the name of its binary argument.
type opaqueField struct {
	name, doc, by string
	vars          M
	binary        string
}

// with is the field's variables with others added or replaced.
func (f opaqueField) with(extra M) M {
	v := maps.Clone(f.vars)
	maps.Copy(v, extra)
	return v
}

// opaqueFields are all the OPAQUE fields.
func opaqueFields() []opaqueField {
	request, record := pake.EncodeText(paketest.RegistrationRequest()), pake.EncodeText([]byte("rec:\xfb\xff"))
	return []opaqueField{
		{"startOpaqueLogin", startOpaqueLoginMutation, byApplication,
			M{"email": "ada@example.com", "ke1": pake.EncodeText(paketest.KE1())}, "ke1"},
		{"finishOpaqueLogin", finishOpaqueLoginMutation, byApplication,
			M{"loginId": "chl_x", "ke3": pake.EncodeText(bytes.Repeat([]byte{0xfb}, sha256.Size))}, "ke3"},
		{"startOpaqueRegister", startOpaqueRegisterMutation, byApplication,
			M{"email": "new@example.com", "registrationRequest": request}, "registrationRequest"},
		{"finishOpaqueRegister", finishOpaqueRegisterMutation, byApplication,
			M{"registrationId": "x", "record": record}, "record"},
		{"startOpaqueReset", startOpaqueResetMutation, byApplication,
			M{"token": "chp_x", "registrationRequest": request}, "registrationRequest"},
		{"finishOpaqueReset", finishOpaqueResetMutation, byNobody,
			M{"token": "chp_x", "registrationId": "x", "record": record}, "record"},
		{"startOpaqueInvitation", startOpaqueInvitationMutation, byApplication,
			M{"token": "chi_x", "registrationRequest": request}, "registrationRequest"},
		{"finishOpaqueInvitation", finishOpaqueInvitationMutation, byApplication,
			M{"token": "chi_x", "registrationId": "x", "record": record}, "record"},
		{"startOpaqueSwitch", startOpaqueSwitchMutation, byUser,
			M{"registrationRequest": request}, "registrationRequest"},
		{"finishOpaqueSwitch", finishOpaqueSwitchMutation, byUser,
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

// A sign-in lasts two minutes and a sign-up five, and a sign-up finishes once.
func TestOPAQUEGraphQLExpires(t *testing.T) {
	e := newOpaqueEnv(t, true, nil)
	spa := e.publicApp(e.tenant)
	e.signUp("ada@example.com")
	early, ke3 := e.start(e.client, "ada@example.com")
	late, _ := e.start(e.client, "ada@example.com") // the same ke1, so the same ke3
	authorize, _ := e.startPublic(spa, "ada@example.com")
	e.env.Clock.Advance(service.OPAQUELoginTTL - time.Second)
	e.ok(e.finish(e.client, early, ke3))
	e.env.Clock.Advance(time.Second)
	if r := e.finish(e.client, late, ke3); r.codeAt("finishOpaqueLogin") != "invalid_credentials" || r.at("finishOpaqueLogin") != nil {
		t.Errorf("an expired sign-in: got %s, want invalid_credentials", r.Raw)
	}
	if r := e.authorize(spa, M{"opaqueLoginId": authorize, "ke3": ke3}); r.codeAt("authorize") != "invalid_credentials" || r.at("authorize") != nil {
		t.Errorf("authorize with an expired sign-in: got %s, want invalid_credentials", r.Raw)
	}

	finish := func(id, record string) result {
		t.Helper()
		return e.gql(e.client, finishOpaqueRegisterMutation, M{"registrationId": id, "record": record})
	}
	earlyID, earlyRecord := e.registration("bob@example.com")
	lateID, lateRecord := e.registration("grace@example.com")
	e.env.Clock.Advance(service.OPAQUERegistrationTTL - time.Second)
	e.ok(finish(earlyID, earlyRecord))
	if r := finish(earlyID, earlyRecord); r.codeAt("finishOpaqueRegister") != "invalid_input" || r.at("finishOpaqueRegister") != nil {
		t.Errorf("a sign-up finished again: got %s, want invalid_input", r.Raw)
	}
	e.env.Clock.Advance(time.Second)
	if r := finish(lateID, lateRecord); r.codeAt("finishOpaqueRegister") != "invalid_input" || r.at("finishOpaqueRegister") != nil {
		t.Errorf("an expired sign-up: got %s, want invalid_input", r.Raw)
	}
	e.signUp("grace@example.com") // the expired one created nobody
}

// A disabled user is told so only after a right proof.
func TestOPAQUEGraphQLDisabledUser(t *testing.T) {
	e := newOpaqueEnv(t, true, nil)
	spa := e.publicApp(e.tenant)
	id := e.signUp("ada@example.com")
	setStatus := func(status string) {
		t.Helper()
		e.ok(e.gql(adminKey, `mutation($t: ID!, $id: ID!, $s: String) { updateUser(tenantId: $t, id: $id, status: $s) { id } }`,
			M{"t": e.tenant, "id": id, "s": status}))
	}
	setStatus("disabled")
	loginID, _ := e.start(e.client, "ada@example.com")
	e.fails(e.finish(e.client, loginID, pake.EncodeText(bytes.Repeat([]byte{1}, sha256.Size))), "invalid_credentials")
	loginID, ke3 := e.start(e.client, "ada@example.com")
	e.fails(e.finish(e.client, loginID, ke3), "account_disabled")
	loginID, ke3 = e.startPublic(spa, "ada@example.com")
	e.fails(e.authorize(spa, M{"opaqueLoginId": loginID, "ke3": ke3}), "account_disabled")
	setStatus("active")
	e.signIn("ada@example.com")
}

// A ke3 of the wrong length is a wrong proof: it uses the sign-in up.
func TestOPAQUEGraphQLWrongLengthProof(t *testing.T) {
	e := newOpaqueEnv(t, true, nil)
	spa := e.publicApp(e.tenant)
	e.signUp("ada@example.com")
	for name, change := range map[string]func(ke3 []byte) []byte{
		"empty":     func([]byte) []byte { return nil },
		"too short": func(ke3 []byte) []byte { return ke3[:len(ke3)-1] },
		"too long":  func(ke3 []byte) []byte { return append(ke3, 0) },
	} {
		loginID, ke3 := e.start(e.client, "ada@example.com")
		wrong := pake.EncodeText(change(e.decoded(ke3)))
		for _, proof := range []string{wrong, ke3} {
			if r := e.finish(e.client, loginID, proof); r.codeAt("finishOpaqueLogin") != "invalid_credentials" || r.at("finishOpaqueLogin") != nil {
				t.Errorf("%s, sending %q: got %s, want invalid_credentials", name, proof, r.Raw)
			}
		}
		if wrong != "" { // to authorize, empty is not sent
			loginID, ke3 = e.startPublic(spa, "ada@example.com")
			for _, proof := range []string{wrong, ke3} {
				if r := e.authorize(spa, M{"opaqueLoginId": loginID, "ke3": proof}); r.codeAt("authorize") != "invalid_credentials" || r.at("authorize") != nil {
					t.Errorf("authorize, %s, sending %q: got %s, want invalid_credentials", name, proof, r.Raw)
				}
			}
		}
		e.signIn("ada@example.com") // clears the count of attempts
	}
}

// Every field that takes application credentials checks them and the origin,
// and only the application that started a sign-in or a sign-up can finish it.
func TestOPAQUEGraphQLClient(t *testing.T) {
	e := newOpaqueEnv(t, true, nil)
	cid, _, _ := strings.Cut(e.client, ":")
	spa := e.publicApp(e.tenant)
	// From the allowed origin each field gets as far as its arguments allow:
	// "" is an answer without errors.
	allowed := map[string]string{"startOpaqueLogin": "", "finishOpaqueLogin": "invalid_credentials",
		"startOpaqueRegister": "", "finishOpaqueRegister": "invalid_input", "startOpaqueReset": "invalid_verification_token",
		"startOpaqueInvitation": "invalid_verification_token", "finishOpaqueInvitation": "invalid_verification_token"}
	checked := 0
	for _, f := range opaqueFields() {
		if f.by != byApplication {
			continue
		}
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
	if checked != 7 {
		t.Fatalf("checked %d fields, want the 7 that take application credentials", checked)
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

	// A registration start for an existing user is a password guess too.
	_, access, _ := e.user(e.client, "carol@example.com")
	token := e.resetToken("carol@example.com")
	for range 3 {
		e.registered("startOpaqueReset", e.startReset(e.client, token))
	}
	for name, r := range map[string]result{"reset": e.startReset(e.client, token), "switch": e.startSwitch(access)} {
		if got := e.fails(r, "account_locked").Errors[0].Extensions.Details; !maps.Equal(got, want) {
			t.Errorf("details of a locked %s start: %v, want those of a locked login: %v", name, got, want)
		}
	}
}

// Switching (signed in, recently) and resetting with a reset token.
func TestOPAQUEGraphQLSwitchAndReset(t *testing.T) {
	e := newOpaqueEnv(t, true, nil)
	_, access, _ := e.user(e.client, "ada@example.com") // a password user
	finishSwitch := func(auth, id, record string) result {
		t.Helper()
		return e.gql(auth, finishOpaqueSwitchMutation, M{"registrationId": id, "record": record})
	}
	id, record := e.registered("startOpaqueSwitch", e.startSwitch(access))
	if r := e.ok(finishSwitch(access, id, record)); r.at("finishOpaqueSwitch") != true {
		t.Fatalf("finish of a switch: %s", r.Raw)
	}
	e.fails(e.gql(e.client, loginMutation, M{"email": "ada@example.com", "password": password}), "invalid_credentials")
	access = e.signIn("ada@example.com")
	e.fails(finishSwitch(access, id, record), "invalid_input")

	// Only a user who signed in recently may switch.
	id, record = e.registered("startOpaqueSwitch", e.startSwitch(access))
	e.env.Clock.Advance(service.RecentSignIn + time.Second)
	for auth, code := range map[string]string{access: "recent_sign_in_required", "": "unauthenticated", adminKey: "forbidden"} {
		e.fails(e.startSwitch(auth), code)
		e.fails(finishSwitch(auth, id, record), code)
	}

	// A reset: the registration is bound to the token it started with.
	finishReset := func(token, id, record string) result {
		t.Helper()
		return e.gql("", finishOpaqueResetMutation, M{"token": token, "registrationId": id, "record": record})
	}
	token := e.resetToken("ada@example.com")
	e.fails(e.startReset("", token), "invalid_client")
	e.fails(e.startReset(e.client, "chp_made-up"), "invalid_verification_token")
	_, foreign := e.harness.tenant("other")
	e.fails(e.startReset(foreign, token), "invalid_verification_token")
	id, record = e.registered("startOpaqueReset", e.startReset(e.client, token))
	e.fails(finishReset("chp_another", id, record), "invalid_input")
	const me = `{ me { user { email } } }`
	e.ok(e.gql(access, me, nil))
	if r := e.ok(finishReset(token, id, record)); r.at("finishOpaqueReset") != true {
		t.Fatalf("finish of a reset: %s", r.Raw)
	}
	e.fails(finishReset(token, id, record), "invalid_verification_token")
	e.fails(e.startReset(e.client, token), "invalid_verification_token")
	e.fails(e.gql(access, me, nil), "invalid_token") // the reset revoked the session
	e.signIn("ada@example.com")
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

	_, access, _ := e.user(e.client, "bob@example.com")
	auth := map[string]string{byApplication: e.client, byUser: access, byNobody: ""}
	for _, f := range opaqueFields() {
		for name, bad := range map[string]string{
			"the standard alphabet, padded":   std,
			"the standard alphabet, unpadded": strings.TrimRight(std, "="),
			"padding cut short":               padded[:len(padded)-1],
			"too much padding":                padded + "=",
			"a line break":                    text[:2] + "\n" + text[2:],
			"padding in the middle":           text[:2] + "=" + text[2:],
		} {
			r := e.gql(auth[f.by], f.doc, f.with(M{f.binary: bad}))
			if len(r.Errors) != 1 || r.codeAt(f.name) != "invalid_input" || r.at(f.name) != nil {
				t.Errorf("%s, %s: got %s, want invalid_input", f.name, name, r.Raw)
			} else if want := f.binary + " must be base64url"; !strings.Contains(r.Errors[0].Message, want) {
				t.Errorf("%s, %s: the message %q does not say %q", f.name, name, r.Errors[0].Message, want)
			}
		}
	}
}

// The authorization request takes opaqueLoginId and ke3 in place of email and
// password, and refuses a request that mixes them or sends half a pair.
func TestOPAQUEGraphQLAuthorize(t *testing.T) {
	e := newOpaqueEnv(t, true, nil)
	x := e.publicApp(e.tenant)
	y := e.ok(e.gql(adminKey, `mutation($t: ID!, $uri: String!) {
		createApplication(tenantId: $t, input: {name: "second", type: "public", redirectUris: [$uri]}) { application { clientId } }
	}`, M{"t": e.tenant, "uri": redirectURI})).str("createApplication.application.clientId")
	e.signUp("ada@example.com")

	loginID, ke3 := e.startPublic(x, "ada@example.com")
	for _, in := range []M{
		{"opaqueLoginId": loginID, "ke3": ke3, "email": "ada@example.com", "password": password},
		{"opaqueLoginId": loginID, "ke3": ke3, "email": "ada@example.com"},
		{"opaqueLoginId": loginID, "ke3": ke3, "mfaToken": "x", "mfaCode": "000000"},
		{"opaqueLoginId": loginID, "ke3": ke3, "enrollmentToken": "x", "mfaCode": "000000"},
		{"opaqueLoginId": loginID, "ke3": ke3, "enrollmentToken": "x"},
		{"opaqueLoginId": loginID},
		{"ke3": ke3},
		{"opaqueLoginId": loginID, "password": password},
		{"ke3": ke3, "email": "ada@example.com", "password": password},
	} {
		if r := e.authorize(x, in); len(r.Errors) != 1 || r.codeAt("authorize") != "invalid_input" || r.at("authorize") != nil {
			t.Errorf("authorize with %v: got %s, want invalid_input", in, r.Raw)
		}
	}
	// None of those used the sign-in up. It works once.
	pair := M{"opaqueLoginId": loginID, "ke3": ke3}
	e.redeem(x, e.authorize(x, pair), "ada@example.com")
	e.fails(e.authorize(x, pair), "invalid_credentials")

	// Nor does a ke3 that is not base64url.
	loginID, ke3 = e.startPublic(x, "ada@example.com")
	r := e.fails(e.authorize(x, M{"opaqueLoginId": loginID, "ke3": "a+b/"}), "invalid_input")
	if !strings.Contains(r.Errors[0].Message, "ke3 must be base64url") {
		t.Errorf("the message does not name ke3: %s", r.Raw)
	}
	e.redeem(x, e.authorize(x, M{"opaqueLoginId": loginID, "ke3": ke3}), "ada@example.com")

	// Empty is not sent: the password is checked, as before.
	e.user(e.client, "bob@example.com")
	e.redeem(x, e.authorize(x, M{"opaqueLoginId": "", "ke3": "", "email": "bob@example.com", "password": password}), "bob@example.com")
	e.fails(e.authorize(x, M{"opaqueLoginId": "", "ke3": "", "email": "ada@example.com", "password": password}), "invalid_credentials")

	// Another application cannot finish the sign-in, and its attempt uses
	// the sign-in up.
	loginID, ke3 = e.startPublic(x, "ada@example.com")
	pair = M{"opaqueLoginId": loginID, "ke3": ke3}
	e.fails(e.authorize(y, pair), "invalid_credentials")
	e.fails(e.authorize(x, pair), "invalid_credentials")
}

// Next to passkey, social or security-key fields, the OPAQUE pair or half of it
// is invalid_request, or not_found while that other feature is off. It does not
// use the sign-in up.
func TestOPAQUEGraphQLAuthorizeNextToOtherSignIns(t *testing.T) {
	others := []struct {
		name   string
		fields M
		alone  string // the answer without OPAQUE fields, while the feature is on
	}{
		{"passkey", M{"passkeyChallengeId": "pch_x", "passkeyCredential": "{}"}, "invalid_passkey"},
		{"social", M{"externalState": "chx_x", "externalCode": "x"}, "invalid_external_state"},
		{"security key", M{"mfaToken": "x", "webauthnChallengeId": "wch_x", "webauthnCredential": "{}"}, "invalid_mfa_token"},
	}
	for on, want := range map[bool]string{true: "invalid_request", false: "not_found"} {
		e := newOpaqueEnv(t, true, func(s *setup) {
			opaque := s.Service
			s.Service = func(o *service.Options) {
				opaque(o)
				if on {
					o.WebAuthn, o.Passkeys, o.SocialKey = fidotest.Verifier{}, true, bytes.Repeat([]byte("s"), 32)
				}
			}
		})
		spa := e.publicApp(e.tenant)
		e.signUp("ada@example.com")
		loginID, ke3 := e.startPublic(spa, "ada@example.com")
		pair := M{"opaqueLoginId": loginID, "ke3": ke3}
		for _, other := range others {
			if on {
				e.fails(e.authorize(spa, other.fields), other.alone)
			}
			for name, opaque := range map[string]M{"the pair": pair, "a login ID": {"opaqueLoginId": loginID}, "a ke3": {"ke3": ke3}} {
				in := maps.Clone(other.fields)
				maps.Copy(in, opaque)
				if r := e.authorize(spa, in); len(r.Errors) != 1 || r.codeAt("authorize") != want || r.at("authorize") != nil {
					t.Errorf("%s next to %s fields, on=%v: got %s, want %s", name, other.name, on, r.Raw, want)
				}
			}
		}
		e.redeem(spa, e.authorize(spa, pair), "ada@example.com")
	}
}

// MFA follows the proof exactly as it follows a password.
func TestOPAQUEGraphQLMFAAfterTheProof(t *testing.T) {
	e := newOpaqueEnv(t, true, nil)
	spa := e.publicApp(e.tenant)
	e.signUp("ada@example.com")
	secret, _ := e.enrol(e.signIn("ada@example.com"))

	// challenge checks that the field is null and the details hold a token.
	loginID, ke3 := e.start(e.client, "ada@example.com")
	token := e.challenge(e.finish(e.client, loginID, ke3))
	in := e.ok(e.gql(e.client, loginMFAMutation, M{"token": token, "code": totp(e.harness, secret)}))
	if me := e.ok(e.gql(in.str("loginMfa.tokens.accessToken"), `{ me { user { email } } }`, nil)); me.str("me.user.email") != "ada@example.com" {
		t.Fatalf("not the tokens of the user who signed in: %s", me.Raw)
	}

	e.env.Clock.Advance(time.Minute) // a code works once
	loginID, ke3 = e.startPublic(spa, "ada@example.com")
	token = e.challenge(e.authorize(spa, M{"opaqueLoginId": loginID, "ke3": ke3}))
	e.redeem(spa, e.authorize(spa, M{"mfaToken": token, "mfaCode": totp(e.harness, secret)}), "ada@example.com")
}

// A tenant's MFA rule applies after the proof as it does over REST: a session
// opened with the proof alone stops, the next proof opens nothing and asks for
// enrolment, and the session enrolment opens says pwd, otp and mfa.
func TestOPAQUEGraphQLUnderTheMFARule(t *testing.T) {
	const restFinish, restAuthorize = "/api/v1/auth/opaque/login/finish", "/api/v1/oauth/authorize"
	e := newOpaqueEnv(t, true, nil)
	spa := e.publicApp(e.tenant)
	e.signUp("ada@example.com")
	e.signUp("bob@example.com")
	const me = `{ me { user { id } } }`
	before := e.signIn("ada@example.com")
	e.signedInWith(e.client, before, []string{"pwd"}, e.env.Clock.Now())
	e.ok(e.gql(before, me, nil))
	e.ok(e.gql(adminKey, updatePolicyMutation, M{"t": e.tenant, "in": M{"mfaRequired": "all"}}))
	e.fails(e.gql(before, me, nil), "invalid_token")

	// The direct sign-in. The proof opens nothing, over GraphQL or REST.
	restID, restKE3 := e.start(e.client, "ada@example.com")
	rest := e.harness.rest("POST", restFinish, e.client, M{"login_id": restID, "ke3": restKE3})
	loginID, ke3 := e.start(e.client, "ada@example.com")
	token := e.enrollmentToken(e.finish(e.client, loginID, ke3), rest)
	e.fails(e.finish(e.client, loginID, ke3), "invalid_credentials") // the proof worked once
	secret := e.enrollmentSecret(e.ok(e.gql(e.client, enrollMutation, M{"e": token})))
	e.fails(e.gql(e.client, secondStepMutation, M{"e": token, "c": e.wrongCode(secret)}), "invalid_mfa_code")
	done := e.ok(e.gql(e.client, secondStepMutation, M{"e": token, "c": totp(e.harness, secret)}))
	if len(stringList(done, "loginMfa.recoveryCodes")) != 10 {
		t.Fatalf("want ten recovery codes: %s", done.Raw)
	}
	e.signedInWith(e.client, done.str("loginMfa.tokens.accessToken"), signedInWithTOTP, e.env.Clock.Now())
	// From now on the proof is followed by an ordinary second step.
	loginID, ke3 = e.start(e.client, "ada@example.com")
	e.challenge(e.finish(e.client, loginID, ke3))

	// The authorization request.
	restID, restKE3 = e.startPublic(spa, "bob@example.com")
	restIn := func(extra M) M {
		in := M{"client_id": spa, "redirect_uri": redirectURI, "response_type": "code", "state": "xyz-state", "scope": "profile",
			"code_challenge": challengeFor(verifier), "code_challenge_method": "S256"}
		maps.Copy(in, extra)
		return in
	}
	rest = e.harness.rest("POST", restAuthorize, "", restIn(M{"opaque_login_id": restID, "ke3": restKE3}))
	loginID, ke3 = e.startPublic(spa, "bob@example.com")
	token = e.enrollmentToken(e.authorize(spa, M{"opaqueLoginId": loginID, "ke3": ke3}), rest)
	secret = e.enrollmentSecret(e.ok(e.gql("", enrollMutation, M{"e": token, "c": spa})))

	// A new proof next to the enrollment_token is refused, whatever else is
	// right, and uses up neither.
	loginID, ke3 = e.startPublic(spa, "bob@example.com")
	code := totp(e.harness, secret)
	for _, in := range []struct{ gql, rest M }{
		{M{"opaqueLoginId": loginID, "ke3": ke3}, M{"opaque_login_id": loginID, "ke3": ke3}},
		{M{"opaqueLoginId": loginID}, M{"opaque_login_id": loginID}},
		{M{"ke3": ke3}, M{"ke3": ke3}},
	} {
		for _, withCode := range []bool{true, false} {
			in.gql["enrollmentToken"], in.rest["enrollment_token"] = token, token
			if withCode {
				in.gql["mfaCode"], in.rest["mfa_code"] = code, code
			} else {
				delete(in.gql, "mfaCode")
				delete(in.rest, "mfa_code")
			}
			e.sameAsREST(e.authorize(spa, in.gql), "invalid_input", e.harness.rest("POST", restAuthorize, "", restIn(in.rest)))
		}
	}
	az := e.ok(e.gql("", `mutation($in: AuthorizeInput!) { authorize(input: $in) { code recoveryCodes } }`,
		M{"in": opaqueAuthorizeInput(spa, M{"enrollmentToken": token, "mfaCode": code})}))
	if len(stringList(az, "authorize.recoveryCodes")) != 10 {
		t.Fatalf("want ten recovery codes: %s", az.Raw)
	}
	tok := e.ok(e.gql("", tokenMutation, M{"in": exchange(spa, az.str("authorize.code"))}))
	e.signedInWith(e.client, tok.str("token.accessToken"), signedInWithTOTP, e.env.Clock.Now())
	e.challenge(e.authorize(spa, M{"opaqueLoginId": loginID, "ke3": ke3}))
}

// A sign-in started over one transport finishes over the other, once.
func TestOPAQUEGraphQLAndRESTShareASignIn(t *testing.T) {
	const restStart, restFinish = "/api/v1/auth/opaque/login/start", "/api/v1/auth/opaque/login/finish"
	e := newOpaqueEnv(t, true, nil)
	e.signUp("ada@example.com")
	ke1 := pake.EncodeText(paketest.KE1())

	// Started over REST, finished over GraphQL.
	status, data, code := e.rest(restStart, M{"email": "ada@example.com", "ke1": ke1})
	loginID, _ := data["login_id"].(string)
	restKE2, _ := data["ke2"].(string)
	proof, ok := paketest.KE3(e.decoded(restKE2), paketest.KE1())
	if status != 200 || loginID == "" || !ok {
		t.Fatalf("REST start: %d %s", status, code)
	}
	ke3 := pake.EncodeText(proof)
	if r := e.ok(e.finish(e.client, loginID, ke3)); r.str("finishOpaqueLogin.tokens.accessToken") == "" {
		t.Fatalf("no tokens: %s", r.Raw)
	}
	if status, _, code := e.rest(restFinish, M{"login_id": loginID, "ke3": ke3}); status != 401 || code != "invalid_credentials" {
		t.Fatalf("REST finish of a sign-in that GraphQL finished: %d %s, want 401 invalid_credentials", status, code)
	}

	// Started over GraphQL, finished over REST.
	r := e.gql(e.client, startOpaqueLoginMutation, M{"email": "ada@example.com", "ke1": ke1})
	loginID, ke3 = e.started(r)
	if ke2 := r.str("startOpaqueLogin.ke2"); ke2 != restKE2 {
		t.Fatalf("ke2 is %q over GraphQL and %q over REST", ke2, restKE2)
	}
	if status, data, code := e.rest(restFinish, M{"login_id": loginID, "ke3": ke3}); status != 200 || data["access_token"] == nil {
		t.Fatalf("REST finish of a sign-in started over GraphQL: %d %s", status, code)
	}
	e.fails(e.finish(e.client, loginID, ke3), "invalid_credentials")
}

// No protocol message, record, ID or reset token reaches the transport's log or
// the audit trail. The helpers note every value they send and get. The service's
// own log is not checked: testutil discards it.
func TestOPAQUEGraphQLNothingLogged(t *testing.T) {
	audits := &auditStore{Store: memory.New()}
	e := newOpaqueEnv(t, true, func(s *setup) { s.Store = audits })
	spa := e.publicApp(e.tenant)
	e.signUp("ada@example.com")

	loginID, _ := e.start(e.client, "ada@example.com")
	wrong := pake.EncodeText(bytes.Repeat([]byte{0xfb}, sha256.Size))
	e.noteBinary("ke3", wrong)
	e.fails(e.finish(e.client, loginID, wrong), "invalid_credentials")
	access := e.signIn("ada@example.com")
	loginID, ke3 := e.startPublic(spa, "ada@example.com")
	e.ok(e.authorize(spa, M{"opaqueLoginId": loginID, "ke3": ke3}))

	id, record := e.registered("startOpaqueSwitch", e.startSwitch(access))
	e.ok(e.gql(access, finishOpaqueSwitchMutation, M{"registrationId": id, "record": record}))
	token := e.resetToken("ada@example.com")
	id, record = e.registered("startOpaqueReset", e.startReset(e.client, token))
	e.ok(e.gql("", finishOpaqueResetMutation, M{"token": token, "registrationId": id, "record": record}))

	logs, trail := e.logs.String(), audits.all()
	if !strings.Contains(logs, `"msg":"request"`) || trail == "" {
		t.Fatal("the log or the audit trail is empty, so the check would prove nothing")
	}
	for _, kind := range []string{"ke1", "ke2", "ke3", "registrationRequest", "registrationResponse", "record", "stored record",
		"loginId", "registrationId", "reset token"} {
		if len(e.seen[kind]) == 0 {
			t.Errorf("no %s was noted, so the check would prove nothing for it", kind)
		}
	}
	for kind, values := range e.seen {
		for _, v := range values {
			if v == "" {
				t.Fatalf("an empty %s was noted", kind)
			}
			if strings.Contains(logs, v) {
				t.Errorf("the log contains a %s: %q", kind, v)
			}
			if strings.Contains(trail, v) {
				t.Errorf("the audit trail contains a %s: %q", kind, v)
			}
		}
	}
}

// With no CHABI_OPAQUE_KEY every field is not_found, whoever asks and whatever
// the values of the arguments. So is authorize with an OPAQUE field.
func TestOPAQUEGraphQLOff(t *testing.T) {
	e := newOpaqueEnv(t, false, nil)
	_, access, _ := e.user(e.client, "ada@example.com")
	cid, secret, _ := strings.Cut(e.client, ":")
	for who, auth := range map[string]string{"the application": e.client, "nobody": "", "the root key": adminKey, "a user": access} {
		for _, f := range opaqueFields() {
			rows := map[string]M{"well formed": nil, "not base64url": {f.binary: "+/+/"}}
			if f.by == byApplication {
				rows = map[string]M{
					"well formed":    {"clientId": cid, "clientSecret": secret},
					"unknown client": {"clientId": "no-such-client", "clientSecret": "wrong"},
					"wrong secret":   {"clientId": cid, "clientSecret": "wrong"},
					"not base64url":  {"clientId": cid, "clientSecret": secret, f.binary: "+/+/"},
				}
			}
			for name, extra := range rows {
				r := e.gql(auth, f.doc, f.with(extra))
				if len(r.Errors) != 1 || r.codeAt(f.name) != "not_found" || r.at(f.name) != nil {
					t.Errorf("%s, %s, as %s: got %s, want not_found", f.name, name, who, r.Raw)
				}
			}
		}
	}

	spa := e.publicApp(e.tenant)
	for _, client := range []string{spa, "no-such-client"} {
		for _, in := range []M{
			{"opaqueLoginId": "chl_x"},
			{"ke3": "+/+/"},
			{"opaqueLoginId": "chl_x", "ke3": pake.EncodeText([]byte("x"))},
			{"opaqueLoginId": "chl_x", "email": "ada@example.com", "password": password},
		} {
			if r := e.authorize(client, in); len(r.Errors) != 1 || r.codeAt("authorize") != "not_found" || r.at("authorize") != nil {
				t.Errorf("authorize for %s with %v: got %s, want not_found", client, in, r.Raw)
			}
		}
	}
	// Without those fields, or with empty ones, it answers as before.
	e.redeem(spa, e.authorize(spa, M{"email": "ada@example.com", "password": password}), "ada@example.com")
	e.redeem(spa, e.authorize(spa, M{"opaqueLoginId": "", "ke3": "", "email": "ada@example.com", "password": password}), "ada@example.com")
	e.fails(e.authorize(spa, M{"email": "ada@example.com", "password": "not the password"}), "invalid_credentials")
}

// The rate limit comes first, whether OPAQUE is on or off.
func TestOPAQUEGraphQLThrottled(t *testing.T) {
	for _, on := range []bool{true, false} {
		e := newOpaqueEnv(t, on, nil)
		_, access, _ := e.user(e.client, "ada@example.com")
		fields := append(opaqueFields(), opaqueField{name: "authorize", doc: authorizeMutation,
			vars: M{"in": opaqueAuthorizeInput("no-such-client", M{"opaqueLoginId": "chl_x", "ke3": "+/+/"})}})
		for _, f := range fields {
			limited := *e.harness // a server of its own for each field, with a budget of one
			limited.srv = e.serve(func(s *setup) { s.API.Limiter = fixedLimiter(1) })
			if r := limited.gql(e.client, loginMutation, M{"email": "a@example.com", "password": "p"}); r.codeAt("login") != "invalid_credentials" {
				t.Fatalf("first request: %s", r.Raw)
			}
			for who, auth := range map[string]string{"nobody": "", "the application": e.client, "the root key": adminKey, "a user": access} {
				if r := limited.gql(auth, f.doc, f.vars); len(r.Errors) != 1 || r.codeAt(f.name) != "rate_limited" {
					t.Errorf("on=%v, %s, as %s: got %s, want rate_limited", on, f.name, who, r.Raw)
				}
			}
		}
	}
}

// With email verification required, the whole answer to the finish of a sign-up
// is the same for a new address and for one that has an account, and so is the
// answer to finishing again: only the random ID and the times differ, with the
// etag, which is a hash of the rest, and updatedAt is always createdAt.
func TestOPAQUEGraphQLSignUpAnswersAlike(t *testing.T) {
	e := newOpaqueEnv(t, true, func(s *setup) {
		opaque := s.Service
		s.Service = func(o *service.Options) {
			opaque(o)
			o.RequireEmailVerification = true
			// Every reading of the clock is later than the one before, as with a real one.
			base, reads := o.Clock, new(atomic.Int64)
			o.Clock = func() time.Time { return base().Add(time.Duration(reads.Add(1)) * 7 * time.Millisecond) }
		}
	})
	const email, field = "ada@example.com", "finishOpaqueRegister"
	finish := func(id, record string) result {
		return e.gql(e.client, finishOpaqueRegisterMutation, M{"registrationId": id, "record": record}, "X-Request-ID", "same-request")
	}
	// whole is everything in an answer but the date and the length.
	whole := func(r result, body string) string {
		header := r.Header.Clone()
		header.Del("Date")
		header.Del("Content-Length")
		return fmt.Sprint(r.Status, header, body)
	}
	var want, wantAgain, owner string
	for _, state := range []string{"new", "taken, not verified", "taken, verified"} {
		if state == "taken, verified" {
			msg, _ := e.env.Mail.Last(email)
			e.ok(e.gql("", `mutation($token: String!) { confirmEmail(token: $token) }`,
				M{"token": strings.Fields(msg.Body[strings.Index(msg.Body, "chv_"):])[0]}))
		}
		id, record := e.registration(email)
		r := e.ok(finish(id, record))
		userID, created, etag := r.str(field+".id"), r.str(field+".createdAt"), r.str(field+".etag")
		if created == "" || r.str(field+".updatedAt") != created {
			t.Errorf("%s: updatedAt is not createdAt: %s", state, r.Raw)
		}
		if userID == "" || userID == owner {
			t.Errorf("%s: the answer has no ID, or the account's: %s", state, r.Raw)
		}
		at, err := time.Parse(time.RFC3339Nano, created)
		if err != nil {
			t.Fatal(err)
		}
		if tag := service.ETag(&service.UserView{Fields: map[string]json.RawMessage{}, User: &domain.User{ID: userID, TenantID: e.tenant, Email: email, Name: "Ada",
			Status: domain.StatusActive, CreatedAt: at, UpdatedAt: at}}); etag != tag {
			t.Errorf("%s: the etag %s is not that of the user in the answer (%s)", state, etag, tag)
		}
		got := whole(r, strings.NewReplacer(userID, "ID", created, "TIME", r.str(field+".updatedAt"), "TIME",
			strings.Trim(etag, `"`), "ETAG").Replace(r.Raw))
		again := finish(id, record)
		if again.codeAt(field) != "invalid_input" || again.at(field) != nil {
			t.Errorf("%s: finishing again: got %s, want invalid_input", state, again.Raw)
		}
		gotAgain := whole(again, again.Raw)
		if owner == "" {
			owner, want, wantAgain = userID, got, gotAgain
		}
		if got != want {
			t.Errorf("%s: the finish answered\n%s\nwant, as for a new address,\n%s", state, got, want)
		}
		if gotAgain != wantAgain {
			t.Errorf("%s: finishing again answered\n%s\nwant, as for a new address,\n%s", state, gotAgain, wantAgain)
		}
	}
}
