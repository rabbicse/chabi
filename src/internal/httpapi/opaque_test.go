package httpapi_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/pake/paketest"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

const (
	opaqueLoginStart  = "/api/v1/auth/opaque/login/start"
	opaqueLoginFinish = "/api/v1/auth/opaque/login/finish"
	opaqueSignUpStart = "/api/v1/auth/opaque/register/start"
	opaqueSignUpEnd   = "/api/v1/auth/opaque/register/finish"
	opaqueResetStart  = "/api/v1/auth/opaque/reset/start"
	opaqueResetFinish = "/api/v1/auth/opaque/reset/finish"
	opaqueSwitchStart = "/api/v1/users/me/opaque/start"
	opaqueSwitchEnd   = "/api/v1/users/me/opaque/finish"
)

// stubPake and stubProof stand in for the OPAQUE protocol, which the core
// module cannot import.
type stubPake = paketest.Server

var stubProof = paketest.Proof

var (
	b64 = base64.RawURLEncoding.EncodeToString
	// testKE1 encodes to a "_" in base64url ("/" in the standard alphabet),
	// and its length needs padding.
	testKE1 = append([]byte("ke1:"), 0xfb, 0xff, 0xbf)
	// regRequest likewise.
	regRequest = append([]byte("reg1:"), 0xfb, 0xff, 0xbf)
)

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

// opaqueHarness is a server with OPAQUE on (or off), MFA available and one
// tenant with a confidential application.
type opaqueHarness struct {
	*harness
	logs     *logBuffer
	audits   *auditStore
	tenantID string
	client   string
	seen     map[string][]string // by kind, values that must never be logged or audited
}

func newOPAQUEHarness(t *testing.T, on bool, mod func(*httpapi.Config)) *opaqueHarness {
	t.Helper()
	return newOPAQUEHarnessWith(t, on, nil, mod)
}

// newOPAQUEHarnessWith is newOPAQUEHarness with more service options.
func newOPAQUEHarnessWith(t *testing.T, on bool, opt func(*service.Options), mod func(*httpapi.Config)) *opaqueHarness {
	t.Helper()
	st := &auditStore{Store: memory.New()}
	env := testutil.NewEnv(t, st, func(o *service.Options) {
		o.MFAKey = strings.Repeat("m", 32)
		if on {
			o.OPAQUE, o.OPAQUEKey = stubPake{}, bytes.Repeat([]byte{7}, 32)
		}
		if opt != nil {
			opt(o)
		}
	})
	h := &opaqueHarness{harness: &harness{t: t, env: env}, logs: &logBuffer{}, audits: st, seen: map[string][]string{}}
	cfg := httpapi.Config{AdminKey: adminKey, Version: "test"}
	if mod != nil {
		mod(&cfg)
	}
	h.srv = httptest.NewServer(httpapi.New(env.Svc, cfg, slog.New(slog.NewJSONHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))))
	t.Cleanup(h.srv.Close)
	h.tenantID, h.client = h.tenant("acme")
	return h
}

// note remembers values of a kind that must never reach the log or the audit
// trail.
func (h *opaqueHarness) note(kind string, values ...string) {
	h.seen[kind] = append(h.seen[kind], values...)
}

// noteBinary is note for a protocol message or a record, sent or received as
// text, in the forms of loggedForms.
func (h *opaqueHarness) noteBinary(kind, text string) {
	h.t.Helper()
	b, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		h.t.Fatalf("%s %q is not base64url without padding: %v", kind, text, err)
	}
	h.note(kind, loggedForms(b)...)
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

// checkNothingLogged fails if any value noted appears in the log or the audit
// trail, or if no value was noted of kinds or of a kind that every sign-in and
// registration has.
func (h *opaqueHarness) checkNothingLogged(kinds ...string) {
	h.t.Helper()
	logs, trail := h.logs.String(), h.audits.all()
	if !strings.Contains(logs, `"msg":"request"`) || trail == "" {
		h.t.Fatal("the log or the audit trail is empty, so the check would prove nothing")
	}
	for _, kind := range append(kinds, "ke1", "ke2", "ke3", "registration_request", "registration_response", "record", "stored record", "login_id", "registration_id") {
		if len(h.seen[kind]) == 0 {
			h.t.Errorf("no %s was noted, so the check would prove nothing for it", kind)
		}
	}
	for kind, values := range h.seen {
		for _, v := range values {
			if v == "" {
				h.t.Fatalf("an empty %s was noted", kind)
			}
			if strings.Contains(logs, v) {
				h.t.Errorf("the log contains a %s: %q", kind, v)
			}
			if strings.Contains(trail, v) {
				h.t.Errorf("the audit trail contains a %s: %q", kind, v)
			}
		}
	}
}

// registration runs the first step of a registration at path with body, and
// returns the registration_id and the record the client would upload.
func (h *opaqueHarness) registration(path, bearer string, body M) (id, record string) {
	h.t.Helper()
	body["registration_request"] = b64(regRequest)
	r := h.expect(h.do("POST", path, bearer, body), 200, "")
	id, resp := r.get(h.t, "registration_id"), r.get(h.t, "registration_response")
	if id == "" || strings.Contains(resp, "=") || !strings.Contains(r.Raw, `"expires_in":300`) {
		h.t.Fatalf("registration start: %s", r.Raw)
	}
	raw, err := base64.RawURLEncoding.DecodeString(resp)
	credID, ok := bytes.CutPrefix(raw, []byte("reg2:"))
	if err != nil || !ok {
		h.t.Fatalf("registration_response is not the server's answer: %s", r.Raw)
	}
	record = b64(append([]byte("rec:"), credID...))
	h.note("registration_id", id)
	h.noteBinary("registration_request", b64(regRequest))
	h.noteBinary("registration_response", resp)
	h.noteBinary("record", record)
	h.noteBinary("stored record", b64(append([]byte("stored:"), credID...)))
	return id, record
}

// signUp registers email with OPAQUE and returns the user's ID.
func (h *opaqueHarness) signUp(email string) string {
	h.t.Helper()
	id, record := h.registration(opaqueSignUpStart, h.client, M{"email": email, "name": "Ada"})
	u := h.expect(h.do("POST", opaqueSignUpEnd, h.client, M{"registration_id": id, "record": record}), 201, "")
	if strings.Contains(u.Raw, "opaque") || strings.Contains(u.Raw, "stored:") {
		h.t.Fatalf("the new user shows credential material: %s", u.Raw)
	}
	return u.get(h.t, "id")
}

// start sends the first sign-in request and returns the login_id and the
// proof the client works out from ke2.
func (h *opaqueHarness) start(email string) (loginID, ke3 string) {
	h.t.Helper()
	r := h.expect(h.do("POST", opaqueLoginStart, h.client, M{"email": email, "ke1": b64(testKE1)}), 200, "")
	loginID, ke2 := r.get(h.t, "login_id"), r.get(h.t, "ke2")
	if loginID == "" || strings.Contains(ke2, "=") || !strings.Contains(r.Raw, `"expires_in":120`) {
		h.t.Fatalf("login start: %s", r.Raw)
	}
	raw, err := base64.RawURLEncoding.DecodeString(ke2)
	record, ok := bytes.CutPrefix(raw, []byte("ke2:"))
	if err != nil || !ok {
		h.t.Fatalf("ke2 is not the server's answer: %s", r.Raw)
	}
	ke3 = b64(stubProof(record, testKE1))
	h.note("login_id", loginID)
	h.noteBinary("ke1", b64(testKE1))
	h.noteBinary("ke2", ke2)
	h.noteBinary("ke3", ke3)
	return loginID, ke3
}

func (h *opaqueHarness) finish(loginID, ke3 string) response {
	return h.do("POST", opaqueLoginFinish, h.client, M{"login_id": loginID, "ke3": ke3})
}

// signIn signs email in with OPAQUE and returns the access token.
func (h *opaqueHarness) signIn(email string) string {
	h.t.Helper()
	r := h.expect(h.finish(h.start(email)), 200, "")
	if r.get(h.t, "access_token") == "" || !strings.Contains(r.Raw, `"user":{"id":"`) {
		h.t.Fatalf("login finish: %s", r.Raw)
	}
	return r.get(h.t, "access_token")
}

// Sign-up, sign-in and the answers to a sign-in that cannot finish, over REST.
func TestOPAQUESignUpAndSignIn(t *testing.T) {
	h := newOPAQUEHarness(t, true, nil)
	h.signUp("ada@example.com")
	access := h.signIn("ada@example.com")
	h.expect(h.do("GET", "/api/v1/users/me", access, nil), 200, "")

	// The password route has nothing to check for this user.
	h.expect(h.do("POST", "/api/v1/auth/login", h.client, M{"email": "ada@example.com", "password": password}), 401, "invalid_credentials")

	// A login works once; a wrong proof, an unknown login and an unknown
	// email all answer as a wrong password does.
	loginID, ke3 := h.start("ada@example.com")
	h.expect(h.finish(loginID, ke3), 200, "")
	h.expect(h.finish(loginID, ke3), 401, "invalid_credentials")
	loginID, _ = h.start("ada@example.com")
	h.expect(h.finish(loginID, b64(bytes.Repeat([]byte{1}, sha256.Size))), 401, "invalid_credentials")
	h.expect(h.finish("chl_unknown", ke3), 401, "invalid_credentials")
	loginID, ke3 = h.start("nobody@example.com")
	h.expect(h.finish(loginID, ke3), 401, "invalid_credentials")

	// Another application's credentials, or none, cannot use the login.
	_, other := h.tenant("other")
	loginID, ke3 = h.start("ada@example.com")
	h.expect(h.do("POST", opaqueLoginFinish, "", M{"login_id": loginID, "ke3": ke3}), 401, "invalid_client")
	h.expect(h.do("POST", opaqueLoginFinish, other, M{"login_id": loginID, "ke3": ke3}), 401, "invalid_credentials")
	h.expect(h.do("POST", opaqueLoginStart, "", M{"email": "ada@example.com", "ke1": b64(testKE1)}), 401, "invalid_client")

	// A malformed ke1 is the client's mistake; a taken email at sign-up is
	// reported as at /auth/register.
	h.expect(h.do("POST", opaqueLoginStart, h.client, M{"email": "ada@example.com", "ke1": b64([]byte("not ke1"))}), 400, "invalid_input")
	id, record := h.registration(opaqueSignUpStart, h.client, M{"email": "ada@example.com"})
	h.expect(h.do("POST", opaqueSignUpEnd, h.client, M{"registration_id": id, "record": record}), 409, "email_taken")
	h.expect(h.do("POST", opaqueSignUpEnd, h.client, M{"registration_id": "wrong", "record": record}), 400, "invalid_input")
	h.expect(h.do("POST", opaqueSignUpStart, h.client, M{"email": "not an email", "registration_request": b64(regRequest)}), 400, "validation_failed")
	h.checkNothingLogged()
}

// The account lock is checked, and each attempt counted, at the start.
func TestOPAQUELockedAtStart(t *testing.T) {
	h := newOPAQUEHarness(t, true, nil)
	h.signUp("ada@example.com")
	for range 3 { // MaxFailedLogins in testutil
		h.start("ada@example.com")
	}
	r := h.expect(h.do("POST", opaqueLoginStart, h.client, M{"email": "ada@example.com", "ke1": b64(testKE1)}), 423, "account_locked")
	if r.Header.Get("Retry-After") == "" || len(r.Body.Data) != 0 {
		t.Fatalf("a locked start must answer only the lock: %s", r.Raw)
	}
}

// A registration start for an existing user is a password guess too: a
// locked user gets 423 account_locked at reset/start and at the switch start.
func TestOPAQUERegistrationStartsLocked(t *testing.T) {
	h := newOPAQUEHarness(t, true, nil)
	_, access, _ := h.user(h.client, "ada@example.com")
	h.expect(h.do("POST", "/api/v1/auth/password/forgot", h.client, M{"email": "ada@example.com"}), 202, "")
	msg, ok := h.env.Mail.Last("ada@example.com")
	if !ok || !strings.Contains(msg.Body, "chp_") {
		t.Fatal("no reset email")
	}
	token := strings.Fields(msg.Body[strings.Index(msg.Body, "chp_"):])[0]
	for range 3 { // MaxFailedLogins in testutil
		h.expect(h.do("POST", opaqueResetStart, h.client, M{"token": token, "registration_request": b64(regRequest)}), 200, "")
	}
	for _, r := range []response{
		h.do("POST", opaqueResetStart, h.client, M{"token": token, "registration_request": b64(regRequest)}),
		h.do("POST", opaqueSwitchStart, access, M{"registration_request": b64(regRequest)}),
	} {
		h.expect(r, 423, "account_locked")
		if r.Header.Get("Retry-After") == "" || len(r.Body.Data) != 0 {
			t.Fatalf("a locked start must answer only the lock: %s", r.Raw)
		}
	}
}

// MFA follows the proof exactly as it follows a password.
func TestOPAQUEMFAAfterTheProof(t *testing.T) {
	h := newOPAQUEHarness(t, true, nil)
	h.signUp("ada@example.com")
	access := h.signIn("ada@example.com")
	setup := h.expect(h.do("POST", mfaPath+"/totp", access, M{}), 200, "")
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(setup.get(t, "secret"))
	if err != nil || len(secret) == 0 {
		t.Fatalf("no usable TOTP secret: %s", setup.Raw)
	}
	code := func() string { return testutil.TOTP(h.env.Clock, secret) }
	h.expect(h.do("POST", mfaPath+"/totp/confirm", access, M{"mfa_code": code()}), 200, "")
	h.env.Clock.Advance(time.Minute)

	r := h.expect(h.finish(h.start("ada@example.com")), 401, "mfa_required")
	token := r.Body.Error.Details["mfa_token"]
	if token == "" || len(r.Body.Data) != 0 {
		t.Fatalf("want only an mfa_token: %s", r.Raw)
	}
	h.expect(h.do("POST", "/api/v1/auth/login/mfa", h.client, M{"mfa_token": token, "mfa_code": code()}), 200, "")
}

// Switching (signed in, recently) and resetting with a reset token.
func TestOPAQUESwitchAndReset(t *testing.T) {
	h := newOPAQUEHarness(t, true, nil)
	_, access, _ := h.user(h.client, "ada@example.com") // a password user
	id, record := h.registration(opaqueSwitchStart, access, M{})
	h.expect(h.do("POST", opaqueSwitchEnd, access, M{"registration_id": id, "record": record}), 204, "")
	h.expect(h.do("POST", "/api/v1/auth/login", h.client, M{"email": "ada@example.com", "password": password}), 401, "invalid_credentials")
	access = h.signIn("ada@example.com")
	h.expect(h.do("POST", opaqueSwitchEnd, access, M{"registration_id": id, "record": record}), 400, "invalid_input")

	// Only a recent sign-in may switch.
	h.env.Clock.Advance(service.RecentSignIn + time.Second)
	h.expect(h.do("POST", opaqueSwitchStart, access, M{"registration_request": b64(regRequest)}), 401, "recent_sign_in_required")
	h.expect(h.do("POST", opaqueSwitchStart, "", M{"registration_request": b64(regRequest)}), 401, "unauthenticated")

	// A reset: the registration is bound to the token it started with.
	h.expect(h.do("POST", "/api/v1/auth/password/forgot", h.client, M{"email": "ada@example.com"}), 202, "")
	msg, ok := h.env.Mail.Last("ada@example.com")
	if !ok || !strings.Contains(msg.Body, "chp_") {
		t.Fatal("no reset email")
	}
	token := strings.Fields(msg.Body[strings.Index(msg.Body, "chp_"):])[0]
	h.expect(h.do("POST", opaqueResetStart, "", M{"token": token, "registration_request": b64(regRequest)}), 401, "invalid_client")
	// The start reads the token, to answer for its user.
	h.expect(h.do("POST", opaqueResetStart, h.client, M{"token": "chp_made-up", "registration_request": b64(regRequest)}), 400, "invalid_verification_token")
	id, record = h.registration(opaqueResetStart, h.client, M{"token": token})
	h.expect(h.do("POST", opaqueResetFinish, "", M{"token": "chp_another", "registration_id": id, "record": record}), 400, "invalid_input")
	h.expect(h.do("POST", opaqueResetFinish, "", M{"token": token, "registration_id": id, "record": record}), 204, "")
	h.expect(h.do("POST", opaqueResetFinish, "", M{"token": token, "registration_id": id, "record": record}), 400, "invalid_verification_token")
	h.expect(h.do("POST", opaqueResetStart, h.client, M{"token": token, "registration_request": b64(regRequest)}), 400, "invalid_verification_token")
	if r := h.do("GET", "/api/v1/users/me", access, nil); r.Status != 401 {
		t.Fatalf("a session from before the reset still works: %d", r.Status)
	}
	h.signIn("ada@example.com")
	h.note("reset token", token)
	h.checkNothingLogged("reset token")
}

// The authorization request takes opaque_login_id and ke3 in place of email
// and password, and refuses a request that mixes them or sends half a pair.
func TestAuthorizeWithOPAQUE(t *testing.T) {
	h := newOPAQUEHarness(t, true, nil)
	spa := h.expect(h.do("POST", "/api/v1/tenants/"+h.tenantID+"/applications", adminKey,
		M{"name": "spa", "type": "public", "redirect_uris": []string{redirectURI}, "allowed_origins": []string{"https://app.example.com"}}), 201, "")
	spaID := spa.get(t, "client_id")
	h.signUp("ada@example.com")
	start := func() (string, string) {
		t.Helper()
		r := h.expect(h.do("POST", opaqueLoginStart, "", M{"client_id": spaID, "email": "ada@example.com", "ke1": b64(testKE1)}), 200, "")
		raw, _ := base64.RawURLEncoding.DecodeString(r.get(t, "ke2"))
		return r.get(t, "login_id"), b64(stubProof(raw[len("ke2:"):], testKE1))
	}
	body := func(kv ...string) M {
		m := M{}
		for k, v := range authParams(spaID) {
			m[k] = v[0]
		}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}

	loginID, ke3 := start()
	for _, b := range []M{
		body("opaque_login_id", loginID, "ke3", ke3, "email", "ada@example.com", "password", password),
		body("opaque_login_id", loginID, "ke3", ke3, "email", "ada@example.com"),
		body("opaque_login_id", loginID, "ke3", ke3, "mfa_token", "x", "mfa_code", "000000"),
		body("opaque_login_id", loginID, "ke3", ke3, "enrollment_token", "x", "mfa_code", "000000"),
		body("opaque_login_id", loginID, "ke3", ke3, "enrollment_token", "x"),
		body("opaque_login_id", loginID),
		body("ke3", ke3),
		body("opaque_login_id", loginID, "password", password),
		body("ke3", ke3, "email", "ada@example.com", "password", password),
	} {
		h.expect(h.authorize(b), 400, "invalid_input")
	}
	// None of those used the login up.
	code := h.expect(h.authorize(body("opaque_login_id", loginID, "ke3", ke3)), 200, "").get(t, "code")
	if status, tok := h.token(exchange(spaID, code), ""); status != 200 || tok["access_token"] == nil {
		t.Fatalf("token response: %d %v", status, tok)
	}
	h.expect(h.authorize(body("opaque_login_id", loginID, "ke3", ke3)), 401, "invalid_credentials")
	h.expect(h.authorize(body("opaque_login_id", loginID, "ke3", "a+b/")), 400, "invalid_input")
	// The password fields still work as before.
	h.expect(h.authorize(body("email", "ada@example.com", "password", password)), 401, "invalid_credentials")
}

// The OPAQUE routes that take application credentials refuse a request from
// an origin the application does not allow, as /api/v1/auth/login does.
func TestOPAQUERoutesCheckTheOrigin(t *testing.T) {
	h := newOPAQUEHarness(t, true, nil)
	spa := h.expect(h.do("POST", "/api/v1/tenants/"+h.tenantID+"/applications", adminKey,
		M{"name": "spa", "type": "public", "allowed_origins": []string{"https://app.example.com"}}), 201, "")
	spaID := spa.get(t, "client_id")
	h.expect(h.do("POST", "/api/v1/auth/login", "", M{"client_id": spaID, "email": "ada@example.com", "password": password},
		"Origin", "https://evil.example"), 403, "origin_not_allowed")

	checked := 0
	for _, rq := range opaqueRequests("app") {
		if rq.auth != "app" {
			continue
		}
		checked++
		body := M{"client_id": spaID}
		for k, v := range rq.body {
			body[k] = v
		}
		bad := h.expect(h.do("POST", rq.path, "", body, "Origin", "https://evil.example"), 403, "origin_not_allowed")
		if bad.Header.Get("Access-Control-Allow-Origin") != "" {
			t.Errorf("%s: a foreign origin may read the response", rq.path)
		}
		if r := h.do("POST", rq.path, "", body, "Origin", "https://app.example.com"); r.Status == 403 {
			t.Errorf("%s refuses an allowed origin: %s", rq.path, r.Raw)
		}
	}
	if checked != 7 {
		t.Fatalf("checked %d routes, want the 7 that take application credentials", checked)
	}
}

// A sign-in started for one application cannot be finished at the
// authorization endpoint by another application of the same tenant, and the
// attempt uses the login up.
func TestAuthorizeWithOPAQUEOfAnotherApplication(t *testing.T) {
	h := newOPAQUEHarness(t, true, nil)
	spa := func(name string) string {
		t.Helper()
		return h.expect(h.do("POST", "/api/v1/tenants/"+h.tenantID+"/applications", adminKey,
			M{"name": name, "type": "public", "redirect_uris": []string{redirectURI}}), 201, "").get(t, "client_id")
	}
	x, y := spa("x"), spa("y")
	h.signUp("ada@example.com")
	start := func(clientID string) (string, string) {
		t.Helper()
		r := h.expect(h.do("POST", opaqueLoginStart, "", M{"client_id": clientID, "email": "ada@example.com", "ke1": b64(testKE1)}), 200, "")
		raw, _ := base64.RawURLEncoding.DecodeString(r.get(t, "ke2"))
		return r.get(t, "login_id"), b64(stubProof(raw[len("ke2:"):], testKE1))
	}
	body := func(clientID, loginID, ke3 string) M {
		m := M{"opaque_login_id": loginID, "ke3": ke3}
		for k, v := range authParams(clientID) {
			m[k] = v[0]
		}
		return m
	}

	loginID, ke3 := start(x)
	h.expect(h.authorize(body(y, loginID, ke3)), 401, "invalid_credentials")
	h.expect(h.authorize(body(x, loginID, ke3)), 401, "invalid_credentials")
	// The application that started a sign-in can finish it.
	loginID, ke3 = start(x)
	h.expect(h.authorize(body(x, loginID, ke3)), 200, "")
}

// opaqueRequests is a well-formed body for every OPAQUE route, and the name of
// its binary field. An auth of "bearer" marks the routes that take an access
// token instead of application credentials.
func opaqueRequests(client string) []struct {
	path, auth string
	body       M
	binary     string
} {
	return []struct {
		path, auth string
		body       M
		binary     string
	}{
		{opaqueLoginStart, client, M{"email": "ada@example.com", "ke1": b64(testKE1)}, "ke1"},
		{opaqueLoginFinish, client, M{"login_id": "chl_x", "ke3": b64(bytes.Repeat([]byte{0xfb}, 32))}, "ke3"},
		{opaqueSignUpStart, client, M{"email": "ada@example.com", "registration_request": b64(regRequest)}, "registration_request"},
		{opaqueSignUpEnd, client, M{"registration_id": "x", "record": b64([]byte("rec:\xfb\xff"))}, "record"},
		{opaqueInviteStart, client, M{"token": "chi_x", "registration_request": b64(regRequest)}, "registration_request"},
		{opaqueInviteEnd, client, M{"token": "chi_x", "registration_id": "x", "record": b64([]byte("rec:\xfb\xff"))}, "record"},
		{opaqueResetStart, client, M{"token": "chp_x", "registration_request": b64(regRequest)}, "registration_request"},
		{opaqueResetFinish, "", M{"token": "chp_x", "registration_id": "x", "record": b64([]byte("rec:\xfb\xff"))}, "record"},
		{opaqueSwitchStart, "bearer", M{"registration_request": b64(regRequest)}, "registration_request"},
		{opaqueSwitchEnd, "bearer", M{"registration_id": "x", "record": b64([]byte("rec:\xfb\xff"))}, "record"},
	}
}

// With no CHABI_OPAQUE_KEY, every OPAQUE route answers 404 not_found, whatever
// the request, as if it did not exist.
func TestOPAQUERoutesAreOffWithoutAKey(t *testing.T) {
	h := newOPAQUEHarness(t, false, nil)
	_, access, _ := h.user(h.client, "ada@example.com")
	for _, rq := range opaqueRequests(h.client) {
		auth := rq.auth
		if auth == "bearer" {
			auth = access
		}
		h.expect(h.do("POST", rq.path, auth, rq.body), 404, "not_found")
		h.expect(h.do("POST", rq.path, "", M{rq.binary: "+/+/"}), 404, "not_found")
		h.expect(h.do("POST", rq.path, "", "not json"), 404, "not_found")
	}
	for _, b := range []M{
		{"opaque_login_id": "chl_x", "ke3": b64([]byte("x"))},
		{"opaque_login_id": "chl_x", "ke3": "+/+/"},
		{"opaque_login_id": "chl_x", "email": "ada@example.com", "password": password},
	} {
		for k, v := range authParams(h.client) {
			b[k] = v[0]
		}
		h.expect(h.authorize(b), 404, "not_found")
	}
}

// Every binary field is base64url, padding optional; the standard alphabet
// and anything else are refused before the request goes any further.
func TestOPAQUEBase64(t *testing.T) {
	h := newOPAQUEHarness(t, true, nil)
	h.signUp("ada@example.com")
	// A ke3 that is not base64url is refused before the login is looked up,
	// so it does not use the login up.
	loginID, ke3 := h.start("ada@example.com")
	h.expect(h.finish(loginID, "a+b/"), 400, "invalid_input")
	h.expect(h.finish(loginID, ke3), 200, "")

	padded := base64.URLEncoding.EncodeToString(testKE1)
	if !strings.HasSuffix(padded, "==") || !strings.ContainsAny(padded, "-_") {
		t.Fatal("testKE1 does not exercise padding and the URL alphabet")
	}
	for _, ke1 := range []string{b64(testKE1), padded} {
		r := h.expect(h.do("POST", opaqueLoginStart, h.client, M{"email": "ada@example.com", "ke1": ke1}), 200, "")
		if strings.Contains(r.get(t, "ke2"), "=") {
			t.Fatalf("ke2 is padded: %s", r.Raw)
		}
	}

	_, access, _ := h.user(h.client, "bob@example.com")
	std := base64.StdEncoding.EncodeToString(testKE1)
	for _, rq := range opaqueRequests(h.client) {
		auth := rq.auth
		if auth == "bearer" {
			auth = access
		}
		for _, bad := range []string{
			std,                         // the standard alphabet, padded
			strings.TrimRight(std, "="), // and unpadded
			padded[:len(padded)-1],      // padding cut short
			padded + "=",                // too much padding
			b64(testKE1)[:2] + "\n" + b64(testKE1)[2:], // a line break
			b64(testKE1)[:2] + "=" + b64(testKE1)[2:],  // padding in the middle
		} {
			body := M{}
			for k, v := range rq.body {
				body[k] = v
			}
			body[rq.binary] = bad
			r := h.expect(h.do("POST", rq.path, auth, body), 400, "invalid_input")
			if !strings.Contains(r.Body.Error.Message, rq.binary) {
				t.Errorf("%s: the error does not name the field: %s", rq.path, r.Raw)
			}
		}
	}
}

// Every OPAQUE route is rate limited before anything is checked, as the
// routes they mirror are.
func TestOPAQUERoutesAreRateLimited(t *testing.T) {
	for _, rq := range opaqueRequests("") {
		h := newOPAQUEHarness(t, true, func(c *httpapi.Config) { c.Limiter = ratelimit.New(1, 4) })
		limited := false
		for range 5 {
			r := h.do("POST", rq.path, "", M{})
			limited = limited || r.Status == 429 && r.code() == "rate_limited" && r.Header.Get("Retry-After") != ""
		}
		if !limited {
			t.Errorf("%s is not rate limited", rq.path)
		}
	}
}

// With email verification required, the whole answer to the finish of a sign-up
// is the same for a new address and for one that has an account, and so is the
// answer to finishing again: only the random ID and the times differ, and
// updated_at is always created_at.
func TestOPAQUESignUpAnswersAlike(t *testing.T) {
	st := &auditStore{Store: memory.New()}
	env := testutil.NewEnv(t, st, func(o *service.Options) {
		o.OPAQUE, o.OPAQUEKey = stubPake{}, bytes.Repeat([]byte{7}, 32)
		o.RequireEmailVerification = true
		// Every reading of the clock is later than the one before, as with a real one.
		base, reads := o.Clock, new(atomic.Int64)
		o.Clock = func() time.Time { return base().Add(time.Duration(reads.Add(1)) * 7 * time.Millisecond) }
	})
	h := &opaqueHarness{harness: &harness{t: t, env: env}, logs: &logBuffer{}, audits: st, seen: map[string][]string{}}
	h.srv = httptest.NewServer(httpapi.New(env.Svc, httpapi.Config{AdminKey: adminKey, Version: "test"}, testutil.Logger()))
	t.Cleanup(h.srv.Close)
	h.tenantID, h.client = h.tenant("acme")

	const email = "ada@example.com"
	finish := func(id, record string) response {
		return h.do("POST", opaqueSignUpEnd, h.client, M{"registration_id": id, "record": record}, "X-Request-ID", "same-request")
	}
	// whole is everything in an answer but the date and the length.
	whole := func(r response, body string) string {
		header := r.Header.Clone()
		header.Del("Date")
		header.Del("Content-Length")
		return fmt.Sprint(r.Status, header, body)
	}
	var want, wantAgain, owner string
	for _, state := range []string{"new", "taken, not verified", "taken, verified"} {
		if state == "taken, verified" {
			msg, _ := env.Mail.Last(email)
			h.expect(h.do("POST", "/api/v1/auth/email-verification/confirm", "",
				M{"token": strings.Fields(msg.Body[strings.Index(msg.Body, "chv_"):])[0]}), 204, "")
		}
		id, record := h.registration(opaqueSignUpStart, h.client, M{"email": email, "name": "Ada"})
		r := h.expect(finish(id, record), 201, "")
		userID, created := r.get(t, "id"), r.get(t, "created_at")
		if created == "" || r.get(t, "updated_at") != created {
			t.Errorf("%s: updated_at is not created_at: %s", state, r.Raw)
		}
		if userID == "" || userID == owner {
			t.Errorf("%s: the answer has no ID, or the account's: %s", state, r.Raw)
		}
		got := whole(r, strings.NewReplacer(userID, "ID", created, "TIME", r.get(t, "updated_at"), "TIME").Replace(r.Raw))
		again := h.expect(finish(id, record), 400, "invalid_input")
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
