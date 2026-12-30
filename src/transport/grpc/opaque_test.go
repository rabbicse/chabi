package grpcapi_test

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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/pake/paketest"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// withOPAQUE turns OPAQUE on, with a stand-in for the protocol, or leaves it
// off, next to whatever a setup already configures. MaxFailedLogins stays what
// the setup had, 3 in testutil.
func withOPAQUE(on bool) func(*setup) {
	return func(s *setup) {
		prev := s.service
		s.service = func(o *service.Options) {
			if prev != nil {
				prev(o)
			}
			o.MFAKey = strings.Repeat("m", 32)
			if on {
				o.OPAQUE, o.OPAQUEKey = paketest.Server{}, bytes.Repeat([]byte{7}, 32)
			}
		}
	}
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
func (h *harness) note(kind string, values ...string) {
	h.seen[kind] = append(h.seen[kind], values...)
}

// noteBinary is note for a protocol message or a record, in the forms of
// loggedForms.
func (h *harness) noteBinary(kind string, b []byte) { h.note(kind, loggedForms(b)...) }

// loggedForms are the ways a protocol message or a record could show in the log
// or the audit trail: base64url, standard base64 (how a JSON log writes a
// []byte), hex, decimal (%v of a []byte), the raw bytes, and a string of them as
// JSON writes it, where each byte that is not UTF-8 is U+FFFD, itself or as an
// escape. The base64 forms have no padding, so a search finds the padded forms
// too.
func loggedForms(b []byte) []string {
	raw := string(b)
	quoted := strconv.Quote(raw) // %q; a protobuf message as text differs in a few bytes (7 is \x07 there, \a here)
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

// startedRegistration is the answer of every RPC that starts a registration.
type startedRegistration interface {
	GetRegistrationId() string
	GetRegistrationResponse() []byte
	GetExpiresIn() int64
}

// registered reads r and returns the registration ID and the record the client
// would upload.
func (h *harness) registered(r startedRegistration) (id string, record []byte) {
	h.t.Helper()
	record, ok := paketest.Upload(r.GetRegistrationResponse())
	if !ok || r.GetRegistrationId() == "" || r.GetExpiresIn() != 300 {
		h.t.Fatalf("not a registration: %v", r)
	}
	h.note("registration_id", r.GetRegistrationId())
	h.noteBinary("registration_request", paketest.RegistrationRequest())
	h.noteBinary("registration_response", r.GetRegistrationResponse())
	h.noteBinary("record", record)
	stored, err := paketest.Server{}.CheckRecord(record)
	if err != nil {
		h.t.Fatalf("the record would be refused: %v", err)
	}
	h.noteBinary("stored record", stored)
	return r.GetRegistrationId(), record
}

// opaqueRegistration starts a sign-up.
func (h *harness) opaqueRegistration(c client, email string) (id string, record []byte) {
	h.t.Helper()
	return h.registered(must(h.auth.StartOPAQUERegister(h.basic(c), &chabipb.StartOPAQUERegisterRequest{
		Email: email, Name: "Ada", RegistrationRequest: paketest.RegistrationRequest()}))(h.t))
}

func (h *harness) startReset(ctx context.Context, token string) (*chabipb.StartOPAQUEResetResponse, error) {
	return h.auth.StartOPAQUEReset(ctx, &chabipb.StartOPAQUEResetRequest{
		Token: token, RegistrationRequest: paketest.RegistrationRequest()})
}

func (h *harness) startSwitch(ctx context.Context) (*chabipb.StartOPAQUESwitchResponse, error) {
	return h.account.StartOPAQUESwitch(ctx, &chabipb.StartOPAQUESwitchRequest{RegistrationRequest: paketest.RegistrationRequest()})
}

// resetToken asks for a password reset and reads the token from the email.
func (h *harness) resetToken(c client, email string) string {
	h.t.Helper()
	must(h.auth.ForgotPassword(h.basic(c), &chabipb.ForgotPasswordRequest{Email: email}))(h.t)
	msg, ok := h.env.Mail.Last(email)
	if !ok || !strings.Contains(msg.Body, "chp_") {
		h.t.Fatal("no reset email")
	}
	token := strings.Fields(msg.Body[strings.Index(msg.Body, "chp_"):])[0]
	h.note("reset token", token)
	return token
}

// opaqueSignUp registers email with OPAQUE and returns the user's ID.
func (h *harness) opaqueSignUp(c client, email string) string {
	h.t.Helper()
	id, record := h.opaqueRegistration(c, email)
	r := must(h.auth.FinishOPAQUERegister(h.basic(c), &chabipb.FinishOPAQUERegisterRequest{RegistrationId: id, Record: record}))(h.t)
	if u := r.GetUser(); u.GetId() == "" || u.GetEmail() != email || u.GetName() != "Ada" {
		h.t.Fatalf("not the user who signed up: %v", r)
	}
	if text := r.String(); strings.Contains(text, "opaque") || strings.Contains(text, "stored:") {
		h.t.Fatalf("the new user shows credential material: %s", text)
	}
	return r.GetUser().GetId()
}

// opaqueStart sends the first sign-in request and returns the login ID and the
// proof the client works out from ke2, which must be the raw bytes.
func (h *harness) opaqueStart(ctx context.Context, email string) (loginID string, ke3 []byte) {
	h.t.Helper()
	return h.opaqueStarted(must(h.auth.StartOPAQUELogin(ctx, &chabipb.StartOPAQUELoginRequest{Email: email, Ke1: paketest.KE1()}))(h.t))
}

// opaqueStartPublic is opaqueStart for the public application spa.
func (h *harness) opaqueStartPublic(spa, email string) (loginID string, ke3 []byte) {
	h.t.Helper()
	return h.opaqueStarted(must(h.auth.StartOPAQUELogin(h.ctx(), &chabipb.StartOPAQUELoginRequest{
		ClientId: spa, Email: email, Ke1: paketest.KE1()}))(h.t))
}

func (h *harness) opaqueStarted(r *chabipb.StartOPAQUELoginResponse) (loginID string, ke3 []byte) {
	h.t.Helper()
	ke3, ok := paketest.KE3(r.GetKe2(), paketest.KE1())
	if !ok || r.GetLoginId() == "" || r.GetExpiresIn() != 120 {
		h.t.Fatalf("not a started sign-in: %v", r)
	}
	h.note("login_id", r.GetLoginId())
	h.noteBinary("ke1", paketest.KE1())
	h.noteBinary("ke2", r.GetKe2())
	h.noteBinary("ke3", ke3)
	return r.GetLoginId(), ke3
}

func (h *harness) opaqueFinish(c client, loginID string, ke3 []byte) (*chabipb.FinishOPAQUELoginResponse, error) {
	return h.auth.FinishOPAQUELogin(h.basic(c), &chabipb.FinishOPAQUELoginRequest{LoginId: loginID, Ke3: ke3})
}

// opaqueSignIn signs email in with OPAQUE.
func (h *harness) opaqueSignIn(c client, email string) *chabipb.Tokens {
	h.t.Helper()
	loginID, ke3 := h.opaqueStart(h.basic(c), email)
	r := must(h.opaqueFinish(c, loginID, ke3))(h.t)
	if r.GetUser().GetEmail() != email || r.GetTokens().GetRefreshToken() == "" {
		h.t.Fatalf("sign in: %v", r)
	}
	return r.GetTokens()
}

// opaqueAuthorize sends an authorization request for the public application
// clientID, with the credentials that f sets and no others.
func (h *harness) opaqueAuthorize(clientID string, f func(*chabipb.AuthorizeRequest)) (*chabipb.AuthorizeResponse, error) {
	req := authorizeRequest(clientID)
	req.Email, req.Password = "", ""
	f(req)
	return h.oauth.Authorize(h.ctx("origin", rpOrigin), req)
}

// opaquePair sets the OPAQUE fields of an authorization request.
func opaquePair(loginID string, ke3 []byte) func(*chabipb.AuthorizeRequest) {
	return func(r *chabipb.AuthorizeRequest) { r.OpaqueLoginId, r.Ke3 = loginID, ke3 }
}

// redeemed checks that the authorization code of az signs email in.
func (h *harness) redeemed(clientID string, az *chabipb.AuthorizeResponse, email string) {
	h.t.Helper()
	tok := must(h.oauth.Token(h.ctx(), exchange(clientID, az.GetCode())))(h.t)
	if me := must(h.account.GetMe(h.bearer(tok.GetTokens().GetAccessToken()), &chabipb.GetMeRequest{}))(h.t); me.GetUser().GetEmail() != email {
		h.t.Fatalf("the code signed in %q, want %q", me.GetUser().GetEmail(), email)
	}
}

// Who an RPC authenticates.
const (
	byApplication = "application"
	byUser        = "user"
	byNobody      = "nobody" // the request is enough
)

// opaqueRPC is a well-formed call of one OPAQUE RPC and who it authenticates.
// If that is an application, c goes in the request's fields; if not, c is not
// used. A caller that is accepted gets the reason given, or an answer when it
// is "".
type opaqueRPC struct {
	name, by string
	call     func(h *harness, ctx context.Context, c client) error
	code     codes.Code
	reason   string
}

// opaqueRPCs are all the OPAQUE RPCs.
func opaqueRPCs() []opaqueRPC {
	return []opaqueRPC{
		{"StartOPAQUELogin", byApplication, func(h *harness, ctx context.Context, c client) error {
			_, err := h.auth.StartOPAQUELogin(ctx, &chabipb.StartOPAQUELoginRequest{ClientId: c.id, ClientSecret: c.secret,
				Email: "ada@example.com", Ke1: paketest.KE1()})
			return err
		}, codes.OK, ""},
		{"FinishOPAQUELogin", byApplication, func(h *harness, ctx context.Context, c client) error {
			_, err := h.auth.FinishOPAQUELogin(ctx, &chabipb.FinishOPAQUELoginRequest{ClientId: c.id, ClientSecret: c.secret,
				LoginId: "chl_x", Ke3: bytes.Repeat([]byte{0xfb}, sha256.Size)})
			return err
		}, codes.Unauthenticated, "invalid_credentials"},
		{"StartOPAQUERegister", byApplication, func(h *harness, ctx context.Context, c client) error {
			_, err := h.auth.StartOPAQUERegister(ctx, &chabipb.StartOPAQUERegisterRequest{ClientId: c.id, ClientSecret: c.secret,
				Email: "new@example.com", RegistrationRequest: paketest.RegistrationRequest()})
			return err
		}, codes.OK, ""},
		{"FinishOPAQUERegister", byApplication, func(h *harness, ctx context.Context, c client) error {
			_, err := h.auth.FinishOPAQUERegister(ctx, &chabipb.FinishOPAQUERegisterRequest{ClientId: c.id, ClientSecret: c.secret,
				RegistrationId: "x", Record: []byte("rec:\xfb\xff")})
			return err
		}, codes.InvalidArgument, "invalid_input"},
		{"StartOPAQUEInvitation", byApplication, func(h *harness, ctx context.Context, c client) error {
			_, err := h.auth.StartOPAQUEInvitation(ctx, &chabipb.StartOPAQUEInvitationRequest{ClientId: c.id, ClientSecret: c.secret,
				Token: "chi_x", RegistrationRequest: paketest.RegistrationRequest()})
			return err
		}, codes.InvalidArgument, "invalid_verification_token"},
		{"FinishOPAQUEInvitation", byApplication, func(h *harness, ctx context.Context, c client) error {
			_, err := h.auth.FinishOPAQUEInvitation(ctx, &chabipb.FinishOPAQUEInvitationRequest{ClientId: c.id, ClientSecret: c.secret,
				Token: "chi_x", RegistrationId: "x", Record: []byte("rec:\xfb\xff")})
			return err
		}, codes.InvalidArgument, "invalid_verification_token"},
		{"StartOPAQUEReset", byApplication, func(h *harness, ctx context.Context, c client) error {
			_, err := h.auth.StartOPAQUEReset(ctx, &chabipb.StartOPAQUEResetRequest{ClientId: c.id, ClientSecret: c.secret,
				Token: "chp_x", RegistrationRequest: paketest.RegistrationRequest()})
			return err
		}, codes.InvalidArgument, "invalid_verification_token"},
		{"FinishOPAQUEReset", byNobody, func(h *harness, ctx context.Context, _ client) error {
			_, err := h.auth.FinishOPAQUEReset(ctx, &chabipb.FinishOPAQUEResetRequest{
				Token: "chp_x", RegistrationId: "x", Record: []byte("rec:\xfb\xff")})
			return err
		}, codes.InvalidArgument, "invalid_input"},
		{"StartOPAQUESwitch", byUser, func(h *harness, ctx context.Context, _ client) error {
			_, err := h.startSwitch(ctx)
			return err
		}, codes.OK, ""},
		{"FinishOPAQUESwitch", byUser, func(h *harness, ctx context.Context, _ client) error {
			_, err := h.account.FinishOPAQUESwitch(ctx, &chabipb.FinishOPAQUESwitchRequest{
				RegistrationId: "x", Record: []byte("rec:\xfb\xff")})
			return err
		}, codes.InvalidArgument, "invalid_input"},
	}
}

// Sign-up, sign-in and the answers to a sign-in that cannot finish.
func TestOPAQUEGRPCSignUpAndSignIn(t *testing.T) {
	h := newHarness(t, withOPAQUE(true))
	_, c := h.tenant("acme")
	id := h.opaqueSignUp(c, "ada@example.com")
	tok := h.opaqueSignIn(c, "ada@example.com")
	if me := must(h.account.GetMe(h.bearer(tok.GetAccessToken()), &chabipb.GetMeRequest{}))(t); me.GetUser().GetId() != id {
		t.Fatalf("the token is not the new user's: %v", me)
	}
	// The password sign-in has nothing to check for this user.
	_, err := h.auth.Login(h.basic(c), &chabipb.LoginRequest{Email: "ada@example.com", Password: password})
	expect(t, err, codes.Unauthenticated, "invalid_credentials")

	// A sign-in finishes once.
	loginID, ke3 := h.opaqueStart(h.basic(c), "ada@example.com")
	first := must(h.opaqueFinish(c, loginID, ke3))(t)
	_, err = h.opaqueFinish(c, loginID, ke3)
	expect(t, err, codes.Unauthenticated, "invalid_credentials")
	// The device token goes through, as in Login.
	if first.GetDevice().GetId() == "" || first.GetDevice().GetToken() == "" {
		t.Fatalf("a new device must come with its token: %v", first)
	}
	loginID, ke3 = h.opaqueStart(h.basic(c), "ada@example.com")
	again := must(h.auth.FinishOPAQUELogin(h.basic(c), &chabipb.FinishOPAQUELoginRequest{
		LoginId: loginID, Ke3: ke3, DeviceToken: first.GetDevice().GetToken()}))(t)
	if again.GetDevice().GetId() != first.GetDevice().GetId() || again.GetDevice().GetToken() != "" {
		t.Fatalf("a known device was not reused: %v", again)
	}

	// A wrong proof, an unknown sign-in and an unknown email all answer as a
	// wrong password does.
	loginID, _ = h.opaqueStart(h.basic(c), "ada@example.com")
	_, err = h.opaqueFinish(c, loginID, bytes.Repeat([]byte{1}, sha256.Size))
	expect(t, err, codes.Unauthenticated, "invalid_credentials")
	_, err = h.opaqueFinish(c, "chl_unknown", ke3)
	expect(t, err, codes.Unauthenticated, "invalid_credentials")
	loginID, ke3 = h.opaqueStart(h.basic(c), "nobody@example.com")
	_, err = h.opaqueFinish(c, loginID, ke3)
	expect(t, err, codes.Unauthenticated, "invalid_credentials")

	// Malformed messages, and what sign-up refuses.
	for name, ke1 := range map[string][]byte{"malformed": []byte("not ke1"), "empty": nil} {
		_, err = h.auth.StartOPAQUELogin(h.basic(c), &chabipb.StartOPAQUELoginRequest{Email: "bob@example.com", Ke1: ke1})
		t.Run(name+" ke1", func(t *testing.T) { expect(t, err, codes.InvalidArgument, "invalid_input") })
	}
	regID, record := h.opaqueRegistration(c, "ada@example.com")
	finish := func(id string) error {
		_, err := h.auth.FinishOPAQUERegister(h.basic(c), &chabipb.FinishOPAQUERegisterRequest{RegistrationId: id, Record: record})
		return err
	}
	expect(t, finish(regID), codes.AlreadyExists, "email_taken")
	expect(t, finish("wrong"), codes.InvalidArgument, "invalid_input")
	_, err = h.auth.StartOPAQUERegister(h.basic(c), &chabipb.StartOPAQUERegisterRequest{
		Email: "not an email", RegistrationRequest: paketest.RegistrationRequest()})
	expect(t, err, codes.InvalidArgument, "validation_failed")
}

// A sign-in lasts two minutes and a sign-up five, and a sign-up finishes once.
func TestOPAQUEGRPCExpires(t *testing.T) {
	h := newHarness(t, withOPAQUE(true))
	tid, c := h.tenant("acme")
	spa := h.publicApp(tid)
	refused := func(name string, err error, code codes.Code, reason string) {
		t.Run(name, func(t *testing.T) { expect(t, err, code, reason) })
	}
	h.opaqueSignUp(c, "ada@example.com")
	early, ke3 := h.opaqueStart(h.basic(c), "ada@example.com")
	late, _ := h.opaqueStart(h.basic(c), "ada@example.com") // the same ke1, so the same ke3
	authorize, _ := h.opaqueStartPublic(spa, "ada@example.com")
	h.env.Clock.Advance(service.OPAQUELoginTTL - time.Second)
	must(h.opaqueFinish(c, early, ke3))(t)
	h.env.Clock.Advance(time.Second)
	_, err := h.opaqueFinish(c, late, ke3)
	refused("an expired sign-in", err, codes.Unauthenticated, "invalid_credentials")
	_, err = h.opaqueAuthorize(spa, opaquePair(authorize, ke3))
	refused("Authorize with an expired sign-in", err, codes.Unauthenticated, "invalid_credentials")

	finish := func(id string, record []byte) error {
		_, err := h.auth.FinishOPAQUERegister(h.basic(c), &chabipb.FinishOPAQUERegisterRequest{RegistrationId: id, Record: record})
		return err
	}
	earlyID, earlyRecord := h.opaqueRegistration(c, "bob@example.com")
	lateID, lateRecord := h.opaqueRegistration(c, "grace@example.com")
	h.env.Clock.Advance(service.OPAQUERegistrationTTL - time.Second)
	if err := finish(earlyID, earlyRecord); err != nil {
		t.Fatalf("a sign-up finished in time: %v", err)
	}
	refused("a sign-up finished again", finish(earlyID, earlyRecord), codes.InvalidArgument, "invalid_input")
	h.env.Clock.Advance(time.Second)
	refused("an expired sign-up", finish(lateID, lateRecord), codes.InvalidArgument, "invalid_input")
	h.opaqueSignUp(c, "grace@example.com") // the expired one created nobody
}

// A disabled user is told so only after a right proof.
func TestOPAQUEGRPCDisabledUser(t *testing.T) {
	h := newHarness(t, withOPAQUE(true))
	tid, c := h.tenant("acme")
	spa := h.publicApp(tid)
	id := h.opaqueSignUp(c, "ada@example.com")
	setStatus := func(status string) {
		t.Helper()
		must(h.users.UpdateUser(h.root(), &chabipb.UpdateUserRequest{TenantId: tid, Id: id, Status: &status}))(t)
	}
	setStatus("disabled")
	loginID, _ := h.opaqueStart(h.basic(c), "ada@example.com")
	_, err := h.opaqueFinish(c, loginID, bytes.Repeat([]byte{1}, sha256.Size))
	expect(t, err, codes.Unauthenticated, "invalid_credentials")
	loginID, ke3 := h.opaqueStart(h.basic(c), "ada@example.com")
	_, err = h.opaqueFinish(c, loginID, ke3)
	expect(t, err, codes.PermissionDenied, "account_disabled")
	loginID, ke3 = h.opaqueStartPublic(spa, "ada@example.com")
	_, err = h.opaqueAuthorize(spa, opaquePair(loginID, ke3))
	expect(t, err, codes.PermissionDenied, "account_disabled")
	setStatus("active")
	h.opaqueSignIn(c, "ada@example.com")
}

// A ke3 of the wrong length is a wrong proof: it uses the sign-in up.
func TestOPAQUEGRPCWrongLengthProof(t *testing.T) {
	h := newHarness(t, withOPAQUE(true))
	tid, c := h.tenant("acme")
	spa := h.publicApp(tid)
	h.opaqueSignUp(c, "ada@example.com")
	for name, change := range map[string]func(ke3 []byte) []byte{
		"empty":     func([]byte) []byte { return nil },
		"too short": func(ke3 []byte) []byte { return ke3[:len(ke3)-1] },
		"too long":  func(ke3 []byte) []byte { return append(bytes.Clone(ke3), 0) },
	} {
		refused := func(step string, err error) {
			t.Run(name+"/"+step, func(t *testing.T) { expect(t, err, codes.Unauthenticated, "invalid_credentials") })
		}
		loginID, ke3 := h.opaqueStart(h.basic(c), "ada@example.com")
		_, err := h.opaqueFinish(c, loginID, change(ke3))
		refused("finish", err)
		_, err = h.opaqueFinish(c, loginID, ke3)
		refused("finish, then the right one", err)
		if len(change(ke3)) > 0 { // to Authorize, empty is not sent
			loginID, ke3 = h.opaqueStartPublic(spa, "ada@example.com")
			_, err = h.opaqueAuthorize(spa, opaquePair(loginID, change(ke3)))
			refused("Authorize", err)
			_, err = h.opaqueAuthorize(spa, opaquePair(loginID, ke3))
			refused("Authorize, then the right one", err)
		}
		h.opaqueSignIn(c, "ada@example.com") // clears the count of attempts
	}
}

// Every RPC that takes application credentials checks them and the origin, and
// only the application that started a sign-in or a sign-up can finish it.
func TestOPAQUEGRPCClient(t *testing.T) {
	h := newHarness(t, withOPAQUE(true))
	tid, c := h.tenant("acme")
	spa, wrong := client{id: h.publicApp(tid)}, client{c.id, "wrong"}
	checked := 0
	for _, rpc := range opaqueRPCs() {
		if rpc.by != byApplication {
			continue
		}
		checked++
		refused := func(name string, err error, code codes.Code, reason string) {
			t.Run(rpc.name+"/"+name, func(t *testing.T) { expect(t, err, code, reason) })
		}
		accepted := func(name string, err error) {
			t.Run(rpc.name+"/"+name, func(t *testing.T) {
				if rpc.reason != "" {
					expect(t, err, rpc.code, rpc.reason)
				} else if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			})
		}
		refused("no credentials", rpc.call(h, h.ctx(), client{}), codes.Unauthenticated, "invalid_client")
		refused("wrong secret", rpc.call(h, h.ctx(), wrong), codes.Unauthenticated, "invalid_client")
		// The metadata entry is used, not the fields, as for Login.
		refused("wrong metadata, right fields", rpc.call(h, h.basic(wrong), c), codes.Unauthenticated, "invalid_client")
		accepted("right metadata, wrong fields", rpc.call(h, h.basic(c), wrong))
		refused("another origin", rpc.call(h, h.ctx("origin", "https://evil.example"), spa), codes.PermissionDenied, "origin_not_allowed")
		accepted("the allowed origin", rpc.call(h, h.ctx("origin", rpOrigin), spa))
	}
	if checked != 7 {
		t.Fatalf("checked %d RPCs, want the 7 that take application credentials", checked)
	}

	h.opaqueSignUp(c, "ada@example.com")
	_, foreign := h.tenant("other")
	app := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: "second"}))(t)
	sibling := client{app.GetApplication().GetClientId(), app.GetClientSecret()}
	for who, other := range map[string]client{"another tenant's": foreign, "another of the tenant's": sibling} {
		t.Run("sign-in finished by "+who+" application", func(t *testing.T) {
			h.opaqueSignIn(c, "ada@example.com") // the owner can finish; this also clears the count of attempts
			loginID, ke3 := h.opaqueStart(h.basic(c), "ada@example.com")
			_, err := h.opaqueFinish(other, loginID, ke3)
			expect(t, err, codes.Unauthenticated, "invalid_credentials")
			// That attempt used the sign-in up.
			_, err = h.opaqueFinish(c, loginID, ke3)
			expect(t, err, codes.Unauthenticated, "invalid_credentials")
		})
	}
	for email, other := range map[string]client{"eve@example.com": foreign, "sam@example.com": sibling} {
		t.Run("sign-up of "+email+" finished by another application", func(t *testing.T) {
			id, record := h.opaqueRegistration(c, email)
			req := &chabipb.FinishOPAQUERegisterRequest{RegistrationId: id, Record: record}
			_, err := h.auth.FinishOPAQUERegister(h.basic(other), req)
			expect(t, err, codes.InvalidArgument, "invalid_input")
			// Only the application was wrong: the owner still finishes it.
			must(h.auth.FinishOPAQUERegister(h.basic(c), req))(t)
		})
	}
}

// The account lock is checked, and each attempt counted, at the start. A
// locked start answers what a locked Login does.
func TestOPAQUEGRPCLockedAtStart(t *testing.T) {
	h := newHarness(t, withOPAQUE(true))
	_, c := h.tenant("acme")
	h.opaqueSignUp(c, "ada@example.com")
	h.user(c, "bob@example.com")
	login := func(pw string) error {
		_, err := h.auth.Login(h.basic(c), &chabipb.LoginRequest{Email: "bob@example.com", Password: pw})
		return err
	}
	for range 3 { // MaxFailedLogins in testutil
		h.opaqueStart(h.basic(c), "ada@example.com")
		expect(t, login("not the password"), codes.Unauthenticated, "invalid_credentials")
	}
	want := expect(t, login(password), codes.FailedPrecondition, "account_locked")
	delete(want, "request_id") // each call has its own
	locked := func(name string, err error) {
		t.Run(name, func(t *testing.T) {
			got := expect(t, err, codes.FailedPrecondition, "account_locked")
			delete(got, "request_id")
			if want["retry_after_seconds"] == "" || !maps.Equal(got, want) {
				t.Fatalf("metadata of a locked start: %v, want that of a locked Login: %v", got, want)
			}
		})
	}
	_, err := h.auth.StartOPAQUELogin(h.basic(c), &chabipb.StartOPAQUELoginRequest{Email: "ada@example.com", Ke1: paketest.KE1()})
	locked("sign-in", err)

	// A registration start for an existing user is a password guess too: the
	// reset's and the switch's count together.
	_, tok := h.user(c, "carol@example.com")
	carol, token := h.bearer(tok.GetAccessToken()), h.resetToken(c, "carol@example.com")
	h.registered(must(h.startReset(h.basic(c), token))(t))
	h.registered(must(h.startSwitch(carol))(t))
	h.registered(must(h.startReset(h.basic(c), token))(t))
	_, err = h.startReset(h.basic(c), token)
	locked("reset", err)
	_, err = h.startSwitch(carol)
	locked("switch", err)
}

// Switching (signed in, recently) and resetting with a reset token.
func TestOPAQUEGRPCSwitchAndReset(t *testing.T) {
	h := newHarness(t, withOPAQUE(true))
	_, c := h.tenant("acme")
	_, tok := h.user(c, "ada@example.com") // a password user
	ada := h.bearer(tok.GetAccessToken())
	finishSwitch := func(ctx context.Context, id string, record []byte) error {
		_, err := h.account.FinishOPAQUESwitch(ctx, &chabipb.FinishOPAQUESwitchRequest{RegistrationId: id, Record: record})
		return err
	}
	getMe := func(ctx context.Context) error {
		_, err := h.account.GetMe(ctx, &chabipb.GetMeRequest{})
		return err
	}
	id, record := h.registered(must(h.startSwitch(ada))(t))
	if err := finishSwitch(ada, id, record); err != nil {
		t.Fatalf("finish of a switch: %v", err)
	}
	if err := getMe(ada); err != nil {
		t.Fatalf("the switch ended the caller's own session: %v", err)
	}
	_, err := h.auth.Login(h.basic(c), &chabipb.LoginRequest{Email: "ada@example.com", Password: password})
	expect(t, err, codes.Unauthenticated, "invalid_credentials")
	ada = h.bearer(h.opaqueSignIn(c, "ada@example.com").GetAccessToken())
	expect(t, finishSwitch(ada, id, record), codes.InvalidArgument, "invalid_input")

	// Only a user who signed in recently may switch.
	id, record = h.registered(must(h.startSwitch(ada))(t))
	h.env.Clock.Advance(service.RecentSignIn + time.Second)
	for who, caller := range map[string]struct {
		ctx    context.Context
		code   codes.Code
		reason string
	}{
		"an old sign-in": {ada, codes.Unauthenticated, "recent_sign_in_required"},
		"nobody":         {h.ctx(), codes.Unauthenticated, "unauthenticated"},
		"a bad token":    {h.bearer("not-a-token"), codes.Unauthenticated, "invalid_token"},
		"the root key":   {h.root(), codes.PermissionDenied, "forbidden"},
	} {
		_, start := h.startSwitch(caller.ctx)
		finish := finishSwitch(caller.ctx, id, record)
		t.Run("switch start as "+who, func(t *testing.T) { expect(t, start, caller.code, caller.reason) })
		t.Run("switch finish as "+who, func(t *testing.T) { expect(t, finish, caller.code, caller.reason) })
	}

	// A reset: the registration is bound to the token it started with.
	finishReset := func(token, id string, record []byte) error {
		_, err := h.auth.FinishOPAQUEReset(h.ctx(), &chabipb.FinishOPAQUEResetRequest{Token: token, RegistrationId: id, Record: record})
		return err
	}
	token := h.resetToken(c, "ada@example.com")
	_, err = h.startReset(h.ctx(), token)
	expect(t, err, codes.Unauthenticated, "invalid_client")
	_, err = h.startReset(h.basic(c), "chp_made-up")
	expect(t, err, codes.InvalidArgument, "invalid_verification_token")
	_, foreign := h.tenant("other")
	_, err = h.startReset(h.basic(foreign), token)
	expect(t, err, codes.InvalidArgument, "invalid_verification_token")
	id, record = h.registered(must(h.startReset(h.basic(c), token))(t))
	expect(t, finishReset("chp_another", id, record), codes.InvalidArgument, "invalid_input")
	if err := getMe(ada); err != nil {
		t.Fatalf("before the reset: %v", err)
	}
	if err := finishReset(token, id, record); err != nil { // the refused finish did not use the token up
		t.Fatalf("finish of a reset: %v", err)
	}
	expect(t, finishReset(token, id, record), codes.InvalidArgument, "invalid_verification_token")
	_, err = h.startReset(h.basic(c), token)
	expect(t, err, codes.InvalidArgument, "invalid_verification_token")
	expect(t, getMe(ada), codes.Unauthenticated, "invalid_token") // the reset revoked the session
	h.opaqueSignIn(c, "ada@example.com")
}

// The authorization request takes opaque_login_id and ke3 in place of email and
// password, and refuses a request that mixes them or sends half a pair.
func TestOPAQUEGRPCAuthorize(t *testing.T) {
	h := newHarness(t, withOPAQUE(true))
	tid, c := h.tenant("acme")
	x := h.publicApp(tid)
	y := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: "second", Type: "public",
		RedirectUris: []string{redirectURI}, AllowedOrigins: []string{rpOrigin}}))(t).GetApplication().GetClientId()
	h.opaqueSignUp(c, "ada@example.com")

	loginID, ke3 := h.opaqueStartPublic(x, "ada@example.com")
	pair := opaquePair(loginID, ke3)
	for name, f := range map[string]func(*chabipb.AuthorizeRequest){
		"the pair, email and password": func(r *chabipb.AuthorizeRequest) { pair(r); r.Email, r.Password = "ada@example.com", password },
		"the pair and an email":        func(r *chabipb.AuthorizeRequest) { pair(r); r.Email = "ada@example.com" },
		"the pair and an MFA code":     func(r *chabipb.AuthorizeRequest) { pair(r); r.MfaToken, r.MfaCode = "x", "000000" },
		"the pair, an enrollment token and a code": func(r *chabipb.AuthorizeRequest) {
			pair(r)
			r.EnrollmentToken, r.MfaCode = "x", "000000"
		},
		"the pair and an enrollment token": func(r *chabipb.AuthorizeRequest) { pair(r); r.EnrollmentToken = "x" },

		"only a login ID":           func(r *chabipb.AuthorizeRequest) { r.OpaqueLoginId = loginID },
		"only a ke3":                func(r *chabipb.AuthorizeRequest) { r.Ke3 = ke3 },
		"a login ID and a password": func(r *chabipb.AuthorizeRequest) { r.OpaqueLoginId, r.Password = loginID, password },
		"a ke3, email and password": func(r *chabipb.AuthorizeRequest) {
			r.Ke3, r.Email, r.Password = ke3, "ada@example.com", password
		},
	} {
		_, err := h.opaqueAuthorize(x, f)
		t.Run(name, func(t *testing.T) { expect(t, err, codes.InvalidArgument, "invalid_input") })
	}
	// None of those used the sign-in up. It works once.
	h.redeemed(x, must(h.opaqueAuthorize(x, pair))(t), "ada@example.com")
	_, err := h.opaqueAuthorize(x, pair)
	expect(t, err, codes.Unauthenticated, "invalid_credentials")

	// A wrong proof uses the sign-in up.
	loginID, ke3 = h.opaqueStartPublic(x, "ada@example.com")
	_, err = h.opaqueAuthorize(x, opaquePair(loginID, bytes.Repeat([]byte{1}, sha256.Size)))
	expect(t, err, codes.Unauthenticated, "invalid_credentials")
	_, err = h.opaqueAuthorize(x, opaquePair(loginID, ke3))
	expect(t, err, codes.Unauthenticated, "invalid_credentials")

	// Empty is not sent: the password is checked, as before.
	h.user(c, "bob@example.com")
	withPassword := func(email string) func(*chabipb.AuthorizeRequest) {
		return func(r *chabipb.AuthorizeRequest) {
			r.OpaqueLoginId, r.Ke3, r.Email, r.Password = "", []byte{}, email, password
		}
	}
	h.redeemed(x, must(h.opaqueAuthorize(x, withPassword("bob@example.com")))(t), "bob@example.com")
	_, err = h.opaqueAuthorize(x, withPassword("ada@example.com"))
	expect(t, err, codes.Unauthenticated, "invalid_credentials")

	// Another application cannot finish the sign-in, and its attempt uses the
	// sign-in up.
	h.opaqueSignIn(c, "ada@example.com") // clears the count of attempts
	loginID, ke3 = h.opaqueStartPublic(x, "ada@example.com")
	_, err = h.opaqueAuthorize(y, opaquePair(loginID, ke3))
	expect(t, err, codes.Unauthenticated, "invalid_credentials")
	_, err = h.opaqueAuthorize(x, opaquePair(loginID, ke3))
	expect(t, err, codes.Unauthenticated, "invalid_credentials")
}

// Next to passkey, social or security-key fields, the OPAQUE pair or half of it
// is invalid_request, or not_found while that other feature is off. It does not
// use the sign-in up.
func TestOPAQUEGRPCAuthorizeNextToOtherSignIns(t *testing.T) {
	others := []struct {
		name   string
		fields func(*chabipb.AuthorizeRequest)
		code   codes.Code // the answer without OPAQUE fields, while the feature is on
		reason string
	}{
		{"passkey", func(r *chabipb.AuthorizeRequest) { r.PasskeyChallengeId, r.PasskeyCredentialJson = "pch_x", "{}" },
			codes.Unauthenticated, "invalid_passkey"},
		{"social", func(r *chabipb.AuthorizeRequest) { r.ExternalState, r.ExternalCode = "chx_x", "x" },
			codes.InvalidArgument, "invalid_external_state"},
		{"security key", func(r *chabipb.AuthorizeRequest) {
			r.MfaToken, r.WebauthnChallengeId, r.WebauthnCredentialJson = "x", "wch_x", "{}"
		}, codes.Unauthenticated, "invalid_mfa_token"},
	}
	for state, features := range map[string]struct {
		setup  func(*setup)
		on     bool
		code   codes.Code
		reason string
	}{
		"on":  {withSocialKey(func(s *setup) { withPasskeys(true)(s); withOPAQUE(true)(s) }), true, codes.InvalidArgument, "invalid_request"},
		"off": {withOPAQUE(true), false, codes.NotFound, "not_found"},
	} {
		h := newHarness(t, features.setup)
		tid, c := h.tenant("acme")
		spa := h.publicApp(tid)
		h.opaqueSignUp(c, "ada@example.com")
		loginID, ke3 := h.opaqueStartPublic(spa, "ada@example.com")
		for _, other := range others {
			if features.on {
				_, err := h.opaqueAuthorize(spa, other.fields)
				t.Run(other.name+" alone", func(t *testing.T) { expect(t, err, other.code, other.reason) })
			}
			for name, opaque := range map[string]func(*chabipb.AuthorizeRequest){
				"the pair":   opaquePair(loginID, ke3),
				"a login ID": opaquePair(loginID, nil),
				"a ke3":      opaquePair("", ke3),
			} {
				_, err := h.opaqueAuthorize(spa, func(r *chabipb.AuthorizeRequest) { other.fields(r); opaque(r) })
				t.Run(name+" next to "+other.name+" fields, "+state, func(t *testing.T) { expect(t, err, features.code, features.reason) })
			}
		}
		h.redeemed(spa, must(h.opaqueAuthorize(spa, opaquePair(loginID, ke3)))(t), "ada@example.com")
	}
}

// MFA follows the proof exactly as it follows a password.
func TestOPAQUEGRPCMFAAfterTheProof(t *testing.T) {
	h := newHarness(t, withOPAQUE(true))
	tid, c := h.tenant("acme")
	spa := h.publicApp(tid)
	h.opaqueSignUp(c, "ada@example.com")
	secret, _ := h.enrol(h.opaqueSignIn(c, "ada@example.com").GetAccessToken())

	loginID, ke3 := h.opaqueStart(h.basic(c), "ada@example.com")
	r, err := h.opaqueFinish(c, loginID, ke3)
	token := challenge(t, err)
	if r != nil {
		t.Fatalf("an answer next to mfa_required: %v", r)
	}
	in := must(h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{MfaToken: token, MfaCode: totp(h, secret)}))(t)
	if me := must(h.account.GetMe(h.bearer(in.GetTokens().GetAccessToken()), &chabipb.GetMeRequest{}))(t); me.GetUser().GetEmail() != "ada@example.com" {
		t.Fatalf("not the tokens of the user who signed in: %v", me)
	}

	h.env.Clock.Advance(time.Minute) // a code works once
	loginID, ke3 = h.opaqueStartPublic(spa, "ada@example.com")
	az, err := h.opaqueAuthorize(spa, opaquePair(loginID, ke3))
	token = challenge(t, err)
	if az != nil {
		t.Fatalf("an answer next to mfa_required: %v", az)
	}
	az = must(h.opaqueAuthorize(spa, func(r *chabipb.AuthorizeRequest) { r.MfaToken, r.MfaCode = token, totp(h, secret) }))(t)
	h.redeemed(spa, az, "ada@example.com")
}

// A tenant's MFA rule applies after the proof as it does over REST: a session
// opened with the proof alone stops, the next proof opens nothing and asks for
// enrolment, and the session enrolment opens says pwd, otp and mfa.
func TestOPAQUEGRPCUnderTheMFARule(t *testing.T) {
	const restFinish, restAuthorize = "/api/v1/auth/opaque/login/finish", "/api/v1/oauth/authorize"
	h := newHarness(t, withOPAQUE(true))
	rest := h.rest()
	tid, c := h.tenant("acme")
	spa := h.publicApp(tid)
	h.opaqueSignUp(c, "ada@example.com")
	h.opaqueSignUp(c, "bob@example.com")
	me := func(access string) error {
		_, err := h.account.GetMe(h.bearer(access), &chabipb.GetMeRequest{})
		return err
	}
	before := h.opaqueSignIn(c, "ada@example.com").GetAccessToken()
	h.signedInWith(c, before, []string{"pwd"}, h.env.Clock.Now())
	if err := me(before); err != nil {
		t.Fatal(err)
	}
	must(h.tenants.UpdateTenantPolicy(h.root(), &chabipb.UpdateTenantPolicyRequest{TenantId: tid, MfaRequired: strp("all")}))(t)
	expect(t, me(before), codes.Unauthenticated, "invalid_token")

	// The direct sign-in. The proof opens nothing, over gRPC or REST.
	restID, restKE3 := h.opaqueStart(h.basic(c), "ada@example.com")
	answer := rest.do("POST", restFinish, basicAuthOf(c), map[string]any{"login_id": restID, "ke3": pake.EncodeText(restKE3)})
	loginID, ke3 := h.opaqueStart(h.basic(c), "ada@example.com")
	r, err := h.opaqueFinish(c, loginID, ke3)
	token := enrollmentToken(t, err, answer)
	if r != nil {
		t.Fatalf("an answer next to mfa_enrollment_required: %v", r)
	}
	_, err = h.opaqueFinish(c, loginID, ke3) // the proof worked once
	expect(t, err, codes.Unauthenticated, "invalid_credentials")
	secret := enrollmentSecret(t, must(h.auth.BeginMFAEnrollment(h.basic(c), &chabipb.BeginMFAEnrollmentRequest{EnrollmentToken: token}))(t))
	_, err = h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{EnrollmentToken: token, MfaCode: h.wrongCode(secret)})
	expect(t, err, codes.Unauthenticated, "invalid_mfa_code")
	done := must(h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{EnrollmentToken: token, MfaCode: totp(h, secret)}))(t)
	if len(done.GetRecoveryCodes()) != 10 {
		t.Fatalf("got %d recovery codes, want ten", len(done.GetRecoveryCodes()))
	}
	h.signedInWith(c, done.GetTokens().GetAccessToken(), signedInWithTOTP, h.env.Clock.Now())
	// From now on the proof is followed by an ordinary second step.
	loginID, ke3 = h.opaqueStart(h.basic(c), "ada@example.com")
	_, err = h.opaqueFinish(c, loginID, ke3)
	challenge(t, err)

	// The authorization request.
	restIn := func(extra map[string]any) map[string]any {
		in := map[string]any{"client_id": spa, "redirect_uri": redirectURI, "response_type": "code",
			"code_challenge": challengeFor(verifier), "code_challenge_method": "S256"}
		maps.Copy(in, extra)
		return in
	}
	restID, restKE3 = h.opaqueStartPublic(spa, "bob@example.com")
	answer = rest.do("POST", restAuthorize, "", restIn(map[string]any{"opaque_login_id": restID, "ke3": pake.EncodeText(restKE3)}))
	loginID, ke3 = h.opaqueStartPublic(spa, "bob@example.com")
	az, err := h.opaqueAuthorize(spa, opaquePair(loginID, ke3))
	token = enrollmentToken(t, err, answer)
	if az != nil {
		t.Fatalf("an answer next to mfa_enrollment_required: %v", az)
	}
	secret = enrollmentSecret(t, must(h.auth.BeginMFAEnrollment(h.ctx("origin", rpOrigin),
		&chabipb.BeginMFAEnrollmentRequest{ClientId: spa, EnrollmentToken: token}))(t))

	// A new proof next to the enrollment_token is refused, whatever else is
	// right, and uses up neither.
	loginID, ke3 = h.opaqueStartPublic(spa, "bob@example.com")
	code := totp(h, secret)
	for _, opaque := range []struct {
		id    string
		proof []byte
	}{{loginID, ke3}, {loginID, nil}, {"", ke3}} {
		for _, mfaCode := range []string{code, ""} {
			_, err := h.opaqueAuthorize(spa, func(r *chabipb.AuthorizeRequest) {
				r.OpaqueLoginId, r.Ke3, r.EnrollmentToken, r.MfaCode = opaque.id, opaque.proof, token, mfaCode
			})
			sameAsREST(t, err, codes.InvalidArgument, "invalid_input", rest.do("POST", restAuthorize, "", restIn(map[string]any{
				"opaque_login_id": opaque.id, "ke3": pake.EncodeText(opaque.proof), "enrollment_token": token, "mfa_code": mfaCode})))
		}
	}
	az = must(h.opaqueAuthorize(spa, func(r *chabipb.AuthorizeRequest) { r.EnrollmentToken, r.MfaCode = token, code }))(t)
	if len(az.GetRecoveryCodes()) != 10 {
		t.Fatalf("got %d recovery codes, want ten", len(az.GetRecoveryCodes()))
	}
	tok := must(h.oauth.Token(h.ctx(), exchange(spa, az.GetCode())))(t)
	h.signedInWith(c, tok.GetTokens().GetAccessToken(), signedInWithTOTP, h.env.Clock.Now())
	_, err = h.opaqueAuthorize(spa, opaquePair(loginID, ke3))
	challenge(t, err)
}

// No protocol message, record, ID or reset token reaches the transport's log or
// the audit trail. The helpers note every value they send and get. The service's
// own log is not checked: testutil discards it.
func TestOPAQUEGRPCNothingLogged(t *testing.T) {
	audits := &auditStore{Store: memory.New()}
	h := newHarness(t, func(s *setup) { withOPAQUE(true)(s); s.store = audits })
	tid, c := h.tenant("acme")
	spa := h.publicApp(tid)
	h.opaqueSignUp(c, "ada@example.com")

	loginID, _ := h.opaqueStart(h.basic(c), "ada@example.com")
	wrong := bytes.Repeat([]byte{0xfb}, sha256.Size)
	h.noteBinary("ke3", wrong)
	_, err := h.opaqueFinish(c, loginID, wrong)
	expect(t, err, codes.Unauthenticated, "invalid_credentials")
	ada := h.bearer(h.opaqueSignIn(c, "ada@example.com").GetAccessToken())
	loginID, _ = h.opaqueStartPublic(spa, "ada@example.com")
	_, err = h.opaqueAuthorize(spa, opaquePair(loginID, wrong))
	expect(t, err, codes.Unauthenticated, "invalid_credentials")
	loginID, ke3 := h.opaqueStartPublic(spa, "ada@example.com")
	must(h.opaqueAuthorize(spa, opaquePair(loginID, ke3)))(t)

	id, record := h.registered(must(h.startSwitch(ada))(t))
	must(h.account.FinishOPAQUESwitch(ada, &chabipb.FinishOPAQUESwitchRequest{RegistrationId: id, Record: record}))(t)
	token := h.resetToken(c, "ada@example.com")
	id, record = h.registered(must(h.startReset(h.basic(c), token))(t))
	must(h.auth.FinishOPAQUEReset(h.ctx(), &chabipb.FinishOPAQUEResetRequest{Token: token, RegistrationId: id, Record: record}))(t)

	logs, trail := h.logs.String(), audits.all()
	if !strings.Contains(logs, "FinishOPAQUELogin") || trail == "" {
		t.Fatal("the log or the audit trail is empty, so the check would prove nothing")
	}
	for _, kind := range []string{"ke1", "ke2", "ke3", "registration_request", "registration_response", "record", "stored record",
		"login_id", "registration_id", "reset token"} {
		if len(h.seen[kind]) == 0 {
			t.Errorf("no %s was noted, so the check would prove nothing for it", kind)
		}
	}
	for kind, values := range h.seen {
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

// With no CHABI_OPAQUE_KEY every RPC is not_found, whoever asks and with
// whatever application credentials. So is Authorize with an OPAQUE field.
func TestOPAQUEGRPCOff(t *testing.T) {
	h := newHarness(t, withOPAQUE(false))
	tid, c := h.tenant("acme")
	_, tok := h.user(c, "ada@example.com")
	for who, ctx := range map[string]context.Context{"the application": h.basic(c), "nobody": h.ctx(), "the root key": h.root(),
		"a user": h.bearer(tok.GetAccessToken()), "a wrong secret": h.basic(client{c.id, "wrong"})} {
		for _, rpc := range opaqueRPCs() {
			rows := map[string]client{"well formed": c}
			if rpc.by == byApplication {
				rows["unknown client"], rows["wrong secret"] = client{"no-such-client", "wrong"}, client{c.id, "wrong"}
			}
			for name, fields := range rows {
				err := rpc.call(h, ctx, fields)
				t.Run(rpc.name+"/"+name+"/as "+who, func(t *testing.T) { expect(t, err, codes.NotFound, "not_found") })
			}
		}
	}

	spa := h.publicApp(tid)
	for who, id := range map[string]string{"the application": spa, "an unknown application": "no-such-client"} {
		for name, f := range map[string]func(*chabipb.AuthorizeRequest){
			"a login ID": func(r *chabipb.AuthorizeRequest) { r.OpaqueLoginId = "chl_x" },
			"a ke3":      func(r *chabipb.AuthorizeRequest) { r.Ke3 = []byte("x") },
			"the pair":   opaquePair("chl_x", []byte("x")),
			"the pair, email and password": func(r *chabipb.AuthorizeRequest) {
				opaquePair("chl_x", []byte("x"))(r)
				r.Email, r.Password = "ada@example.com", password
			},
		} {
			_, err := h.opaqueAuthorize(id, f)
			t.Run("Authorize/"+name+"/for "+who, func(t *testing.T) { expect(t, err, codes.NotFound, "not_found") })
		}
	}
	// Without those fields it answers as before.
	h.redeemed(spa, must(h.oauth.Authorize(h.ctx(), authorizeRequest(spa)))(t), "ada@example.com")
	bad := authorizeRequest(spa)
	bad.Password = "not the password"
	_, err := h.oauth.Authorize(h.ctx(), bad)
	expect(t, err, codes.Unauthenticated, "invalid_credentials")

	// The service looks at passkey fields first, so with passkeys on only the
	// check in Authorize answers for the OPAQUE field next to them.
	pk := newHarness(t, func(s *setup) { withPasskeys(true)(s); withOPAQUE(false)(s) })
	pkTenant, _ := pk.tenant("acme")
	pkSPA := pk.publicApp(pkTenant)
	passkeyPair := func(r *chabipb.AuthorizeRequest) { r.PasskeyChallengeId, r.PasskeyCredentialJson = "pch_x", "{}" }
	_, err = pk.opaqueAuthorize(pkSPA, passkeyPair)
	expect(t, err, codes.Unauthenticated, "invalid_passkey") // passkeys are on
	_, err = pk.opaqueAuthorize(pkSPA, func(r *chabipb.AuthorizeRequest) { passkeyPair(r); r.OpaqueLoginId = "chl_x" })
	expect(t, err, codes.NotFound, "not_found")
}

// The rate limit comes first, whether OPAQUE is on or off.
func TestOPAQUEGRPCThrottled(t *testing.T) {
	for name, on := range map[string]bool{"on": true, "off": false} {
		t.Run(name, func(t *testing.T) {
			clock := testutil.NewClock() // stands still unless advanced
			limiter := ratelimit.New(60, 5)
			limiter.SetClock(clock.Now)
			h := newHarness(t, func(s *setup) { withOPAQUE(on)(s); s.limiter = limiter })
			_, c := h.tenant("acme")
			_, tok := h.user(c, "ada@example.com")
			for range 5 { // spend the budget
				h.auth.Login(h.basic(c), &chabipb.LoginRequest{Email: "bob@example.com", Password: "nope nope nope"})
			}
			for _, rpc := range opaqueRPCs() {
				for who, ctx := range map[string]context.Context{"nobody": h.ctx(), "the application": h.basic(c), "the root key": h.root(),
					"a user": h.bearer(tok.GetAccessToken())} {
					err := rpc.call(h, ctx, client{})
					t.Run(rpc.name+"/as "+who, func(t *testing.T) {
						if md := expect(t, err, codes.ResourceExhausted, "rate_limited"); md["retry_after_seconds"] == "" {
							t.Errorf("no retry_after_seconds: %v", md)
						}
					})
				}
			}
			// The budget refills.
			clock.Advance(time.Minute)
			if on {
				h.opaqueStart(h.basic(c), "ada@example.com")
			} else {
				expect(t, opaqueRPCs()[0].call(h, h.basic(c), client{}), codes.NotFound, "not_found")
			}
		})
	}
}

// With email verification required, the whole answer to the finish of a sign-up
// is the same for a new address and for one that has an account, and so is the
// answer to finishing again: only the random ID and the times differ, with the
// etag, which is a hash of the rest, and updated_at is always created_at.
func TestOPAQUEGRPCSignUpAnswersAlike(t *testing.T) {
	h := newHarness(t, func(s *setup) {
		s.service = func(o *service.Options) {
			o.RequireEmailVerification = true
			// Every reading of the clock is later than the one before, as with a real one.
			base, reads := o.Clock, new(atomic.Int64)
			o.Clock = func() time.Time { return base().Add(time.Duration(reads.Add(1)) * 7 * time.Millisecond) }
		}
		withOPAQUE(true)(s)
	})
	tid, c := h.tenant("acme")
	const email = "ada@example.com"
	// finish returns the answer, and everything around it: headers, trailers
	// and the status with its details.
	finish := func(id string, record []byte) (*chabipb.User, string) {
		t.Helper()
		var header, trailer metadata.MD
		ctx := metadata.AppendToOutgoingContext(h.basic(c), "x-request-id", "same-request")
		r, err := h.auth.FinishOPAQUERegister(ctx, &chabipb.FinishOPAQUERegisterRequest{RegistrationId: id, Record: record},
			grpc.Header(&header), grpc.Trailer(&trailer))
		st, merr := proto.MarshalOptions{Deterministic: true}.Marshal(status.Convert(err).Proto())
		if merr != nil {
			t.Fatal(merr)
		}
		// As plain maps: an MD hides the values of most keys when it is printed.
		return r.GetUser(), fmt.Sprintf("%q %q %q", map[string][]string(header), map[string][]string(trailer), st)
	}
	var want, wantAround, wantAgain, owner string
	for _, state := range []string{"new", "taken, not verified", "taken, verified"} {
		if state == "taken, verified" {
			msg, _ := h.env.Mail.Last(email)
			must(h.auth.ConfirmEmail(h.ctx(), &chabipb.ConfirmEmailRequest{
				Token: strings.Fields(msg.Body[strings.Index(msg.Body, "chv_"):])[0]}))(t)
		}
		id, record := h.opaqueRegistration(c, email)
		u, around := finish(id, record)
		if u == nil {
			t.Fatalf("%s: the finish answered %s", state, around)
		}
		at := u.GetCreatedAt()
		if at == nil || !proto.Equal(at, u.GetUpdatedAt()) {
			t.Errorf("%s: updated_at %v is not created_at %v", state, u.GetUpdatedAt(), at)
		}
		if u.GetId() == "" || u.GetId() == owner {
			t.Errorf("%s: the answer has no ID, or the account's: %v", state, u)
		}
		if tag := service.ETag(&service.UserView{Fields: map[string]json.RawMessage{}, User: &domain.User{ID: u.GetId(), TenantID: tid, Email: email, Name: "Ada",
			Status: domain.StatusActive, CreatedAt: at.AsTime(), UpdatedAt: at.AsTime()}}); u.GetEtag() != tag {
			t.Errorf("%s: the etag %s is not that of the user in the answer (%s)", state, u.GetEtag(), tag)
		}
		shown := proto.Clone(u).(*chabipb.User)
		shown.Id, shown.Etag, shown.CreatedAt, shown.UpdatedAt = "", "", nil, nil
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(shown)
		if err != nil {
			t.Fatal(err)
		}
		got := fmt.Sprintf("%q", raw)

		none, again := finish(id, record)
		if none != nil || !strings.Contains(again, "invalid_input") {
			t.Errorf("%s: finishing again answered %v %s, want invalid_input", state, none, again)
		}
		if owner == "" {
			owner, want, wantAround, wantAgain = u.GetId(), got, around, again
		}
		if got != want || around != wantAround {
			t.Errorf("%s: the finish answered\n%s %s\nwant, as for a new address,\n%s %s", state, got, around, want, wantAround)
		}
		if again != wantAgain {
			t.Errorf("%s: finishing again answered\n%s\nwant, as for a new address,\n%s", state, again, wantAgain)
		}
	}
}
