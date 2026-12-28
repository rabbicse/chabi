package grpcapi_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"maps"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/rabbicse/chabi/src/internal/pake/paketest"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// withOPAQUE turns OPAQUE on, with a stand-in for the protocol, or leaves it
// off. MaxFailedLogins stays the 3 of testutil.
func withOPAQUE(on bool) func(*setup) {
	return func(s *setup) {
		s.service = func(o *service.Options) {
			o.MFAKey = strings.Repeat("m", 32)
			if on {
				o.OPAQUE, o.OPAQUEKey = paketest.Server{}, bytes.Repeat([]byte{7}, 32)
			}
		}
	}
}

// opaqueRegistration starts a sign-up and returns the registration ID and the
// record the client would upload.
func (h *harness) opaqueRegistration(c client, email string) (id string, record []byte) {
	h.t.Helper()
	r := must(h.auth.StartOPAQUERegister(h.basic(c), &chabipb.StartOPAQUERegisterRequest{
		Email: email, Name: "Ada", RegistrationRequest: paketest.RegistrationRequest()}))(h.t)
	record, ok := paketest.Upload(r.GetRegistrationResponse())
	if !ok || r.GetRegistrationId() == "" || r.GetExpiresIn() != 300 {
		h.t.Fatalf("not a registration: %v", r)
	}
	return r.GetRegistrationId(), record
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
	r := must(h.auth.StartOPAQUELogin(ctx, &chabipb.StartOPAQUELoginRequest{Email: email, Ke1: paketest.KE1()}))(h.t)
	ke3, ok := paketest.KE3(r.GetKe2(), paketest.KE1())
	if !ok || r.GetLoginId() == "" || r.GetExpiresIn() != 120 {
		h.t.Fatalf("not a started sign-in: %v", r)
	}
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

// opaqueRPC is a well-formed call of one OPAQUE RPC that takes application
// credentials, with c in the request's fields. An application that is accepted
// gets the reason given, or an answer when it is "".
type opaqueRPC struct {
	name   string
	call   func(h *harness, ctx context.Context, c client) error
	code   codes.Code
	reason string
}

func opaqueRPCs() []opaqueRPC {
	return []opaqueRPC{
		{"StartOPAQUELogin", func(h *harness, ctx context.Context, c client) error {
			_, err := h.auth.StartOPAQUELogin(ctx, &chabipb.StartOPAQUELoginRequest{ClientId: c.id, ClientSecret: c.secret,
				Email: "ada@example.com", Ke1: paketest.KE1()})
			return err
		}, codes.OK, ""},
		{"FinishOPAQUELogin", func(h *harness, ctx context.Context, c client) error {
			_, err := h.auth.FinishOPAQUELogin(ctx, &chabipb.FinishOPAQUELoginRequest{ClientId: c.id, ClientSecret: c.secret,
				LoginId: "chl_x", Ke3: bytes.Repeat([]byte{0xfb}, sha256.Size)})
			return err
		}, codes.Unauthenticated, "invalid_credentials"},
		{"StartOPAQUERegister", func(h *harness, ctx context.Context, c client) error {
			_, err := h.auth.StartOPAQUERegister(ctx, &chabipb.StartOPAQUERegisterRequest{ClientId: c.id, ClientSecret: c.secret,
				Email: "new@example.com", RegistrationRequest: paketest.RegistrationRequest()})
			return err
		}, codes.OK, ""},
		{"FinishOPAQUERegister", func(h *harness, ctx context.Context, c client) error {
			_, err := h.auth.FinishOPAQUERegister(ctx, &chabipb.FinishOPAQUERegisterRequest{ClientId: c.id, ClientSecret: c.secret,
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

// Every RPC that takes application credentials checks them and the origin, and
// only the application that started a sign-in or a sign-up can finish it.
func TestOPAQUEGRPCClient(t *testing.T) {
	h := newHarness(t, withOPAQUE(true))
	tid, c := h.tenant("acme")
	spa, wrong := client{id: h.publicApp(tid)}, client{c.id, "wrong"}
	for _, rpc := range opaqueRPCs() {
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
	_, err := h.auth.StartOPAQUELogin(h.basic(c), &chabipb.StartOPAQUELoginRequest{Email: "ada@example.com", Ke1: paketest.KE1()})
	got := expect(t, err, codes.FailedPrecondition, "account_locked")
	delete(want, "request_id") // each call has its own
	delete(got, "request_id")
	if want["retry_after_seconds"] == "" || !maps.Equal(got, want) {
		t.Fatalf("metadata of a locked start: %v, want that of a locked Login: %v", got, want)
	}
}

// With no CHABI_OPAQUE_KEY every RPC is not_found, whoever asks: wrong
// application credentials do not show that the server knows the RPC.
func TestOPAQUEGRPCOff(t *testing.T) {
	h := newHarness(t, withOPAQUE(false))
	_, c := h.tenant("acme")
	_, tok := h.user(c, "ada@example.com")
	for who, ctx := range map[string]context.Context{"the application": h.basic(c), "nobody": h.ctx(), "the root key": h.root(),
		"a user": h.bearer(tok.GetAccessToken()), "a wrong secret": h.basic(client{c.id, "wrong"})} {
		for _, rpc := range opaqueRPCs() {
			for name, fields := range map[string]client{"well formed": c, "unknown client": {"no-such-client", "wrong"}, "wrong secret": {c.id, "wrong"}} {
				err := rpc.call(h, ctx, fields)
				t.Run(rpc.name+"/"+name+"/as "+who, func(t *testing.T) { expect(t, err, codes.NotFound, "not_found") })
			}
		}
	}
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
