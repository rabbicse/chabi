package grpcapi_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/rabbicse/chabi/src/internal/fido"
	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// withPasskeys serves passkeys when on, with a verifier either way, next to
// whatever a setup already configures.
func withPasskeys(on bool) func(*setup) {
	return func(s *setup) {
		prev := s.service
		s.service = func(o *service.Options) {
			if prev != nil {
				prev(o)
			}
			o.MFAKey, o.MaxFailedLogins = strings.Repeat("m", 32), 5
			o.WebAuthn = fidotest.Verifier{}
			o.Passkeys = on
		}
	}
}

// passkeyEnv is a tenant with a confidential application, a public one with a
// relying party, and one user.
type passkeyEnv struct {
	*harness
	tenant, spa, userID, access string
	client                      client
}

func newPasskeyEnv(t *testing.T, on bool, mod func(*setup)) *passkeyEnv {
	t.Helper()
	h := newHarness(t, func(s *setup) {
		withPasskeys(on)(s)
		if mod != nil {
			mod(s)
		}
	})
	e := &passkeyEnv{harness: h}
	e.tenant, e.client = h.tenant("acme")
	e.spa = h.publicApp(e.tenant)
	h.setRP(e.tenant, "web")
	var tok *chabipb.Tokens
	e.userID, tok = h.user(e.client, "ada@example.com")
	e.access = tok.GetAccessToken()
	return e
}

func (e *passkeyEnv) me() context.Context { return e.bearer(e.access) }

func (e *passkeyEnv) begin() (string, fido.CreationOptions) {
	e.t.Helper()
	r := must(e.account.BeginPasskeyRegistration(e.me(), &chabipb.BeginPasskeyRegistrationRequest{Password: password}))(e.t)
	var opts fido.CreationOptions
	if err := json.Unmarshal([]byte(r.GetPublicKeyJson()), &opts); err != nil {
		e.t.Fatalf("public_key_json is not options JSON: %v", err)
	}
	if !strings.HasPrefix(r.GetRegistrationId(), "prg_") || r.GetExpiresIn() != 300 ||
		opts.AuthenticatorSelection.ResidentKey != "required" {
		e.t.Fatalf("not a passkey registration: %v", r)
	}
	return r.GetRegistrationId(), opts
}

func (e *passkeyEnv) passkeyOf(opts fido.CreationOptions, credID string) fidotest.Passkey {
	handle, err := base64.RawURLEncoding.DecodeString(opts.User.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return fidotest.Passkey{Origin: rpOrigin, Challenge: opts.Challenge, CredID: []byte(credID), UserHandle: handle,
		BackupEligible: true, BackupState: true}
}

func (e *passkeyEnv) add(name, credID string) (fidotest.Passkey, string) {
	e.t.Helper()
	regID, opts := e.begin()
	pk := e.passkeyOf(opts, credID)
	r := must(e.account.ConfirmPasskeyRegistration(e.me(), &chabipb.ConfirmPasskeyRegistrationRequest{
		RegistrationId: regID, Name: name, CredentialJson: string(pk.Registration())}))(e.t)
	return pk, r.GetPasskey().GetId()
}

func (e *passkeyEnv) start() (string, fido.RequestOptions) {
	e.t.Helper()
	r := must(e.auth.BeginPasskeyLogin(e.ctx("origin", rpOrigin), &chabipb.BeginPasskeyLoginRequest{ClientId: e.spa}))(e.t)
	var opts fido.RequestOptions
	if err := json.Unmarshal([]byte(r.GetPublicKeyJson()), &opts); err != nil {
		e.t.Fatalf("public_key_json is not options JSON: %v", err)
	}
	if !strings.HasPrefix(r.GetChallengeId(), "pch_") || r.GetExpiresIn() != 300 || opts.RPID != rpID ||
		len(opts.AllowCredentials) != 0 || opts.UserVerification != "required" {
		e.t.Fatalf("not a passkey challenge: %v", r)
	}
	return r.GetChallengeId(), opts
}

func passkeyAssertion(pk fidotest.Passkey, opts fido.RequestOptions, origin string) string {
	pk.Challenge, pk.Origin = opts.Challenge, origin
	return string(pk.Assertion())
}

func (e *passkeyEnv) finish(chID, cred string, origin string) (*chabipb.FinishPasskeyLoginResponse, error) {
	return e.auth.FinishPasskeyLogin(e.ctx("origin", origin),
		&chabipb.FinishPasskeyLoginRequest{ClientId: e.spa, ChallengeId: chID, CredentialJson: cred})
}

func TestPasskeyGRPC(t *testing.T) {
	e := newPasskeyEnv(t, true, nil)
	if l := must(e.account.ListMyPasskeys(e.me(), &chabipb.ListMyPasskeysRequest{}))(t).GetPasskeys(); len(l) != 0 {
		t.Fatalf("a new user has passkeys: %v", l)
	}
	// Adding needs the password and a signed-in user.
	_, err := e.account.BeginPasskeyRegistration(e.me(), &chabipb.BeginPasskeyRegistrationRequest{Password: "not the password"})
	expect(t, err, codes.Unauthenticated, "invalid_credentials")
	_, err = e.account.BeginPasskeyRegistration(e.ctx(), &chabipb.BeginPasskeyRegistrationRequest{Password: password})
	expect(t, err, codes.Unauthenticated, "unauthenticated")
	regID, opts := e.begin()
	pk := e.passkeyOf(opts, "pk-1")
	good := string(pk.Registration())
	_, err = e.account.ConfirmPasskeyRegistration(e.me(), &chabipb.ConfirmPasskeyRegistrationRequest{RegistrationId: "prg_unknown", Name: "Laptop", CredentialJson: good})
	expect(t, err, codes.InvalidArgument, "invalid_passkey_registration")
	added := must(e.account.ConfirmPasskeyRegistration(e.me(), &chabipb.ConfirmPasskeyRegistrationRequest{
		RegistrationId: regID, Name: "Laptop", CredentialJson: good}))(t).GetPasskey()
	id := added.GetId()
	if added.GetName() != "Laptop" || id == "" || added.GetCreatedAt() == nil || added.GetLastUsedAt() != nil || !added.GetBackedUp() {
		t.Fatalf("the added passkey: %v", added)
	}
	if l := must(e.account.ListMyPasskeys(e.me(), &chabipb.ListMyPasskeysRequest{}))(t).GetPasskeys(); len(l) != 1 || l[0].GetId() != id {
		t.Fatalf("list: %v", l)
	}

	// Sign in with it alone.
	chID, ro := e.start()
	cred := passkeyAssertion(pk, ro, rpOrigin)
	in := must(e.finish(chID, cred, rpOrigin))(t)
	if in.GetUser().GetEmail() != "ada@example.com" || in.GetTokens().GetRefreshToken() == "" {
		t.Fatalf("sign in: %v", in)
	}
	must(e.account.GetMe(e.bearer(in.GetTokens().GetAccessToken()), &chabipb.GetMeRequest{}))(t)
	// A challenge works once.
	_, err = e.finish(chID, cred, rpOrigin)
	expect(t, err, codes.Unauthenticated, "invalid_passkey")
	if must(e.account.ListMyPasskeys(e.me(), &chabipb.ListMyPasskeysRequest{}))(t).GetPasskeys()[0].GetLastUsedAt() == nil {
		t.Fatal("the use was not recorded")
	}

	// The code flow: no MFA is asked and no code is needed.
	passkeyAuthorize := func(f func(*chabipb.AuthorizeRequest)) *chabipb.AuthorizeRequest {
		chID, ro := e.start()
		r := authorizeRequest(e.spa)
		r.Email, r.Password = "", ""
		r.PasskeyChallengeId, r.PasskeyCredentialJson = chID, passkeyAssertion(pk, ro, rpOrigin)
		if f != nil {
			f(r)
		}
		return r
	}
	az := must(e.oauth.Authorize(e.ctx("origin", rpOrigin), passkeyAuthorize(nil)))(t)
	must(e.oauth.Token(e.ctx(), exchange(e.spa, az.GetCode())))(t)
	// A passkey mixed with any other credential field is refused.
	for name, f := range map[string]func(*chabipb.AuthorizeRequest){
		"password":          func(r *chabipb.AuthorizeRequest) { r.Email, r.Password = "ada@example.com", password },
		"mfa code":          func(r *chabipb.AuthorizeRequest) { r.MfaToken, r.MfaCode = "x", "000000" },
		"mfa token":         func(r *chabipb.AuthorizeRequest) { r.MfaToken = "x" },
		"webauthn fields":   func(r *chabipb.AuthorizeRequest) { r.WebauthnChallengeId, r.WebauthnCredentialJson = "wch_x", "{}" },
		"external state":    func(r *chabipb.AuthorizeRequest) { r.ExternalState, r.ExternalCode = "s", "c" },
		"only a challenge":  func(r *chabipb.AuthorizeRequest) { r.PasskeyCredentialJson = "" },
		"only a credential": func(r *chabipb.AuthorizeRequest) { r.PasskeyChallengeId = "" },
	} {
		_, err := e.oauth.Authorize(e.ctx("origin", rpOrigin), passkeyAuthorize(f))
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		expect(t, err, codes.InvalidArgument, "invalid_request")
	}
	// A confidential application finishes with its secret.
	_, err = e.auth.BeginPasskeyLogin(e.ctx(), &chabipb.BeginPasskeyLoginRequest{ClientId: e.client.id})
	expect(t, err, codes.Unauthenticated, "invalid_client")
	must(e.auth.BeginPasskeyLogin(e.basic(e.client), &chabipb.BeginPasskeyLoginRequest{}))(t)

	// Removing needs the password.
	rm := func(id, pw string) error {
		_, err := e.account.RemovePasskey(e.me(), &chabipb.RemovePasskeyRequest{Id: id, Password: pw})
		return err
	}
	expect(t, rm(id, "not the password"), codes.Unauthenticated, "invalid_credentials")
	expect(t, rm("no-such", password), codes.NotFound, "not_found")
	must(e.account.RemovePasskey(e.me(), &chabipb.RemovePasskeyRequest{Id: id, Password: password}))(t)
	if len(must(e.account.ListMyPasskeys(e.me(), &chabipb.ListMyPasskeysRequest{}))(t).GetPasskeys()) != 0 {
		t.Fatal("the passkey was not removed")
	}
	for _, s := range []string{chID, regID, good, cred, password} {
		if strings.Contains(e.logs.String(), s) {
			t.Error("a secret was logged")
		}
	}
}

// Off: every RPC and every passkey field is not_found, before anything is read.
func TestPasskeyGRPCOff(t *testing.T) {
	e := newPasskeyEnv(t, false, nil)
	for name, ctx := range map[string]context.Context{"user": e.me(), "anonymous": e.ctx(), "root": e.root(), "client": e.basic(e.client)} {
		for rpc, err := range map[string]error{
			"list": func() error { _, err := e.account.ListMyPasskeys(ctx, &chabipb.ListMyPasskeysRequest{}); return err }(),
			"begin": func() error {
				_, err := e.account.BeginPasskeyRegistration(ctx, &chabipb.BeginPasskeyRegistrationRequest{Password: password})
				return err
			}(),
			"confirm": func() error {
				_, err := e.account.ConfirmPasskeyRegistration(ctx, &chabipb.ConfirmPasskeyRegistrationRequest{RegistrationId: "x", Name: "x", CredentialJson: "x"})
				return err
			}(),
			"remove": func() error {
				_, err := e.account.RemovePasskey(ctx, &chabipb.RemovePasskeyRequest{Id: "x", Password: password})
				return err
			}(),
			// Unknown and wrong client credentials: still not_found, not invalid_client.
			"start": func() error {
				_, err := e.auth.BeginPasskeyLogin(ctx, &chabipb.BeginPasskeyLoginRequest{ClientId: e.spa})
				return err
			}(),
			"start, unknown client": func() error {
				_, err := e.auth.BeginPasskeyLogin(ctx, &chabipb.BeginPasskeyLoginRequest{ClientId: "no-such-client", ClientSecret: "wrong"})
				return err
			}(),
			"start, wrong secret": func() error {
				_, err := e.auth.BeginPasskeyLogin(ctx, &chabipb.BeginPasskeyLoginRequest{ClientId: e.client.id, ClientSecret: "wrong"})
				return err
			}(),
			"finish": func() error {
				_, err := e.auth.FinishPasskeyLogin(ctx, &chabipb.FinishPasskeyLoginRequest{ClientId: e.spa, ChallengeId: "x", CredentialJson: "x"})
				return err
			}(),
			"finish, unknown client": func() error {
				_, err := e.auth.FinishPasskeyLogin(ctx, &chabipb.FinishPasskeyLoginRequest{ClientId: "no-such-client", ClientSecret: "wrong", ChallengeId: "x", CredentialJson: "x"})
				return err
			}(),
			"finish, wrong secret": func() error {
				_, err := e.auth.FinishPasskeyLogin(ctx, &chabipb.FinishPasskeyLoginRequest{ClientId: e.client.id, ClientSecret: "wrong", ChallengeId: "x", CredentialJson: "x"})
				return err
			}(),
			"admin list": func() error {
				_, err := e.users.ListUserPasskeys(ctx, &chabipb.ListUserPasskeysRequest{TenantId: e.tenant, UserId: e.userID})
				return err
			}(),
			"admin remove": func() error {
				_, err := e.users.RemoveUserPasskey(ctx, &chabipb.RemoveUserPasskeyRequest{TenantId: e.tenant, UserId: e.userID, PasskeyId: "x"})
				return err
			}(),
		} {
			t.Run(name+"/"+rpc, func(t *testing.T) { expect(t, err, codes.NotFound, "not_found") })
		}
	}
	for name, f := range map[string]func(*chabipb.AuthorizeRequest){
		"challenge":  func(r *chabipb.AuthorizeRequest) { r.PasskeyChallengeId = "pch_x" },
		"credential": func(r *chabipb.AuthorizeRequest) { r.PasskeyCredentialJson = "{}" },
		"both":       func(r *chabipb.AuthorizeRequest) { r.PasskeyChallengeId, r.PasskeyCredentialJson = "pch_x", "{}" },
	} {
		r := authorizeRequest(e.spa)
		f(r)
		_, err := e.oauth.Authorize(e.ctx("origin", rpOrigin), r)
		t.Run("authorize "+name, func(t *testing.T) { expect(t, err, codes.NotFound, "not_found") })
	}
	// Without passkey fields Authorize is as it was.
	must(e.oauth.Authorize(e.ctx("origin", rpOrigin), authorizeRequest(e.spa)))(t)
}

func TestPasskeyGRPCThrottled(t *testing.T) {
	for _, on := range []bool{true, false} {
		clock := testutil.NewClock()
		limiter := ratelimit.New(60, 5)
		limiter.SetClock(clock.Now)
		e := newPasskeyEnv(t, on, func(s *setup) { s.limiter = limiter })
		for i := 0; i < 5; i++ { // spend the budget
			e.auth.Login(e.basic(e.client), &chabipb.LoginRequest{Email: "ada@example.com", Password: "nope nope nope"})
		}
		for name, call := range map[string]func(context.Context) error{
			"list": func(c context.Context) error {
				_, err := e.account.ListMyPasskeys(c, &chabipb.ListMyPasskeysRequest{})
				return err
			},
			"begin": func(c context.Context) error {
				_, err := e.account.BeginPasskeyRegistration(c, &chabipb.BeginPasskeyRegistrationRequest{Password: password})
				return err
			},
			"confirm": func(c context.Context) error {
				_, err := e.account.ConfirmPasskeyRegistration(c, &chabipb.ConfirmPasskeyRegistrationRequest{RegistrationId: "x", Name: "x", CredentialJson: "{}"})
				return err
			},
			"remove": func(c context.Context) error {
				_, err := e.account.RemovePasskey(c, &chabipb.RemovePasskeyRequest{Id: "x", Password: password})
				return err
			},
			"start": func(c context.Context) error {
				_, err := e.auth.BeginPasskeyLogin(c, &chabipb.BeginPasskeyLoginRequest{})
				return err
			},
			"finish": func(c context.Context) error {
				_, err := e.auth.FinishPasskeyLogin(c, &chabipb.FinishPasskeyLoginRequest{})
				return err
			},
		} {
			for _, ctx := range []context.Context{e.ctx(), e.me(), e.basic(e.client)} {
				if md := expect(t, call(ctx), codes.ResourceExhausted, "rate_limited"); md["retry_after_seconds"] == "" {
					t.Errorf("on=%v %s: no retry_after_seconds", on, name)
				}
			}
		}
		// The budget refills.
		clock.Advance(time.Minute)
		if on {
			must(e.account.ListMyPasskeys(e.me(), &chabipb.ListMyPasskeysRequest{}))(t)
		}
	}
}

func TestPasskeyGRPCErrors(t *testing.T) {
	e := newPasskeyEnv(t, true, nil)
	pk, _ := e.add("Laptop", "pk-1")
	chID, ro := e.start()
	_, err := e.finish(chID, passkeyAssertion(pk, ro, "https://evil.example"), rpOrigin)
	expect(t, err, codes.Unauthenticated, "invalid_passkey")
	chID, ro = e.start()
	other := pk
	other.CredID = []byte("not-registered")
	_, err = e.finish(chID, passkeyAssertion(other, ro, rpOrigin), rpOrigin)
	expect(t, err, codes.Unauthenticated, "invalid_passkey")
	_, err = e.finish("pch_unknown", "not an object", rpOrigin)
	expect(t, err, codes.Unauthenticated, "invalid_passkey")
	// An origin that is not allowed, for both steps.
	_, err = e.auth.BeginPasskeyLogin(e.ctx("origin", "https://evil.example"), &chabipb.BeginPasskeyLoginRequest{ClientId: e.spa})
	expect(t, err, codes.PermissionDenied, "origin_not_allowed")
	_, err = e.finish(chID, "{}", "https://evil.example")
	expect(t, err, codes.PermissionDenied, "origin_not_allowed")
	// An authenticator that did not store a discoverable credential.
	regID, opts := e.begin()
	nd := e.passkeyOf(opts, "pk-2")
	no := false
	nd.CredProps = &no
	_, err = e.account.ConfirmPasskeyRegistration(e.me(), &chabipb.ConfirmPasskeyRegistrationRequest{RegistrationId: regID, Name: "Bad", CredentialJson: string(nd.Registration())})
	expect(t, err, codes.InvalidArgument, "passkey_not_discoverable")
	// A locked user is refused.
	for range 5 {
		e.auth.Login(e.basic(e.client), &chabipb.LoginRequest{Email: "ada@example.com", Password: "not the password"})
	}
	chID, ro = e.start()
	_, err = e.finish(chID, passkeyAssertion(pk, ro, rpOrigin), rpOrigin)
	expect(t, err, codes.FailedPrecondition, "account_locked")
	// The limit of ten.
	e2 := newPasskeyEnv(t, true, nil)
	for i := range 10 {
		e2.add("Key", "pk-"+string(rune('a'+i)))
	}
	_, err = e2.account.BeginPasskeyRegistration(e2.me(), &chabipb.BeginPasskeyRegistrationRequest{Password: password})
	expect(t, err, codes.AlreadyExists, "too_many_passkeys")
}

func TestPasskeyGRPCAdmin(t *testing.T) {
	e := newPasskeyEnv(t, true, nil)
	_, id := e.add("Laptop", "pk-1")
	list := func(ctx context.Context, tenant string) ([]*chabipb.Passkey, error) {
		r, err := e.users.ListUserPasskeys(ctx, &chabipb.ListUserPasskeysRequest{TenantId: tenant, UserId: e.userID})
		return r.GetPasskeys(), err
	}
	rm := func(ctx context.Context, tenant, key string) error {
		_, err := e.users.RemoveUserPasskey(ctx, &chabipb.RemoveUserPasskeyRequest{TenantId: tenant, UserId: e.userID, PasskeyId: key})
		return err
	}

	// Not an administrator.
	_, err := list(e.me(), e.tenant)
	expect(t, err, codes.PermissionDenied, "forbidden")
	expect(t, rm(e.me(), e.tenant, id), codes.PermissionDenied, "forbidden")
	_, err = list(e.ctx(), e.tenant)
	expect(t, err, codes.Unauthenticated, "unauthenticated")
	expect(t, rm(e.basic(e.client), e.tenant, id), codes.Unauthenticated, "unauthenticated")

	// An administrator of another tenant.
	otherID, otherClient := e.tenant2("other")
	adminID, adminTok := e.user(otherClient, "boss@example.com")
	e.makeAdmin(otherID, adminID)
	boss := e.bearer(adminTok.GetAccessToken())
	_, err = list(boss, e.tenant)
	expect(t, err, codes.PermissionDenied, "forbidden")
	expect(t, rm(boss, e.tenant, id), codes.PermissionDenied, "forbidden")
	// The user named under another tenant is not found.
	_, err = list(e.root(), otherID)
	expect(t, err, codes.NotFound, "not_found")
	expect(t, rm(e.root(), otherID, id), codes.NotFound, "not_found")
	if l, _ := list(e.root(), e.tenant); len(l) != 1 {
		t.Fatalf("a foreign tenant's request changed the passkeys: %v", l)
	}

	// The tenant's administrator lists and removes.
	rootID, rootTok := e.user(e.client, "root@example.com")
	e.makeAdmin(e.tenant, rootID)
	admin := e.bearer(rootTok.GetAccessToken())
	if l := must2(list(admin, e.tenant))(t); len(l) != 1 || l[0].GetId() != id {
		t.Fatalf("the administrator's list: %v", l)
	}
	expect(t, rm(admin, e.tenant, "no-such"), codes.NotFound, "not_found")
	must(e.users.RemoveUserPasskey(admin, &chabipb.RemoveUserPasskeyRequest{TenantId: e.tenant, UserId: e.userID, PasskeyId: id}))(t)
	if l := must2(list(e.root(), e.tenant))(t); len(l) != 0 {
		t.Fatalf("not removed: %v", l)
	}
}

func must2[T any](v T, err error) func(testing.TB) T { return must(v, err) }

// tenant2 creates a second tenant with a confidential application.
func (e *passkeyEnv) tenant2(slug string) (string, client) { return e.harness.tenant(slug) }
