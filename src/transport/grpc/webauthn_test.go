package grpcapi_test

import (
	"context"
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

const (
	rpID     = "example.com"
	rpOrigin = "https://app.example.com"
)

func withWebAuthn(on bool) func(*setup) {
	return func(s *setup) {
		s.service = func(o *service.Options) {
			o.MFAKey, o.MaxFailedLogins = strings.Repeat("m", 32), 5
			if on {
				o.WebAuthn = fidotest.Verifier{}
			}
		}
	}
}

// setRP sets the relying party of the tenant's application called name.
func (h *harness) setRP(tenantID, name string) {
	h.t.Helper()
	list := must(h.apps.ListApplications(h.root(), &chabipb.ListApplicationsRequest{TenantId: tenantID}))(h.t)
	for _, a := range list.GetApplications() {
		if a.GetName() != name {
			continue
		}
		rp := rpID
		up := must(h.apps.UpdateApplication(h.root(), &chabipb.UpdateApplicationRequest{TenantId: tenantID, Id: a.GetId(),
			WebauthnRpId: &rp, WebauthnOrigins: &chabipb.StringList{Values: []string{rpOrigin}}}))(h.t).GetApplication()
		if up.GetWebauthnRpId() != rpID || len(up.GetWebauthnOrigins()) != 1 || up.GetWebauthnOrigins()[0] != rpOrigin {
			h.t.Fatalf("the application does not carry its relying party: %v", up)
		}
		return
	}
	h.t.Fatalf("no application %q", name)
}

func (h *harness) publicApp(tenantID string) string {
	h.t.Helper()
	app := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tenantID, Name: "Acme <SPA>", Type: "public",
		RedirectUris: []string{redirectURI}, AllowedOrigins: []string{rpOrigin},
		WebauthnRpId: rpID, WebauthnOrigins: []string{rpOrigin}}))(h.t).GetApplication()
	if app.GetWebauthnRpId() != rpID {
		h.t.Fatal("CreateApplication dropped the relying party")
	}
	return app.GetClientId()
}

func (h *harness) beginKey(access string, secret []byte) (string, fido.CreationOptions) {
	h.t.Helper()
	h.env.Clock.Advance(30 * time.Second)
	r := must(h.account.BeginWebAuthnRegistration(h.bearer(access),
		&chabipb.BeginWebAuthnRegistrationRequest{Password: password, MfaCode: totp(h, secret)}))(h.t)
	var opts fido.CreationOptions
	if err := json.Unmarshal([]byte(r.GetPublicKeyJson()), &opts); err != nil {
		h.t.Fatalf("public_key_json is not options JSON: %v", err)
	}
	if !strings.HasPrefix(r.GetRegistrationId(), "wrg_") || r.GetExpiresIn() != 300 || opts.RP.ID != rpID || opts.Timeout != 300000 {
		h.t.Fatalf("not a registration: %v", r)
	}
	return r.GetRegistrationId(), opts
}

func confirmReq(regID string, opts fido.CreationOptions, name, credID string) *chabipb.ConfirmWebAuthnRegistrationRequest {
	return &chabipb.ConfirmWebAuthnRegistrationRequest{RegistrationId: regID, Name: name,
		CredentialJson: string(fidotest.Registration(rpOrigin, opts, []byte(credID)))}
}

func (h *harness) addKey(access string, secret []byte, name, credID string) string {
	h.t.Helper()
	regID, opts := h.beginKey(access, secret)
	return must(h.account.ConfirmWebAuthnRegistration(h.bearer(access), confirmReq(regID, opts, name, credID)))(h.t).GetCredential().GetId()
}

// startLogin starts a sign-in with a key and returns the challenge ID and options.
func (h *harness) startLogin(ctx context.Context, req *chabipb.BeginWebAuthnLoginRequest) (string, fido.RequestOptions) {
	h.t.Helper()
	r := must(h.auth.BeginWebAuthnLogin(ctx, req))(h.t)
	var opts fido.RequestOptions
	if err := json.Unmarshal([]byte(r.GetPublicKeyJson()), &opts); err != nil {
		h.t.Fatalf("public_key_json is not options JSON: %v", err)
	}
	if !strings.HasPrefix(r.GetChallengeId(), "wch_") || r.GetExpiresIn() != 300 || opts.RPID != rpID ||
		opts.Timeout != 300000 || len(opts.AllowCredentials) == 0 {
		h.t.Fatalf("not a sign-in challenge: %v", r)
	}
	return r.GetChallengeId(), opts
}

func assertion(opts fido.RequestOptions, origin, credID string, count uint32) string {
	return string(fidotest.Assertion(origin, opts, []byte(credID), count))
}

func TestWebAuthn(t *testing.T) {
	h := newHarness(t, withWebAuthn(true))
	tid, c := h.tenant("acme")
	_, tok := h.user(c, "ada@example.com")
	access := tok.GetAccessToken()
	me := h.bearer(access)
	begin := func(pw, code string) error {
		_, err := h.account.BeginWebAuthnRegistration(me, &chabipb.BeginWebAuthnRegistrationRequest{Password: pw, MfaCode: code})
		return err
	}

	expect(t, begin(password, "000000"), codes.AlreadyExists, "webauthn_not_configured")
	h.setRP(tid, "web")
	expect(t, begin(password, "000000"), codes.AlreadyExists, "mfa_not_enabled")
	secret, _ := h.enrol(access)
	if st := must(h.account.GetMyMFA(me, &chabipb.GetMyMFARequest{}))(t); st.GetWebauthnCredentials() != 0 ||
		len(must(h.account.ListMyWebAuthnCredentials(me, &chabipb.ListMyWebAuthnCredentialsRequest{}))(t).GetCredentials()) != 0 {
		t.Fatal("a new MFA record has keys")
	}

	h.env.Clock.Advance(30 * time.Second)
	expect(t, begin("not the password", totp(h, secret)), codes.Unauthenticated, "invalid_credentials")
	expect(t, begin(password, "000000"), codes.Unauthenticated, "invalid_mfa_code")
	regID, opts := h.beginKey(access, secret)
	confirm := func(r *chabipb.ConfirmWebAuthnRegistrationRequest) error {
		_, err := h.account.ConfirmWebAuthnRegistration(me, r)
		return err
	}
	expect(t, confirm(confirmReq("wrg_unknown", opts, "YubiKey", "key-1")), codes.InvalidArgument, "invalid_webauthn_registration")
	expect(t, confirm(&chabipb.ConfirmWebAuthnRegistrationRequest{RegistrationId: regID, Name: "YubiKey", CredentialJson: "not an object"}),
		codes.InvalidArgument, "invalid_webauthn_registration")
	expect(t, confirm(&chabipb.ConfirmWebAuthnRegistrationRequest{RegistrationId: regID, Name: "", CredentialJson: "{}"}),
		codes.InvalidArgument, "validation_failed")
	good := confirmReq(regID, opts, "YubiKey", "key-1")
	added := must(h.account.ConfirmWebAuthnRegistration(me, good))(t).GetCredential()
	if added.GetName() != "YubiKey" || added.GetId() == "" || added.GetCreatedAt() == nil || added.GetLastUsedAt() != nil {
		t.Fatalf("the added key: %v", added)
	}
	// A registration works once; a response that does not verify uses it up.
	expect(t, confirm(confirmReq(regID, opts, "YubiKey", "key-2")), codes.InvalidArgument, "invalid_webauthn_registration")
	regID, opts = h.beginKey(access, secret)
	bad := &chabipb.ConfirmWebAuthnRegistrationRequest{RegistrationId: regID, Name: "Evil",
		CredentialJson: string(fidotest.Registration("https://evil.example", opts, []byte("key-2")))}
	expect(t, confirm(bad), codes.InvalidArgument, "invalid_webauthn_registration")
	expect(t, confirm(confirmReq(regID, opts, "YubiKey", "key-2")), codes.InvalidArgument, "invalid_webauthn_registration")
	// The same authenticator cannot be added twice.
	regID, opts = h.beginKey(access, secret)
	expect(t, confirm(confirmReq(regID, opts, "Again", "key-1")), codes.AlreadyExists, "webauthn_credential_exists")
	list := must(h.account.ListMyWebAuthnCredentials(me, &chabipb.ListMyWebAuthnCredentialsRequest{}))(t).GetCredentials()
	if len(list) != 1 || list[0].GetId() != added.GetId() || list[0].GetLastUsedAt() != nil {
		t.Fatalf("list: %v", list)
	}
	if must(h.account.GetMyMFA(me, &chabipb.GetMyMFARequest{}))(t).GetWebauthnCredentials() != 1 {
		t.Fatal("the MFA status does not count the key")
	}

	// Signing in with the key.
	_, err := h.auth.Login(h.basic(c), &chabipb.LoginRequest{Email: "ada@example.com", Password: password})
	token := challenge(t, err)
	_, err = h.auth.BeginWebAuthnLogin(h.basic(c), &chabipb.BeginWebAuthnLoginRequest{MfaToken: "not-a-token"})
	expect(t, err, codes.Unauthenticated, "invalid_mfa_token")
	_, err = h.auth.BeginWebAuthnLogin(h.ctx(), &chabipb.BeginWebAuthnLoginRequest{MfaToken: token})
	expect(t, err, codes.Unauthenticated, "invalid_client")
	chID, ro := h.startLogin(h.basic(c), &chabipb.BeginWebAuthnLoginRequest{MfaToken: token})
	if a := ro.AllowCredentials[0]; a.Type != "public-key" || a.ID != "a2V5LTE" {
		t.Fatalf("allowCredentials: %+v", ro.AllowCredentials)
	}
	cred := assertion(ro, rpOrigin, "key-1", 1)
	for name, req := range map[string]*chabipb.LoginMFARequest{
		"key and code":        {MfaToken: token, MfaCode: totp(h, secret), WebauthnChallengeId: chID, WebauthnCredentialJson: cred},
		"only a challenge_id": {MfaToken: token, WebauthnChallengeId: chID},
		"only a credential":   {MfaToken: token, WebauthnCredentialJson: cred},
		"key without token":   {WebauthnChallengeId: chID, WebauthnCredentialJson: cred},
	} {
		_, err := h.auth.LoginMFA(h.basic(c), req)
		expect(t, err, codes.InvalidArgument, "invalid_request")
		if !strings.Contains(err.Error(), "send mfa_token with mfa_code or with webauthn_challenge_id and webauthn_credential, or enrollment_token with mfa_code, and nothing else") {
			t.Errorf("%s: message %v", name, err)
		}
	}
	in := must(h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{MfaToken: token, WebauthnChallengeId: chID, WebauthnCredentialJson: cred}))(t)
	must(h.account.GetMe(h.bearer(in.GetTokens().GetAccessToken()), &chabipb.GetMeRequest{}))(t)
	// The token is spent: it starts nothing more and finishes nothing more.
	_, err = h.auth.BeginWebAuthnLogin(h.basic(c), &chabipb.BeginWebAuthnLoginRequest{MfaToken: token})
	expect(t, err, codes.Unauthenticated, "invalid_mfa_token")
	_, err = h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{MfaToken: token, WebauthnChallengeId: chID,
		WebauthnCredentialJson: assertion(ro, rpOrigin, "key-1", 2)})
	expect(t, err, codes.Unauthenticated, "invalid_mfa_token")
	// A challenge works once, even with a right answer and a new token.
	_, err = h.auth.Login(h.basic(c), &chabipb.LoginRequest{Email: "ada@example.com", Password: password})
	token = challenge(t, err)
	_, err = h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{MfaToken: token, WebauthnChallengeId: chID,
		WebauthnCredentialJson: assertion(ro, rpOrigin, "key-1", 2)})
	expect(t, err, codes.Unauthenticated, "invalid_webauthn_credential")
	// A wrong answer is the same code.
	chID, ro = h.startLogin(h.basic(c), &chabipb.BeginWebAuthnLoginRequest{MfaToken: token})
	_, err = h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{MfaToken: token, WebauthnChallengeId: chID,
		WebauthnCredentialJson: assertion(ro, "https://evil.example", "key-1", 3)})
	expect(t, err, codes.Unauthenticated, "invalid_webauthn_credential")
	// A code step still works, and the use was recorded.
	h.env.Clock.Advance(30 * time.Second)
	must(h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{MfaToken: token, MfaCode: totp(h, secret)}))(t)
	if must(h.account.ListMyWebAuthnCredentials(me, &chabipb.ListMyWebAuthnCredentialsRequest{}))(t).GetCredentials()[0].GetLastUsedAt() == nil {
		t.Fatal("the use was not recorded")
	}

	// Removing a key needs the password.
	remove := func(id, pw string) error {
		_, err := h.account.RemoveWebAuthnCredential(me, &chabipb.RemoveWebAuthnCredentialRequest{Id: id, Password: pw})
		return err
	}
	expect(t, remove(added.GetId(), "not the password"), codes.Unauthenticated, "invalid_credentials")
	expect(t, remove("no-such-key", password), codes.NotFound, "not_found")
	must(h.account.RemoveWebAuthnCredential(me, &chabipb.RemoveWebAuthnCredentialRequest{Id: added.GetId(), Password: password}))(t)
	if len(must(h.account.ListMyWebAuthnCredentials(me, &chabipb.ListMyWebAuthnCredentialsRequest{}))(t).GetCredentials()) != 0 {
		t.Fatal("the key was not removed")
	}
	for _, s := range []string{chID, regID, good.GetCredentialJson(), cred, password, token} {
		if strings.Contains(h.logs.String(), s) {
			t.Error("a secret was logged")
		}
	}
}

func TestWebAuthnAuthorize(t *testing.T) {
	h := newHarness(t, withWebAuthn(true))
	tid, backend := h.tenant("acme")
	spa := h.publicApp(tid)
	_, tok := h.user(backend, "ada@example.com")
	h.setRP(tid, "web")
	secret, _ := h.enrol(tok.GetAccessToken())
	h.addKey(tok.GetAccessToken(), secret, "YubiKey", "key-1")

	_, err := h.oauth.Authorize(h.ctx(), authorizeRequest(spa))
	token := challenge(t, err)
	chID, ro := h.startLogin(h.ctx("origin", rpOrigin), &chabipb.BeginWebAuthnLoginRequest{ClientId: spa, MfaToken: token})
	_, err = h.auth.BeginWebAuthnLogin(h.ctx("origin", "https://evil.example"), &chabipb.BeginWebAuthnLoginRequest{ClientId: spa, MfaToken: token})
	expect(t, err, codes.PermissionDenied, "origin_not_allowed")
	cred := assertion(ro, rpOrigin, "key-1", 1)
	with := func(f func(*chabipb.AuthorizeRequest)) *chabipb.AuthorizeRequest {
		r := authorizeRequest(spa)
		r.Email, r.Password = "", ""
		r.MfaToken = token
		f(r)
		return r
	}
	for name, r := range map[string]*chabipb.AuthorizeRequest{
		"key and code": with(func(r *chabipb.AuthorizeRequest) {
			r.MfaCode, r.WebauthnChallengeId, r.WebauthnCredentialJson = totp(h, secret), chID, cred
		}),
		"key and password": with(func(r *chabipb.AuthorizeRequest) {
			r.Password, r.WebauthnChallengeId, r.WebauthnCredentialJson = password, chID, cred
		}),
		"only a challenge_id": with(func(r *chabipb.AuthorizeRequest) { r.WebauthnChallengeId = chID }),
	} {
		_, err := h.oauth.Authorize(h.ctx("origin", rpOrigin), r)
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		expect(t, err, codes.InvalidArgument, "invalid_request")
	}
	good := with(func(r *chabipb.AuthorizeRequest) { r.WebauthnChallengeId, r.WebauthnCredentialJson = chID, cred })
	_, err = h.oauth.Authorize(h.ctx("origin", "https://evil.example"), good)
	expect(t, err, codes.PermissionDenied, "origin_not_allowed")
	az := must(h.oauth.Authorize(h.ctx("origin", rpOrigin), good))(t)
	must(h.oauth.Token(h.ctx(), exchange(spa, az.GetCode())))(t)
	again := with(func(r *chabipb.AuthorizeRequest) {
		r.WebauthnChallengeId, r.WebauthnCredentialJson = chID, assertion(ro, rpOrigin, "key-1", 2)
	})
	// The token is spent.
	_, err = h.oauth.Authorize(h.ctx("origin", rpOrigin), again)
	expect(t, err, codes.Unauthenticated, "invalid_mfa_token")
	// The challenge works once, even with a new token.
	_, err = h.oauth.Authorize(h.ctx(), authorizeRequest(spa))
	again.MfaToken = challenge(t, err)
	_, err = h.oauth.Authorize(h.ctx("origin", rpOrigin), again)
	expect(t, err, codes.Unauthenticated, "invalid_webauthn_credential")
}

func TestWebAuthnErrors(t *testing.T) {
	// Without a verifier every RPC and every WebAuthn field is not_found,
	// before authentication, passwords or counting.
	h := newHarness(t, withWebAuthn(false))
	tid, c := h.tenant("acme")
	spa := h.publicApp(tid)
	_, tok := h.user(c, "ada@example.com")
	secret, _ := h.enrol(tok.GetAccessToken())
	_, err := h.auth.Login(h.basic(c), &chabipb.LoginRequest{Email: "ada@example.com", Password: password})
	token := challenge(t, err)
	for _, ctx := range []string{tok.GetAccessToken(), ""} {
		cx := h.ctx()
		if ctx != "" {
			cx = h.bearer(ctx)
		}
		_, err := h.account.ListMyWebAuthnCredentials(cx, &chabipb.ListMyWebAuthnCredentialsRequest{})
		expect(t, err, codes.NotFound, "not_found")
		_, err = h.account.BeginWebAuthnRegistration(cx, &chabipb.BeginWebAuthnRegistrationRequest{Password: password, MfaCode: "x"})
		expect(t, err, codes.NotFound, "not_found")
		_, err = h.account.ConfirmWebAuthnRegistration(cx, &chabipb.ConfirmWebAuthnRegistrationRequest{RegistrationId: "x", Name: "x", CredentialJson: "{}"})
		expect(t, err, codes.NotFound, "not_found")
		_, err = h.account.RemoveWebAuthnCredential(cx, &chabipb.RemoveWebAuthnCredentialRequest{Id: "x", Password: password})
		expect(t, err, codes.NotFound, "not_found")
		_, err = h.auth.BeginWebAuthnLogin(h.ctx(), &chabipb.BeginWebAuthnLoginRequest{MfaToken: token})
		expect(t, err, codes.NotFound, "not_found")
	}
	for name, req := range map[string]*chabipb.LoginMFARequest{
		"both":                {MfaToken: token, WebauthnChallengeId: "wch_x", WebauthnCredentialJson: "{}"},
		"only a challenge_id": {MfaToken: token, WebauthnChallengeId: "wch_x"},
		"only a credential":   {MfaToken: token, WebauthnCredentialJson: "{}"},
		"with a code":         {MfaToken: token, MfaCode: totp(h, secret), WebauthnCredentialJson: "x"},
	} {
		_, err := h.auth.LoginMFA(h.basic(c), req)
		expect(t, err, codes.NotFound, "not_found")
		_, err = h.auth.LoginMFA(h.ctx(), req)
		expect(t, err, codes.NotFound, "not_found")
		a := authorizeRequest(spa)
		a.MfaToken, a.WebauthnChallengeId, a.WebauthnCredentialJson = token, req.WebauthnChallengeId, req.WebauthnCredentialJson
		_, err = h.oauth.Authorize(h.ctx("origin", rpOrigin), a)
		expect(t, err, codes.NotFound, "not_found")
		_ = name
	}
	if must(h.account.GetMyMFA(h.bearer(tok.GetAccessToken()), &chabipb.GetMyMFARequest{}))(t).GetWebauthnCredentials() != 0 {
		t.Fatal("keys counted while WebAuthn is off")
	}
	// Nothing was used up: the code still signs in.
	must(h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{MfaToken: token, MfaCode: totp(h, secret)}))(t)

	// A code step keeps its answers whether WebAuthn is on or off.
	for _, on := range []bool{true, false} {
		h := newHarness(t, withWebAuthn(on))
		_, c := h.tenant("acme")
		_, tok := h.user(c, "ada@example.com")
		secret, _ := h.enrol(tok.GetAccessToken())
		for name, req := range map[string]*chabipb.LoginMFARequest{
			"empty token":   {MfaToken: "", MfaCode: totp(h, secret)},
			"unknown token": {MfaToken: "not-a-token", MfaCode: totp(h, secret)},
			"nothing":       {},
		} {
			_, err := h.auth.LoginMFA(h.basic(c), req)
			if status := errorInfo(err); status == nil || status.GetReason() != "invalid_mfa_token" {
				t.Errorf("WebAuthn on=%v, %s: got %v, want invalid_mfa_token", on, name, err)
			}
		}
	}

	// With a verifier: wrong answers and mixing.
	h = newHarness(t, withWebAuthn(true))
	tid, c = h.tenant("acme")
	_, tok = h.user(c, "ada@example.com")
	h.setRP(tid, "web")
	secret, _ = h.enrol(tok.GetAccessToken())
	h.addKey(tok.GetAccessToken(), secret, "YubiKey", "key-1")
	_, err = h.auth.Login(h.basic(c), &chabipb.LoginRequest{Email: "ada@example.com", Password: password})
	token = challenge(t, err)
	_, err = h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{MfaToken: token, WebauthnChallengeId: "wch_unknown", WebauthnCredentialJson: "not an object"})
	expect(t, err, codes.Unauthenticated, "invalid_webauthn_credential")
	chID, ro := h.startLogin(h.basic(c), &chabipb.BeginWebAuthnLoginRequest{MfaToken: token})
	_, err = h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{MfaToken: token, MfaCode: "000000", WebauthnChallengeId: chID,
		WebauthnCredentialJson: assertion(ro, rpOrigin, "key-1", 1)})
	expect(t, err, codes.InvalidArgument, "invalid_request")
	_, err = h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{MfaToken: token, WebauthnChallengeId: chID,
		WebauthnCredentialJson: assertion(ro, "https://evil.example", "key-1", 1)})
	expect(t, err, codes.Unauthenticated, "invalid_webauthn_credential")

	// With a verifier the account RPCs need a signed-in user.
	_, err = h.account.ListMyWebAuthnCredentials(h.ctx(), &chabipb.ListMyWebAuthnCredentialsRequest{})
	expect(t, err, codes.Unauthenticated, "unauthenticated")
	_, err = h.account.ListMyWebAuthnCredentials(h.root(), &chabipb.ListMyWebAuthnCredentialsRequest{})
	expect(t, err, codes.PermissionDenied, "forbidden")
}

// Every new RPC is rate limited before anything is checked, with or without
// a verifier.
func TestWebAuthnIsRateLimited(t *testing.T) {
	for _, on := range []bool{true, false} {
		clock := testutil.NewClock()
		limiter := ratelimit.New(60, 2)
		limiter.SetClock(clock.Now)
		h := newHarness(t, func(s *setup) { withWebAuthn(on)(s); s.limiter = limiter })
		_, c := h.tenant("acme")
		for range 2 {
			_, err := h.auth.Login(h.basic(c), &chabipb.LoginRequest{Email: "ada@example.com", Password: "nope nope nope"})
			expect(t, err, codes.Unauthenticated, "invalid_credentials")
		}
		me := h.bearer("not-a-token")
		var errs []error
		_, err := h.account.ListMyWebAuthnCredentials(me, &chabipb.ListMyWebAuthnCredentialsRequest{})
		errs = append(errs, err)
		_, err = h.account.BeginWebAuthnRegistration(me, &chabipb.BeginWebAuthnRegistrationRequest{})
		errs = append(errs, err)
		_, err = h.account.ConfirmWebAuthnRegistration(me, &chabipb.ConfirmWebAuthnRegistrationRequest{})
		errs = append(errs, err)
		_, err = h.account.RemoveWebAuthnCredential(me, &chabipb.RemoveWebAuthnCredentialRequest{})
		errs = append(errs, err)
		_, err = h.auth.BeginWebAuthnLogin(h.basic(c), &chabipb.BeginWebAuthnLoginRequest{MfaToken: "x"})
		errs = append(errs, err)
		_, err = h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{MfaToken: "x", WebauthnChallengeId: "y", WebauthnCredentialJson: "{}"})
		errs = append(errs, err)
		for i, err := range errs {
			if md := expect(t, err, codes.ResourceExhausted, "rate_limited"); md["retry_after_seconds"] == "" {
				t.Errorf("call %d: no retry_after_seconds", i)
			}
		}
		// The status takes no password or code, so it is not limited.
		_, err = h.account.GetMyMFA(h.ctx(), &chabipb.GetMyMFARequest{})
		expect(t, err, codes.Unauthenticated, "unauthenticated")
	}
}
