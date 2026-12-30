package grpcapi_test

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"

	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

func withMFA(s *setup) {
	s.service = func(o *service.Options) { o.MFAKey, o.MaxFailedLogins = strings.Repeat("m", 32), 5 }
}

func totp(h *harness, secret []byte) string {
	return testutil.TOTP(h.env.Clock, secret)
}

// enrol turns MFA on and moves to the next code. It returns the secret and
// the recovery codes.
func (h *harness) enrol(access string) (secret []byte, recovery []string) {
	h.t.Helper()
	b := must(h.account.BeginTOTP(h.bearer(access), &chabipb.BeginTOTPRequest{Password: password}))(h.t)
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(b.GetSecret())
	if err != nil || !strings.Contains(b.GetOtpauthUri(), "secret="+b.GetSecret()) || b.GetExpiresIn() != 600 {
		h.t.Fatal("BeginTOTP must return the secret, a URI that contains it, and 600 seconds")
	}
	c := must(h.account.ConfirmTOTP(h.bearer(access), &chabipb.ConfirmTOTPRequest{MfaCode: totp(h, secret)}))(h.t)
	if len(c.GetRecoveryCodes()) != 10 {
		h.t.Fatalf("got %d recovery codes, want 10", len(c.GetRecoveryCodes()))
	}
	h.env.Clock.Advance(time.Minute)
	return secret, c.GetRecoveryCodes()
}

// challenge reads the mfa_token from the error that asks for a code.
func challenge(t *testing.T, err error) string {
	t.Helper()
	md := expect(t, err, codes.Unauthenticated, "mfa_required")
	if md["mfa_token"] == "" || md["expires_in"] != "300" {
		t.Fatal("want an mfa_token that lasts 300 seconds")
	}
	return md["mfa_token"]
}

func TestMFA(t *testing.T) {
	h := newHarness(t, withMFA)
	_, c := h.tenant("acme")
	_, tok := h.user(c, "ada@example.com")
	me, login := h.bearer(tok.GetAccessToken()), &chabipb.LoginRequest{Email: "ada@example.com", Password: password}

	if st := must(h.account.GetMyMFA(me, &chabipb.GetMyMFARequest{}))(t); st.GetEnabled() || st.GetEnabledAt() != nil {
		t.Fatalf("MFA must start turned off: %v", st)
	}
	_, err := h.account.BeginTOTP(me, &chabipb.BeginTOTPRequest{Password: "not the password"})
	expect(t, err, codes.Unauthenticated, "invalid_credentials")
	secret, recovery := h.enrol(tok.GetAccessToken())
	if st := must(h.account.GetMyMFA(me, &chabipb.GetMyMFARequest{}))(t); !st.GetEnabled() || st.GetEnabledAt() == nil || st.GetRecoveryCodesLeft() != 10 {
		t.Fatalf("after setup: %v", st)
	}

	_, err = h.auth.Login(h.basic(c), login)
	token := challenge(t, err)
	_, err = h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{MfaToken: "not-a-token", MfaCode: totp(h, secret)})
	expect(t, err, codes.Unauthenticated, "invalid_mfa_token")
	_, err = h.auth.LoginMFA(h.ctx(), &chabipb.LoginMFARequest{MfaToken: token, MfaCode: totp(h, secret)})
	expect(t, err, codes.Unauthenticated, "invalid_client")
	in := must(h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{MfaToken: token, MfaCode: totp(h, secret)}))(t)
	if in.GetUser().GetEmail() != "ada@example.com" {
		t.Fatal("LoginMFA returned another user")
	}
	must(h.account.GetMe(h.bearer(in.GetTokens().GetAccessToken()), &chabipb.GetMeRequest{}))(t)
	// The token is spent, even with a code that was never used.
	_, err = h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{MfaToken: token, MfaCode: recovery[0]})
	expect(t, err, codes.Unauthenticated, "invalid_mfa_token")
	_, err = h.auth.Login(h.basic(c), login)
	token = challenge(t, err)
	_, err = h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{MfaToken: token, MfaCode: totp(h, secret)})
	expect(t, err, codes.Unauthenticated, "invalid_mfa_code")
	must(h.auth.LoginMFA(h.ctx(), &chabipb.LoginMFARequest{ClientId: c.id, ClientSecret: c.secret, MfaToken: token, MfaCode: recovery[0]}))(t)

	_, err = h.account.RegenerateRecoveryCodes(me, &chabipb.RegenerateRecoveryCodesRequest{Password: "not the password", MfaCode: recovery[1]})
	expect(t, err, codes.Unauthenticated, "invalid_credentials")
	replaced := must(h.account.RegenerateRecoveryCodes(me, &chabipb.RegenerateRecoveryCodesRequest{Password: password, MfaCode: recovery[1]}))(t).GetRecoveryCodes()
	if len(replaced) != 10 {
		t.Fatalf("got %d new recovery codes", len(replaced))
	}
	_, err = h.account.DisableMFA(me, &chabipb.DisableMFARequest{Password: password, MfaCode: recovery[2]})
	expect(t, err, codes.Unauthenticated, "invalid_mfa_code")
	must(h.account.DisableMFA(me, &chabipb.DisableMFARequest{Password: password, MfaCode: replaced[0]}))(t)
	must(h.auth.Login(h.basic(c), login))(t)

	if !strings.Contains(h.logs.String(), "LoginMFA") {
		t.Fatal("the log was not captured")
	}
	for _, s := range append(recovery, token, security.EncodeTOTPSecret(secret), replaced[0], password) {
		if strings.Contains(h.logs.String(), s) {
			t.Error("a secret was logged")
		}
	}
}

func TestMFAAuthorize(t *testing.T) {
	h := newHarness(t, withMFA)
	tid, backend := h.tenant("acme")
	spa := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: "SPA", Type: "public",
		RedirectUris: []string{redirectURI}, AllowedOrigins: []string{"https://app.example.com"}}))(t).GetApplication().GetClientId()
	_, tok := h.user(backend, "ada@example.com")
	secret, _ := h.enrol(tok.GetAccessToken())

	_, err := h.oauth.Authorize(h.ctx(), authorizeRequest(spa))
	token := challenge(t, err)
	req := authorizeRequest(spa)
	req.MfaToken, req.MfaCode = token, totp(h, secret)
	_, err = h.oauth.Authorize(h.ctx(), req)
	expect(t, err, codes.InvalidArgument, "invalid_request")
	req.Email, req.Password = "", ""
	_, err = h.oauth.Authorize(h.ctx("origin", "https://evil.example"), req)
	expect(t, err, codes.PermissionDenied, "origin_not_allowed")
	az := must(h.oauth.Authorize(h.ctx("origin", "https://app.example.com"), req))(t)
	must(h.oauth.Token(h.ctx(), exchange(spa, az.GetCode())))(t)

	// LoginMFA checks the application's origin too.
	h.env.Clock.Advance(time.Minute)
	_, err = h.auth.Login(h.ctx("origin", "https://app.example.com"), &chabipb.LoginRequest{ClientId: spa, Email: "ada@example.com", Password: password})
	second := &chabipb.LoginMFARequest{ClientId: spa, MfaToken: challenge(t, err), MfaCode: totp(h, secret)}
	_, err = h.auth.LoginMFA(h.ctx("origin", "https://evil.example"), second)
	expect(t, err, codes.PermissionDenied, "origin_not_allowed")
	must(h.auth.LoginMFA(h.ctx("origin", "https://app.example.com"), second))(t)
}

// TestPrivilegeChecks checks who may call ResetUserMFA. This checks its effect,
// and that an administrator cannot use it on another tenant's user.
func TestResetUserMFA(t *testing.T) {
	h := newHarness(t, withMFA)
	tid, c := h.tenant("acme")
	uid, tok := h.user(c, "ada@example.com")
	req := &chabipb.ResetUserMFARequest{TenantId: tid, Id: uid}
	_, err := h.users.ResetUserMFA(h.root(), req)
	expect(t, err, codes.AlreadyExists, "mfa_not_enabled")
	h.enrol(tok.GetAccessToken())

	otherID, otherClient := h.tenant("other")
	eve, eveTok := h.user(otherClient, "eve@example.com")
	h.makeAdmin(otherID, eve)
	admin := h.bearer(eveTok.GetAccessToken())
	_, err = h.users.ResetUserMFA(admin, req)
	expect(t, err, codes.PermissionDenied, "forbidden")
	_, err = h.users.ResetUserMFA(admin, &chabipb.ResetUserMFARequest{TenantId: otherID, Id: uid})
	expect(t, err, codes.NotFound, "not_found")
	login := &chabipb.LoginRequest{Email: "ada@example.com", Password: password}
	_, err = h.auth.Login(h.basic(c), login)
	challenge(t, err)

	must(h.users.ResetUserMFA(h.root(), req))(t)
	must(h.auth.Login(h.basic(c), login))(t)
}
