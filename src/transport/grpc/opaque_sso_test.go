package grpcapi_test

import (
	"testing"

	"google.golang.org/grpc/codes"

	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// OPAQUE sign-in (experimental) next to prompt, max_age and single sign-on
// (not ready to use). internal/httpapi and the GraphQL module have the same tests.

// prompt=none and prompt=consent are answered before the proof is looked at, so
// the sign-in is not used up. max_age=0 is met by the proof.
func TestOPAQUEGRPCWithPromptAndMaxAge(t *testing.T) {
	h := newHarness(t, withOPAQUE(true))
	rest := h.rest()
	tid, c := h.tenant("acme")
	spa := h.publicApp(tid)
	h.opaqueSignUp(c, "ada@example.com")
	loginID, ke3 := h.opaqueStartPublic(spa, "ada@example.com")
	restID, restKE3 := h.opaqueStartPublic(spa, "ada@example.com")
	send := func(prompt string, maxAge int64) (*chabipb.AuthorizeResponse, error) {
		return h.opaqueAuthorize(spa, func(r *chabipb.AuthorizeRequest) {
			opaquePair(loginID, ke3)(r)
			r.Prompt, r.MaxAge = prompt, &maxAge
		})
	}
	for prompt, reason := range map[string]string{"none": "login_required", "consent": "consent_required", "none login": "invalid_request"} {
		_, err := send(prompt, 3600)
		sameAsREST(t, err, codes.InvalidArgument, reason, rest.do("POST", "/api/v1/oauth/authorize", "", map[string]any{
			"client_id": spa, "redirect_uri": redirectURI, "response_type": "code", "state": "xyz-state", "scope": "profile",
			"code_challenge": challengeFor(verifier), "code_challenge_method": "S256", "prompt": prompt, "max_age": 3600,
			"opaque_login_id": restID, "ke3": pake.EncodeText(restKE3)}))
	}
	h.redeemed(spa, must(send("login", 0))(t), "ada@example.com")
}

// Single sign-on takes no mfa_token or enrollment_token that follows an OPAQUE
// proof (its request has no OPAQUE field at all). A refused token still works at
// the sign-in app's own second step. After a switch to OPAQUE an older sso_token
// opens nothing.
func TestSSOWithOPAQUEGRPC(t *testing.T) {
	w := ssoSetup(t, withOPAQUE(true))
	h, basic := w.h, w.h.basic(w.signIn)
	for _, field := range []string{"opaque_login_id", "ke3"} {
		if (&chabipb.SSOAuthorizeRequest{}).ProtoReflect().Descriptor().Fields().ByTextName(field) != nil {
			t.Errorf("SSOAuthorizeRequest has the field %s", field)
		}
	}

	// ada has a password and a shared sign-in, and switches to OPAQUE.
	silent := func(token string) error {
		_, err := h.sso.Authorize(basic, w.request(func(r *chabipb.SSOAuthorizeRequest) { r.SsoToken, r.Prompt = token, "none" }))
		return err
	}
	shared := must(h.sso.Authorize(basic, w.request(withLogin)))(t).GetSsoToken()
	if err := silent(shared); err != nil {
		t.Fatal(err)
	}
	access := must(h.auth.Login(basic, &chabipb.LoginRequest{Email: "ada@example.com", Password: password}))(t).GetTokens().GetAccessToken()
	id, record := h.registered(must(h.startSwitch(h.bearer(access)))(t))
	must(h.account.FinishOPAQUESwitch(h.bearer(access), &chabipb.FinishOPAQUESwitchRequest{RegistrationId: id, Record: record}))(t)
	wantPromptRedirect(t, "after a switch", expect(t, silent(shared), codes.InvalidArgument, "login_required"))

	refused := func(mfaToken, enrollmentToken, code string) {
		t.Helper()
		_, err := h.sso.Authorize(basic, w.request(func(r *chabipb.SSOAuthorizeRequest) {
			r.MfaToken, r.EnrollmentToken, r.MfaCode = mfaToken, enrollmentToken, code
		}))
		expect(t, err, codes.InvalidArgument, "invalid_request")
		must(h.auth.LoginMFA(basic, &chabipb.LoginMFARequest{MfaToken: mfaToken, EnrollmentToken: enrollmentToken, MfaCode: code}))(t)
	}
	secret, _ := h.enrol(access)
	loginID, ke3 := h.opaqueStart(basic, "ada@example.com")
	_, err := h.opaqueFinish(w.signIn, loginID, ke3)
	refused(challenge(t, err), "", totp(h, secret))

	h.opaqueSignUp(w.signIn, "bob@example.com")
	must(h.tenants.UpdateTenantPolicy(h.root(), &chabipb.UpdateTenantPolicyRequest{TenantId: w.tenantID, MfaRequired: strp("all")}))(t)
	restID, restKE3 := h.opaqueStart(basic, "bob@example.com")
	answer := h.rest().do("POST", "/api/v1/auth/opaque/login/finish", basicAuthOf(w.signIn), map[string]any{"login_id": restID, "ke3": pake.EncodeText(restKE3)})
	loginID, ke3 = h.opaqueStart(basic, "bob@example.com")
	_, err = h.opaqueFinish(w.signIn, loginID, ke3)
	token := enrollmentToken(t, err, answer)
	secret = enrollmentSecret(t, must(h.auth.BeginMFAEnrollment(basic, &chabipb.BeginMFAEnrollmentRequest{EnrollmentToken: token}))(t))
	refused("", token, totp(h, secret))
}
