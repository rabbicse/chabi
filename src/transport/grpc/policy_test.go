package grpcapi_test

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// policyValuer is a Tenant, a TenantPolicy or a TenantPolicyValues.
type policyValuer interface {
	GetMfaRequired() string
	GetPasswordMinLength() int32
	GetMaxFailedLogins() int32
	GetLockoutSeconds() int32
}

// policyValues is one set of policy values, as
// "mfa_required password_min_length max_failed_logins lockout_seconds".
func policyValues(v policyValuer) string {
	return fmt.Sprintf("%s %d %d %d", v.GetMfaRequired(), v.GetPasswordMinLength(), v.GetMaxFailedLogins(), v.GetLockoutSeconds())
}

// policyLimits is the limits of a policy, as "min-max" three times.
func policyLimits(p *chabipb.TenantPolicy) string {
	l := p.GetLimits()
	var out []string
	for _, r := range []*chabipb.PolicyRange{l.GetPasswordMinLength(), l.GetMaxFailedLogins(), l.GetLockoutSeconds()} {
		out = append(out, fmt.Sprintf("%d-%d", r.GetMin(), r.GetMax()))
	}
	return strings.Join(out, " ")
}

func i32p(n int32) *int32 { return &n }

func strp(s string) *string { return &s }

// restAnswer is the status and the error of a REST answer.
type restAnswer struct {
	Status  int
	Code    string
	Details map[string]string
}

// restServer serves the REST API on the harness's service, as a second
// transport of the same Chabi instance.
type restServer struct {
	t   *testing.T
	url string
}

func (h *harness) rest() *restServer {
	h.t.Helper()
	api := httpapi.New(h.env.Svc, httpapi.Config{AdminKey: adminKey, Version: "test"}, slog.New(slog.NewJSONHandler(h.logs, nil)))
	srv := httptest.NewServer(api)
	h.t.Cleanup(srv.Close)
	return &restServer{t: h.t, url: srv.URL}
}

// do sends a JSON request. auth is a bearer token, or "id:secret" for HTTP
// Basic.
func (r *restServer) do(method, path, auth string, body map[string]any, headers ...string) restAnswer {
	r.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, r.url+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if id, secret, ok := strings.Cut(auth, ":"); ok {
		req.SetBasicAuth(id, secret)
	} else if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer res.Body.Close()
	out, _ := io.ReadAll(res.Body)
	var parsed struct {
		Error *struct {
			Code    string            `json:"code"`
			Details map[string]string `json:"details"`
		} `json:"error"`
	}
	_ = json.Unmarshal(out, &parsed)
	a := restAnswer{Status: res.StatusCode}
	if parsed.Error != nil {
		a.Code, a.Details = parsed.Error.Code, parsed.Error.Details
	}
	return a
}

func basicAuthOf(c client) string { return c.id + ":" + c.secret }

// sameAsREST requires err to have the given status code and reason, and REST
// to have answered the same request with the same code and details (the
// ErrorInfo metadata, less its request_id). It returns the metadata.
func sameAsREST(t *testing.T, err error, code codes.Code, reason string, rest restAnswer) map[string]string {
	t.Helper()
	md := expect(t, err, code, reason)
	details := maps.Clone(md)
	delete(details, "request_id")
	if len(details) == 0 {
		details = nil
	}
	if rest.Code != reason || !maps.Equal(details, rest.Details) {
		t.Fatalf("gRPC and REST differ\ngRPC: %v %v\nREST: %d %q %v", err, md, rest.Status, rest.Code, rest.Details)
	}
	return md
}

// enrollmentToken checks an mfa_enrollment_required failure, which carries
// only the enrollment_token and its lifetime, as REST's answer to the same
// sign-in does, and returns the token.
func enrollmentToken(t *testing.T, err error, rest restAnswer) string {
	t.Helper()
	md := expect(t, err, codes.Unauthenticated, "mfa_enrollment_required")
	for _, d := range []map[string]string{md, rest.Details} {
		d = maps.Clone(d)
		delete(d, "request_id")
		if d["enrollment_token"] == "" || d["expires_in"] != "600" || len(d) != 2 {
			t.Fatalf("want only an enrollment_token that lasts 600 seconds\ngRPC: %v\nREST: %d %q %v", md, rest.Status, rest.Code, rest.Details)
		}
	}
	if rest.Code != "mfa_enrollment_required" {
		t.Fatalf("REST answered %d %q", rest.Status, rest.Code)
	}
	return md["enrollment_token"]
}

// enrollmentSecret reads the secret of BeginMFAEnrollment's answer.
func enrollmentSecret(t *testing.T, r *chabipb.BeginMFAEnrollmentResponse) []byte {
	t.Helper()
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(r.GetSecret())
	if err != nil || len(secret) == 0 || !strings.Contains(r.GetOtpauthUri(), "secret="+r.GetSecret()) || r.GetExpiresIn() != 600 {
		t.Fatalf("want a secret, a URI that contains it, and 600 seconds: %v", r)
	}
	return secret
}

// wrongCode is a code the authenticator app does not show now.
func (h *harness) wrongCode(secret []byte) string {
	for _, c := range []string{"000000", "111111", "222222", "333333"} {
		if _, ok := security.MatchTOTP(secret, c, h.env.Clock.Now()); !ok {
			return c
		}
	}
	panic("unreachable: at most three codes are accepted at once")
}

// signedInWith introspects an access token with a confidential application
// of its tenant and checks its amr and auth_time.
func (h *harness) signedInWith(c client, access string, amr []string, at time.Time) {
	h.t.Helper()
	in := must(h.auth.Introspect(h.basic(c), &chabipb.IntrospectRequest{Token: access}))(h.t)
	if !in.GetActive() || !reflect.DeepEqual(in.GetAmr(), amr) || in.GetAuthTime() == nil || in.GetAuthTime().AsTime().Unix() != at.Unix() {
		h.t.Fatalf("introspection: %v; want amr %v and auth_time %s", in, amr, at.UTC().Format(time.RFC3339))
	}
}

var signedInWithTOTP = []string{"pwd", "otp", "mfa"}

const enrollPath = "/api/v1/auth/login/mfa/enroll"

// TestTenantPolicy (R15) runs the policy and enrolment at sign-in over gRPC:
// the ErrorInfo reasons and metadata are REST's codes and details, through
// every entry that takes an enrollment_token.
func TestTenantPolicy(t *testing.T) {
	t.Run("direct", func(t *testing.T) {
		h := newHarness(t, withMFA)
		rest := h.rest()
		tid, c := h.tenant("acme")
		tp := "/api/v1/tenants/" + tid + "/policy"
		adminID, adminTok := h.user(c, "admin@example.com")
		h.makeAdmin(tid, adminID)
		adminAccess := adminTok.GetAccessToken()
		admin := h.bearer(adminAccess)
		adaID, _ := h.user(c, "ada@example.com")
		ada := &chabipb.LoginRequest{Email: "ada@example.com", Password: password}
		adaREST := map[string]any{"email": "ada@example.com", "password": password}

		// The tenant's administrator reads the policy. Its etag is the tenant's,
		// and the tenant shows the stored values.
		got := must(h.tenants.GetTenantPolicy(admin, &chabipb.GetTenantPolicyRequest{TenantId: tid}))(t).GetPolicy()
		tag := got.GetEtag()
		ten := must(h.tenants.GetTenant(h.root(), &chabipb.GetTenantRequest{TenantId: tid}))(t).GetTenant()
		if ten.GetEtag() != tag || policyValues(ten) != "off 0 0 0" {
			t.Fatalf("the tenant does not match its policy (etag %s): %v", tag, ten)
		}
		if policyValues(got) != "off 0 0 0" || policyValues(got.GetEffective()) != "off 8 5 600" || policyLimits(got) != "8-128 3-5 600-86400" {
			t.Fatalf("policy: %v", got)
		}

		// A value outside the limits names its field, as REST does.
		for _, v := range []struct {
			req  *chabipb.UpdateTenantPolicyRequest
			rest string
			val  any
		}{
			{&chabipb.UpdateTenantPolicyRequest{MfaRequired: strp("sometimes")}, "mfa_required", "sometimes"},
			{&chabipb.UpdateTenantPolicyRequest{PasswordMinLength: i32p(129)}, "password_min_length", 129},
			{&chabipb.UpdateTenantPolicyRequest{MaxFailedLogins: i32p(6)}, "max_failed_logins", 6},
			{&chabipb.UpdateTenantPolicyRequest{LockoutSeconds: i32p(599)}, "lockout_seconds", 599},
		} {
			v.req.TenantId = tid
			_, err := h.tenants.UpdateTenantPolicy(admin, v.req)
			md := sameAsREST(t, err, codes.InvalidArgument, "validation_failed", rest.do("PATCH", tp, adminAccess, map[string]any{v.rest: v.val}))
			if !strings.Contains(md[v.rest], "must") {
				t.Fatalf("%s: refused without naming the field: %v", v.rest, md)
			}
		}
		_, err := h.tenants.UpdateTenantPolicy(admin, &chabipb.UpdateTenantPolicyRequest{TenantId: tid, PasswordMinLength: i32p(12), IfMatch: strp("")})
		if md := expect(t, err, codes.InvalidArgument, "validation_failed"); md["if_match"] == "" {
			t.Fatalf("an empty if_match: %v", md)
		}

		// A stale if_match is refused; the current one is accepted.
		upd := must(h.tenants.UpdateTenantPolicy(admin, &chabipb.UpdateTenantPolicyRequest{TenantId: tid, PasswordMinLength: i32p(12), IfMatch: &tag}))(t).GetPolicy()
		next := upd.GetEtag()
		if next == tag || upd.GetPasswordMinLength() != 12 || upd.GetEffective().GetPasswordMinLength() != 12 {
			t.Fatalf("the update did not show its change and a new etag: %v", upd)
		}
		_, err = h.tenants.UpdateTenantPolicy(admin, &chabipb.UpdateTenantPolicyRequest{TenantId: tid, MfaRequired: strp("all"), IfMatch: &tag})
		sameAsREST(t, err, codes.FailedPrecondition, "precondition_failed",
			rest.do("PATCH", tp, adminAccess, map[string]any{"mfa_required": "all"}, "If-Match", tag))
		all := must(h.tenants.UpdateTenantPolicy(admin, &chabipb.UpdateTenantPolicyRequest{TenantId: tid, MfaRequired: strp("all"), IfMatch: &next}))(t).GetPolicy()
		if policyValues(all) != "all 12 0 0" || all.GetEffective().GetMfaRequired() != "all" {
			t.Fatalf("policy after the update: %v", all)
		}
		ten = must(h.tenants.GetTenant(h.root(), &chabipb.GetTenantRequest{TenantId: tid}))(t).GetTenant()
		if ten.GetEtag() != all.GetEtag() || policyValues(ten) != "all 12 0 0" {
			t.Fatalf("the update's etag is not the tenant's: %v", ten)
		}
		// The administrator's own session had no second factor: it stops.
		_, err = h.account.GetMe(admin, &chabipb.GetMeRequest{})
		expect(t, err, codes.Unauthenticated, "invalid_token")

		// Ada has no MFA: the password opens nothing and asks for enrolment.
		_, err = h.auth.Login(h.basic(c), ada)
		token := enrollmentToken(t, err, rest.do("POST", "/api/v1/auth/login", basicAuthOf(c), adaREST))
		seen := []string{token}
		_, err = h.auth.BeginMFAEnrollment(h.basic(c), &chabipb.BeginMFAEnrollmentRequest{EnrollmentToken: "not-a-token"})
		sameAsREST(t, err, codes.Unauthenticated, "invalid_enrollment_token",
			rest.do("POST", enrollPath, basicAuthOf(c), map[string]any{"enrollment_token": "not-a-token"}))
		_, err = h.auth.BeginMFAEnrollment(h.ctx(), &chabipb.BeginMFAEnrollmentRequest{EnrollmentToken: token})
		expect(t, err, codes.Unauthenticated, "invalid_client")
		// An enrollment_token is not an mfa_token, and a second step with
		// neither stays invalid_mfa_token.
		_, err = h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{MfaToken: token, MfaCode: "000000"})
		expect(t, err, codes.Unauthenticated, "invalid_mfa_token")
		_, err = h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{MfaCode: "000000"})
		expect(t, err, codes.Unauthenticated, "invalid_mfa_token")
		secret := enrollmentSecret(t, must(h.auth.BeginMFAEnrollment(h.basic(c), &chabipb.BeginMFAEnrollmentRequest{EnrollmentToken: token}))(t))
		seen = append(seen, security.EncodeTOTPSecret(secret))
		code := func() string { return totp(h, secret) }

		_, err = h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{EnrollmentToken: token, MfaCode: h.wrongCode(secret)})
		expect(t, err, codes.Unauthenticated, "invalid_mfa_code")
		_, err = h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{EnrollmentToken: token, MfaToken: token, MfaCode: code()})
		sameAsREST(t, err, codes.InvalidArgument, "invalid_request", rest.do("POST", "/api/v1/auth/login/mfa", basicAuthOf(c),
			map[string]any{"enrollment_token": token, "mfa_token": token, "mfa_code": code()}))
		if !strings.Contains(status.Convert(err).Message(), "enrollment_token") {
			t.Fatalf("the refusal does not name the enrollment_token: %v", err)
		}
		done := must(h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{EnrollmentToken: token, MfaCode: code()}))(t)
		signedIn := h.env.Clock.Now()
		recovery := done.GetRecoveryCodes()
		if len(recovery) != 10 || done.GetUser().GetId() != adaID || done.GetTokens().GetRefreshToken() == "" {
			t.Fatalf("the enrolment did not sign ada in with ten recovery codes: %v", done)
		}
		access := done.GetTokens().GetAccessToken()
		seen = append(append(seen, access, done.GetTokens().GetRefreshToken()), recovery...)
		// The token worked once.
		_, err = h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{EnrollmentToken: token, MfaCode: code()})
		expect(t, err, codes.Unauthenticated, "invalid_enrollment_token")
		_, err = h.auth.BeginMFAEnrollment(h.basic(c), &chabipb.BeginMFAEnrollmentRequest{EnrollmentToken: token})
		expect(t, err, codes.Unauthenticated, "invalid_enrollment_token")

		h.signedInWith(c, access, signedInWithTOTP, signedIn)
		must(h.account.GetMe(h.bearer(access), &chabipb.GetMeRequest{}))(t)

		// The rule keeps MFA on, whatever the user sends.
		for _, d := range []struct{ password, code string }{{password, recovery[0]}, {"wrong", "000000"}} {
			_, err = h.account.DisableMFA(h.bearer(access), &chabipb.DisableMFARequest{Password: d.password, MfaCode: d.code})
			sameAsREST(t, err, codes.PermissionDenied, "mfa_required_by_policy",
				rest.do("POST", "/api/v1/users/me/mfa/disable", access, map[string]any{"password": d.password, "mfa_code": d.code}))
		}
		// The next sign-in is an ordinary second step with mfa_token alone, as
		// before, and the recovery code was not spent by the refusals.
		_, err = h.auth.Login(h.basic(c), ada)
		in := must(h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{MfaToken: challenge(t, err), MfaCode: recovery[0]}))(t)
		if len(in.GetRecoveryCodes()) != 0 {
			t.Fatalf("recovery codes outside enrolment: %v", in)
		}

		logs := h.logs.String()
		if !strings.Contains(logs, "grpc request") {
			t.Fatal("the log was not captured")
		}
		for _, s := range append(seen, password) {
			if strings.Contains(logs, s) {
				t.Error("a secret was logged")
			}
		}
	})

	t.Run("authorize", func(t *testing.T) {
		h := newHarness(t, withMFA)
		rest := h.rest()
		tid, backend := h.tenant("acme")
		spa := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{
			TenantId: tid, Name: "Acme SPA", Type: "public",
			RedirectUris: []string{redirectURI}, AllowedOrigins: []string{"https://app.example.com"},
		}))(t).GetApplication().GetClientId()
		h.user(backend, "ada@example.com")
		must(h.tenants.UpdateTenantPolicy(h.root(), &chabipb.UpdateTenantPolicyRequest{TenantId: tid, MfaRequired: strp("all")}))(t)

		_, err := h.oauth.Authorize(h.ctx(), authorizeRequest(spa))
		token := enrollmentToken(t, err, rest.do("POST", "/api/v1/oauth/authorize", "", map[string]any{
			"client_id": spa, "redirect_uri": redirectURI, "response_type": "code", "state": "xyz-state", "scope": "profile",
			"code_challenge": challengeFor(verifier), "code_challenge_method": "S256", "email": "ada@example.com", "password": password}))
		// The token is the browser app's: the backend cannot use it.
		_, err = h.auth.BeginMFAEnrollment(h.basic(backend), &chabipb.BeginMFAEnrollmentRequest{EnrollmentToken: token})
		expect(t, err, codes.Unauthenticated, "invalid_enrollment_token")
		secret := enrollmentSecret(t, must(h.auth.BeginMFAEnrollment(h.ctx(), &chabipb.BeginMFAEnrollmentRequest{ClientId: spa, EnrollmentToken: token}))(t))
		code := func() string { return totp(h, secret) }

		with := func(set func(r *chabipb.AuthorizeRequest)) *chabipb.AuthorizeRequest {
			r := authorizeRequest(spa)
			r.Email, r.Password = "", ""
			set(r)
			return r
		}
		_, err = h.oauth.Authorize(h.ctx(), with(func(r *chabipb.AuthorizeRequest) { r.EnrollmentToken, r.MfaCode, r.MfaToken = token, code(), token }))
		expect(t, err, codes.InvalidArgument, "invalid_request")
		_, err = h.oauth.Authorize(h.ctx(), with(func(r *chabipb.AuthorizeRequest) {
			r.EnrollmentToken, r.MfaCode, r.Email = token, code(), "ada@example.com"
		}))
		expect(t, err, codes.InvalidArgument, "invalid_request")
		az := must(h.oauth.Authorize(h.ctx(), with(func(r *chabipb.AuthorizeRequest) { r.EnrollmentToken, r.MfaCode = token, code() })))(t)
		signedIn := h.env.Clock.Now()
		if len(az.GetRecoveryCodes()) != 10 || az.GetCode() == "" {
			t.Fatalf("want a code and ten recovery codes: %v", az)
		}
		tokens := must(h.oauth.Token(h.ctx(), exchange(spa, az.GetCode())))(t)
		h.signedInWith(backend, tokens.GetTokens().GetAccessToken(), signedInWithTOTP, signedIn)
		_, err = h.oauth.Authorize(h.ctx(), with(func(r *chabipb.AuthorizeRequest) { r.EnrollmentToken, r.MfaCode = token, code() }))
		expect(t, err, codes.Unauthenticated, "invalid_enrollment_token")

		// An ordinary authorization carries no recovery codes.
		h.env.Clock.Advance(time.Minute)
		_, err = h.oauth.Authorize(h.ctx(), authorizeRequest(spa))
		mfaToken := challenge(t, err)
		if r := must(h.oauth.Authorize(h.ctx(), with(func(r *chabipb.AuthorizeRequest) { r.MfaToken, r.MfaCode = mfaToken, code() })))(t); len(r.GetRecoveryCodes()) != 0 {
			t.Fatalf("recovery codes outside enrolment: %v", r)
		}
	})

	t.Run("sso", func(t *testing.T) {
		w := ssoSetup(t, withMFA)
		h := w.h
		rest := h.rest()
		basic := h.basic(w.signIn)
		must(h.tenants.UpdateTenantPolicy(h.root(), &chabipb.UpdateTenantPolicyRequest{TenantId: w.tenantID, MfaRequired: strp("all")}))(t)

		_, err := h.sso.Authorize(basic, w.request(withLogin))
		token := enrollmentToken(t, err, rest.do("POST", "/api/v1/sso/authorize", basicAuthOf(w.signIn), map[string]any{
			"client_id": w.target, "redirect_uri": redirectURI, "response_type": "code", "state": "xyz-state", "scope": "profile",
			"code_challenge": challengeFor(verifier), "code_challenge_method": "S256", "email": "ada@example.com", "password": password}))
		secret := enrollmentSecret(t, must(h.auth.BeginMFAEnrollment(basic, &chabipb.BeginMFAEnrollmentRequest{EnrollmentToken: token}))(t))
		code := func() string { return totp(h, secret) }

		_, err = h.sso.Authorize(basic, w.request(func(r *chabipb.SSOAuthorizeRequest) { r.EnrollmentToken, r.MfaCode, r.MfaToken = token, code(), token }))
		expect(t, err, codes.InvalidArgument, "invalid_request")
		r := must(h.sso.Authorize(basic, w.request(func(r *chabipb.SSOAuthorizeRequest) { r.EnrollmentToken, r.MfaCode = token, code() })))(t)
		signedIn := h.env.Clock.Now()
		shared := r.GetSsoToken()
		if !strings.HasPrefix(shared, "chso_") || r.GetCode() == "" || len(r.GetRecoveryCodes()) != 10 {
			t.Fatalf("want a code, an sso_token and ten recovery codes: %v", r)
		}
		tokens := must(h.oauth.Token(h.ctx(), exchange(w.target, r.GetCode())))(t)
		h.signedInWith(w.backend, tokens.GetTokens().GetAccessToken(), signedInWithTOTP, signedIn)
		// The shared sign-in gives another code without asking again, and no
		// recovery codes.
		if again := must(h.sso.Authorize(basic, w.request(func(r *chabipb.SSOAuthorizeRequest) { r.SsoToken = shared })))(t); len(again.GetRecoveryCodes()) != 0 {
			t.Fatalf("recovery codes outside enrolment: %v", again)
		}
	})

	t.Run("no_mfa_key", func(t *testing.T) {
		h := newHarness(t, nil)
		rest := h.rest()
		tid, c := h.tenant("acme")
		tp := "/api/v1/tenants/" + tid + "/policy"
		for _, rule := range []string{"admins", "all"} {
			_, err := h.tenants.UpdateTenantPolicy(h.root(), &chabipb.UpdateTenantPolicyRequest{TenantId: tid, MfaRequired: &rule})
			sameAsREST(t, err, codes.PermissionDenied, "mfa_unavailable", rest.do("PATCH", tp, adminKey, map[string]any{"mfa_required": rule}))
		}
		must(h.tenants.UpdateTenantPolicy(h.root(), &chabipb.UpdateTenantPolicyRequest{TenantId: tid, MfaRequired: strp("off"), PasswordMinLength: i32p(10)}))(t)
		if p := must(h.tenants.GetTenantPolicy(h.root(), &chabipb.GetTenantPolicyRequest{TenantId: tid}))(t).GetPolicy(); policyValues(p) != "off 10 0 0" {
			t.Fatalf("policy: %v", p)
		}
		_, err := h.auth.BeginMFAEnrollment(h.basic(c), &chabipb.BeginMFAEnrollmentRequest{EnrollmentToken: "x"})
		sameAsREST(t, err, codes.PermissionDenied, "mfa_unavailable", rest.do("POST", enrollPath, basicAuthOf(c), map[string]any{"enrollment_token": "x"}))
		_, err = h.tenants.GetTenantPolicy(h.root(), &chabipb.GetTenantPolicyRequest{TenantId: "nope"})
		sameAsREST(t, err, codes.NotFound, "not_found", rest.do("GET", "/api/v1/tenants/nope/policy", adminKey, nil))
		_, err = h.tenants.UpdateTenantPolicy(h.root(), &chabipb.UpdateTenantPolicyRequest{TenantId: "nope", PasswordMinLength: i32p(10)})
		sameAsREST(t, err, codes.NotFound, "not_found", rest.do("PATCH", "/api/v1/tenants/nope/policy", adminKey, map[string]any{"password_min_length": 10}))
	})
}

// BeginMFAEnrollment hands out the first code's secret, so it shares the
// limit of every RPC that takes a credential, and the limit applies first.
func TestEnrollmentRPCIsRateLimited(t *testing.T) {
	clock := testutil.NewClock() // stands still unless advanced
	limiter := ratelimit.New(60, 4)
	limiter.SetClock(clock.Now)
	h := newHarness(t, func(s *setup) {
		withMFA(s)
		s.limiter = limiter
	})
	_, c := h.tenant("acme")
	for range 4 {
		_, err := h.auth.BeginMFAEnrollment(h.basic(c), &chabipb.BeginMFAEnrollmentRequest{EnrollmentToken: "x"})
		expect(t, err, codes.Unauthenticated, "invalid_enrollment_token")
	}
	_, err := h.auth.BeginMFAEnrollment(h.basic(c), &chabipb.BeginMFAEnrollmentRequest{EnrollmentToken: "x"})
	expect(t, err, codes.ResourceExhausted, "rate_limited")
	_, err = h.auth.BeginMFAEnrollment(h.ctx(), &chabipb.BeginMFAEnrollmentRequest{EnrollmentToken: "x"})
	expect(t, err, codes.ResourceExhausted, "rate_limited")
}
