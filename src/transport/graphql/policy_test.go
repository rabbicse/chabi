package graphqlapi_test

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/security"
)

const policyFields = `mfaRequired passwordMinLength maxFailedLogins lockoutSeconds signUp
	effective { mfaRequired passwordMinLength maxFailedLogins lockoutSeconds signUp }
	limits { passwordMinLength { min max } maxFailedLogins { min max } lockoutSeconds { min max } }
	etag`

const (
	policyQuery          = `query($t: ID!) { tenantPolicy(tenantId: $t) { ` + policyFields + ` } }`
	updatePolicyMutation = `mutation($t: ID!, $in: TenantPolicyInput!, $m: String) {
		updateTenantPolicy(tenantId: $t, input: $in, ifMatch: $m) { ` + policyFields + ` }
	}`
	enrollMutation = `mutation($e: String!, $c: String) {
		beginMfaEnrollment(enrollmentToken: $e, clientId: $c) { secret otpauthUri expiresIn }
	}`
	secondStepMutation = `mutation($e: String, $t: String, $c: String) {
		loginMfa(enrollmentToken: $e, mfaToken: $t, mfaCode: $c) { tokens { accessToken refreshToken } user { id } recoveryCodes }
	}`
	introspectAMRQuery = `query($token: String!) { introspectToken(token: $token) { active amr authTime } }`
	enrollPath         = "/api/v1/auth/login/mfa/enroll"
)

// policyValues is one set of policy values at path, as
// "mfaRequired passwordMinLength maxFailedLogins lockoutSeconds".
func policyValues(r result, path string) string {
	return fmt.Sprintf("%v %v %v %v", r.at(path+".mfaRequired"), r.at(path+".passwordMinLength"),
		r.at(path+".maxFailedLogins"), r.at(path+".lockoutSeconds"))
}

// policyLimits is the limits of the policy at path, as "min-max" three times.
func policyLimits(r result, path string) string {
	var out []string
	for _, f := range []string{"passwordMinLength", "maxFailedLogins", "lockoutSeconds"} {
		out = append(out, fmt.Sprintf("%v-%v", r.at(path+".limits."+f+".min"), r.at(path+".limits."+f+".max")))
	}
	return strings.Join(out, " ")
}

// restAnswer is the status and the error of a REST answer.
type restAnswer struct {
	Status  int
	Code    string
	Details map[string]string
}

// rest sends a JSON request to the REST API of the same server. auth is a
// bearer token, or "id:secret" for HTTP Basic.
func (h *harness) rest(method, path, auth string, body M, headers ...string) restAnswer {
	h.t.Helper()
	var rd io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rd = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, h.srv.URL+path, rd)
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
		h.t.Fatal(err)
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

// sameAsREST requires g to fail with code want, and REST to have answered the
// same request with the same code and details.
func (h *harness) sameAsREST(g result, want string, rest restAnswer) result {
	h.t.Helper()
	h.fails(g, want)
	if rest.Code != want || !maps.Equal(g.Errors[0].Extensions.Details, rest.Details) {
		h.t.Fatalf("GraphQL and REST differ\nGraphQL: %s\nREST: %d %q %v", g.Raw, rest.Status, rest.Code, rest.Details)
	}
	return g
}

// enrollmentToken checks an mfa_enrollment_required failure, which carries
// only the enrollment_token and its lifetime, as REST's answer to the same
// sign-in does, and returns the token.
func (h *harness) enrollmentToken(g result, rest restAnswer) string {
	h.t.Helper()
	h.fails(g, "mfa_enrollment_required")
	for _, d := range []map[string]string{g.Errors[0].Extensions.Details, rest.Details} {
		if d["enrollment_token"] == "" || d["expires_in"] != "600" || len(d) != 2 {
			h.t.Fatalf("want only an enrollment_token that lasts 600 seconds\nGraphQL: %s\nREST: %d %q %v", g.Raw, rest.Status, rest.Code, rest.Details)
		}
	}
	if rest.Code != "mfa_enrollment_required" {
		h.t.Fatalf("REST answered %d %q", rest.Status, rest.Code)
	}
	return g.Errors[0].Extensions.Details["enrollment_token"]
}

// enrollmentSecret reads the secret of beginMfaEnrollment's answer.
func (h *harness) enrollmentSecret(r result) []byte {
	h.t.Helper()
	text := r.str("beginMfaEnrollment.secret")
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(text)
	if err != nil || len(secret) == 0 || !strings.Contains(r.str("beginMfaEnrollment.otpauthUri"), "secret="+text) ||
		r.num("beginMfaEnrollment.expiresIn") != 600 {
		h.t.Fatalf("want a secret, a URI that contains it, and 600 seconds: %s", r.Raw)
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

// stringList returns the list of strings at path; nil when it is null.
func stringList(r result, path string) []string {
	l, _ := r.at(path).([]any)
	var out []string
	for _, v := range l {
		out = append(out, v.(string))
	}
	return out
}

// signedInWith introspects an access token with a confidential application
// of its tenant and checks its amr and authTime.
func (h *harness) signedInWith(client, access string, amr []string, at time.Time) {
	h.t.Helper()
	in := h.ok(h.gql(client, introspectAMRQuery, M{"token": access}))
	when, err := time.Parse(time.RFC3339, in.str("introspectToken.authTime"))
	if in.at("introspectToken.active") != true || !reflect.DeepEqual(stringList(in, "introspectToken.amr"), amr) ||
		err != nil || when.Unix() != at.Unix() {
		h.t.Fatalf("introspection: %s; want amr %v and authTime %s", in.Raw, amr, at.UTC().Format(time.RFC3339))
	}
}

var signedInWithTOTP = []string{"pwd", "otp", "mfa"}

// TestTenantPolicy (R15) runs the policy and enrolment at sign-in over
// GraphQL: the codes and details are REST's, through every entry that takes
// an enrollmentToken.
func TestTenantPolicy(t *testing.T) {
	t.Run("direct", func(t *testing.T) {
		h := newHarness(t, withMFA)
		tid, client := h.tenant("acme")
		tp := "/api/v1/tenants/" + tid + "/policy"
		adminID, adminAccess, _ := h.user(client, "admin@example.com")
		h.makeAdmin(tid, adminID)
		adaID, _, _ := h.user(client, "ada@example.com")
		ada := M{"email": "ada@example.com", "password": password}

		// The tenant's administrator reads the policy. Its etag is the tenant's,
		// and the tenant shows the stored values.
		got := h.ok(h.gql(adminAccess, policyQuery, M{"t": tid}))
		tag := got.str("tenantPolicy.etag")
		const tenantQuery = `query($t: ID!) { tenant(id: $t) { etag mfaRequired passwordMinLength maxFailedLogins lockoutSeconds } }`
		if ten := h.ok(h.gql(adminKey, tenantQuery, M{"t": tid})); ten.str("tenant.etag") != tag || policyValues(ten, "tenant") != "off 0 0 0" {
			t.Fatalf("the tenant does not match its policy (etag %s): %s", tag, ten.Raw)
		}
		if policyValues(got, "tenantPolicy") != "off 0 0 0" || policyValues(got, "tenantPolicy.effective") != "off 8 5 600" ||
			policyLimits(got, "tenantPolicy") != "8-128 3-5 600-86400" {
			t.Fatalf("policy: %s", got.Raw)
		}

		// A value outside the limits names its field, as REST does.
		for _, c := range []struct {
			gql, rest string
			v         any
		}{
			{"mfaRequired", "mfa_required", "sometimes"}, {"passwordMinLength", "password_min_length", 129},
			{"maxFailedLogins", "max_failed_logins", 6}, {"lockoutSeconds", "lockout_seconds", 599},
		} {
			g := h.sameAsREST(h.gql(adminAccess, updatePolicyMutation, M{"t": tid, "in": M{c.gql: c.v}}), "validation_failed",
				h.rest("PATCH", tp, adminAccess, M{c.rest: c.v}))
			if !strings.Contains(g.Errors[0].Extensions.Details[c.rest], "must") {
				t.Fatalf("%s: refused without naming the field: %s", c.gql, g.Raw)
			}
		}
		if r := h.gql(adminAccess, updatePolicyMutation, M{"t": tid, "in": M{"passwordMinLength": 12, "colour": "red"}}); len(r.Errors) == 0 ||
			r.Errors[0].Extensions.Code != "invalid_query" || r.Data != nil {
			t.Fatalf("an unknown input field: %s", r.Raw)
		}
		h.fails(h.gql(adminAccess, updatePolicyMutation, M{"t": tid, "in": M{"passwordMinLength": 12}, "m": ""}), "validation_failed")

		// A stale ifMatch is refused; the current one is accepted.
		upd := h.ok(h.gql(adminAccess, updatePolicyMutation, M{"t": tid, "in": M{"passwordMinLength": 12}, "m": tag}))
		next := upd.str("updateTenantPolicy.etag")
		if next == tag || upd.num("updateTenantPolicy.passwordMinLength") != 12 || upd.num("updateTenantPolicy.effective.passwordMinLength") != 12 {
			t.Fatalf("the update did not show its change and a new etag: %s", upd.Raw)
		}
		h.sameAsREST(h.gql(adminAccess, updatePolicyMutation, M{"t": tid, "in": M{"mfaRequired": "all"}, "m": tag}), "precondition_failed",
			h.rest("PATCH", tp, adminAccess, M{"mfa_required": "all"}, "If-Match", tag))
		all := h.ok(h.gql(adminAccess, updatePolicyMutation, M{"t": tid, "in": M{"mfaRequired": "all"}, "m": next}))
		if policyValues(all, "updateTenantPolicy") != "all 12 0 0" || all.str("updateTenantPolicy.effective.mfaRequired") != "all" {
			t.Fatalf("policy after the update: %s", all.Raw)
		}
		if ten := h.ok(h.gql(adminKey, tenantQuery, M{"t": tid})); ten.str("tenant.etag") != all.str("updateTenantPolicy.etag") ||
			policyValues(ten, "tenant") != "all 12 0 0" {
			t.Fatalf("the update's etag is not the tenant's: %s", ten.Raw)
		}
		// The administrator's own session had no second factor: it stops.
		h.fails(h.gql(adminAccess, `{ me { user { id } } }`, nil), "invalid_token")

		// Ada has no MFA: the password opens nothing and asks for enrolment.
		token := h.enrollmentToken(h.gql(client, loginMutation, ada), h.rest("POST", "/api/v1/auth/login", client, ada))
		seen := []string{token}
		h.sameAsREST(h.gql(client, enrollMutation, M{"e": "not-a-token"}), "invalid_enrollment_token",
			h.rest("POST", enrollPath, client, M{"enrollment_token": "not-a-token"}))
		h.fails(h.gql("", enrollMutation, M{"e": token}), "invalid_client")
		// An enrollment_token is not an mfa_token, and a second step with
		// neither stays invalid_mfa_token.
		h.fails(h.gql(client, secondStepMutation, M{"t": token, "c": "000000"}), "invalid_mfa_token")
		h.fails(h.gql(client, secondStepMutation, M{"c": "000000"}), "invalid_mfa_token")
		secret := h.enrollmentSecret(h.ok(h.gql(client, enrollMutation, M{"e": token})))
		seen = append(seen, security.EncodeTOTPSecret(secret))
		code := func() string { return totp(h, secret) }

		h.fails(h.gql(client, secondStepMutation, M{"e": token, "c": h.wrongCode(secret)}), "invalid_mfa_code")
		mixed := h.sameAsREST(h.gql(client, secondStepMutation, M{"e": token, "t": token, "c": code()}), "invalid_request",
			h.rest("POST", "/api/v1/auth/login/mfa", client, M{"enrollment_token": token, "mfa_token": token, "mfa_code": code()}))
		if !strings.Contains(mixed.Errors[0].Message, "enrollment_token") {
			t.Fatalf("the refusal does not name the enrollment_token: %s", mixed.Raw)
		}
		done := h.ok(h.gql(client, secondStepMutation, M{"e": token, "c": code()}))
		signedIn := h.env.Clock.Now()
		codes := stringList(done, "loginMfa.recoveryCodes")
		if len(codes) != 10 || done.str("loginMfa.user.id") != adaID || done.str("loginMfa.tokens.refreshToken") == "" ||
			done.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("the enrolment did not sign ada in with ten recovery codes: %s", done.Raw)
		}
		access := done.str("loginMfa.tokens.accessToken")
		seen = append(append(seen, access, done.str("loginMfa.tokens.refreshToken")), codes...)
		// The token worked once.
		h.fails(h.gql(client, secondStepMutation, M{"e": token, "c": code()}), "invalid_enrollment_token")
		h.fails(h.gql(client, enrollMutation, M{"e": token}), "invalid_enrollment_token")

		h.signedInWith(client, access, signedInWithTOTP, signedIn)
		h.ok(h.gql(access, `{ me { user { id } } }`, nil))

		// The rule keeps MFA on, whatever the user sends.
		const disable = `mutation($p: String!, $c: String!) { disableMfa(password: $p, mfaCode: $c) }`
		for _, c := range []M{{"p": password, "c": codes[0]}, {"p": "wrong", "c": "000000"}} {
			h.sameAsREST(h.gql(access, disable, c), "mfa_required_by_policy",
				h.rest("POST", "/api/v1/users/me/mfa/disable", access, M{"password": c["p"], "mfa_code": c["c"]}))
		}
		// The next sign-in is an ordinary second step with mfaToken alone, as
		// before, and the recovery code was not spent by the refusals.
		mfaToken := h.challenge(h.gql(client, loginMutation, ada))
		h.ok(h.gql(client, loginMFAMutation, M{"token": mfaToken, "code": codes[0]}))

		logs := h.logs.String()
		if !strings.Contains(logs, "graphql") {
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
		tid, backend := h.tenant("acme")
		spa := h.ok(h.gql(adminKey, `mutation($t: ID!, $uri: String!) {
			createApplication(tenantId: $t, input: {name: "SPA", type: "public", redirectUris: [$uri], allowedOrigins: ["https://app.example.com"]}) {
				application { clientId }
			}
		}`, M{"t": tid, "uri": redirectURI})).str("createApplication.application.clientId")
		h.user(backend, "ada@example.com")
		h.ok(h.gql(adminKey, updatePolicyMutation, M{"t": tid, "in": M{"mfaRequired": "all"}}))

		first := authorizeInput(spa)
		restFirst := M{"client_id": spa, "redirect_uri": redirectURI, "response_type": "code", "state": "xyz-state", "scope": "profile",
			"code_challenge": challengeFor(verifier), "code_challenge_method": "S256", "email": "ada@example.com", "password": password}
		token := h.enrollmentToken(h.gql("", authorizeMutation, M{"in": first}), h.rest("POST", "/api/v1/oauth/authorize", "", restFirst))
		// The token is the browser app's: the backend cannot use it.
		h.fails(h.gql(backend, enrollMutation, M{"e": token}), "invalid_enrollment_token")
		secret := h.enrollmentSecret(h.ok(h.gql("", enrollMutation, M{"e": token, "c": spa})))
		code := func() string { return totp(h, secret) }

		with := func(extra M) M {
			in := authorizeInput(spa)
			delete(in, "email")
			delete(in, "password")
			maps.Copy(in, extra)
			return in
		}
		const authorize = `mutation($in: AuthorizeInput!) { authorize(input: $in) { code recoveryCodes } }`
		h.fails(h.gql("", authorize, M{"in": with(M{"enrollmentToken": token, "mfaCode": code(), "mfaToken": token})}), "invalid_request")
		h.fails(h.gql("", authorize, M{"in": with(M{"enrollmentToken": token, "mfaCode": code(), "email": "ada@example.com"})}), "invalid_request")
		az := h.ok(h.gql("", authorize, M{"in": with(M{"enrollmentToken": token, "mfaCode": code()})}))
		signedIn := h.env.Clock.Now()
		if len(stringList(az, "authorize.recoveryCodes")) != 10 {
			t.Fatalf("want ten recovery codes: %s", az.Raw)
		}
		tokens := h.ok(h.gql("", tokenMutation, M{"in": exchange(spa, az.str("authorize.code"))}))
		h.signedInWith(backend, tokens.str("token.accessToken"), signedInWithTOTP, signedIn)
		h.fails(h.gql("", authorize, M{"in": with(M{"enrollmentToken": token, "mfaCode": code()})}), "invalid_enrollment_token")

		// An ordinary authorization carries no recovery codes.
		h.env.Clock.Advance(time.Minute)
		mfaToken := h.challenge(h.gql("", authorizeMutation, M{"in": first}))
		if r := h.ok(h.gql("", authorize, M{"in": with(M{"mfaToken": mfaToken, "mfaCode": code()})})); r.at("authorize.recoveryCodes") != nil {
			t.Fatalf("recovery codes outside enrolment: %s", r.Raw)
		}
	})

	t.Run("sso", func(t *testing.T) {
		w := ssoSetup(t, withMFA)
		h := w.h
		h.ok(h.gql(adminKey, updatePolicyMutation, M{"t": w.tenantID, "in": M{"mfaRequired": "all"}}))
		creds := M{"email": "ada@example.com", "password": password}
		restIn := M{"client_id": w.target, "redirect_uri": redirectURI, "response_type": "code", "state": "xyz-state", "scope": "profile",
			"code_challenge": challengeFor(verifier), "code_challenge_method": "S256", "email": "ada@example.com", "password": password}
		token := h.enrollmentToken(w.authorize(w.signIn, creds), h.rest("POST", "/api/v1/sso/authorize", w.signIn, restIn))
		secret := h.enrollmentSecret(h.ok(h.gql(w.signIn, enrollMutation, M{"e": token})))
		code := func() string { return totp(h, secret) }

		h.fails(w.authorize(w.signIn, M{"enrollmentToken": token, "mfaCode": code(), "mfaToken": token}), "invalid_request")
		const sso = `mutation($in: SSOAuthorizeInput!) { ssoAuthorize(input: $in) { code ssoToken recoveryCodes } }`
		r := h.ok(h.gql(w.signIn, sso, M{"in": w.input(M{"enrollmentToken": token, "mfaCode": code()})}))
		signedIn := h.env.Clock.Now()
		shared := r.str("ssoAuthorize.ssoToken")
		if !strings.HasPrefix(shared, "chso_") || r.str("ssoAuthorize.code") == "" || len(stringList(r, "ssoAuthorize.recoveryCodes")) != 10 {
			t.Fatalf("want a code, an ssoToken and ten recovery codes: %s", r.Raw)
		}
		tokens := h.ok(h.gql("", tokenMutation, M{"in": exchange(w.target, r.str("ssoAuthorize.code"))}))
		h.signedInWith(w.backend, tokens.str("token.accessToken"), signedInWithTOTP, signedIn)
		// The shared sign-in gives another code without asking again, and no
		// recovery codes.
		if again := h.ok(h.gql(w.signIn, sso, M{"in": w.input(M{"ssoToken": shared})})); again.at("ssoAuthorize.recoveryCodes") != nil {
			t.Fatalf("recovery codes outside enrolment: %s", again.Raw)
		}
	})

	t.Run("no_mfa_key", func(t *testing.T) {
		h := newHarness(t, nil)
		tid, client := h.tenant("acme")
		tp := "/api/v1/tenants/" + tid + "/policy"
		for _, rule := range []string{"admins", "all"} {
			h.sameAsREST(h.gql(adminKey, updatePolicyMutation, M{"t": tid, "in": M{"mfaRequired": rule}}), "mfa_unavailable",
				h.rest("PATCH", tp, adminKey, M{"mfa_required": rule}))
		}
		h.ok(h.gql(adminKey, updatePolicyMutation, M{"t": tid, "in": M{"mfaRequired": "off", "passwordMinLength": 10}}))
		if p := h.ok(h.gql(adminKey, policyQuery, M{"t": tid})); policyValues(p, "tenantPolicy") != "off 10 0 0" {
			t.Fatalf("policy: %s", p.Raw)
		}
		h.sameAsREST(h.gql(client, enrollMutation, M{"e": "x"}), "mfa_unavailable",
			h.rest("POST", enrollPath, client, M{"enrollment_token": "x"}))
		h.sameAsREST(h.gql(adminKey, policyQuery, M{"t": "nope"}), "not_found", h.rest("GET", "/api/v1/tenants/nope/policy", adminKey, nil))
	})
}

// beginMfaEnrollment takes the first code's secret, so it shares the limit of
// every field that takes a credential, and the limit applies first.
func TestEnrollmentFieldIsRateLimited(t *testing.T) {
	h := newHarness(t, func(s *setup) {
		withMFA(s)
		s.API.Limiter = fixedLimiter(4)
	})
	_, client := h.tenant("acme")
	for range 4 {
		h.fails(h.gql(client, enrollMutation, M{"e": "x"}), "invalid_enrollment_token")
	}
	h.fails(h.gql(client, enrollMutation, M{"e": "x"}), "rate_limited")
	h.fails(h.gql("", enrollMutation, M{"e": "x"}), "rate_limited")
}
