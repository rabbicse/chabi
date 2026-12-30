package httpapi_test

import (
	"encoding/base32"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
)

const enrollPath = "/api/v1/auth/login/mfa/enroll"

// policyValues is one set of a tenant's policy values in the API's JSON.
type policyValues struct {
	MFARequired       string `json:"mfa_required"`
	PasswordMinLength int    `json:"password_min_length"`
	MaxFailedLogins   int    `json:"max_failed_logins"`
	LockoutSeconds    int    `json:"lockout_seconds"`
	SignUp            string `json:"sign_up"`
}

type policyRange struct{ Min, Max int }

// policyBody is the policy representation.
type policyBody struct {
	policyValues
	Effective policyValues `json:"effective"`
	Limits    struct {
		PasswordMinLength policyRange `json:"password_min_length"`
		MaxFailedLogins   policyRange `json:"max_failed_logins"`
		LockoutSeconds    policyRange `json:"lockout_seconds"`
	} `json:"limits"`
}

func readPolicy(t *testing.T, r response) policyBody {
	t.Helper()
	var p policyBody
	if err := json.Unmarshal(r.Body.Data, &p); err != nil {
		t.Fatalf("not a policy: %s", r.Raw)
	}
	return p
}

// enrolmentAnswer checks a 401 mfa_enrollment_required answer, which carries
// only the enrollment_token and its lifetime, and returns the token.
func enrolmentAnswer(t *testing.T, r response) string {
	t.Helper()
	if r.Status != 401 || r.code() != "mfa_enrollment_required" {
		t.Fatalf("got %d %q, want 401 mfa_enrollment_required\nbody: %s", r.Status, r.code(), r.Raw)
	}
	d := r.Body.Error.Details
	if d["enrollment_token"] == "" || d["expires_in"] != "600" || len(d) != 2 || len(r.Body.Data) != 0 {
		t.Fatalf("want only an enrollment_token that lasts 600 seconds: %s", r.Raw)
	}
	return d["enrollment_token"]
}

// totpFrom reads the secret of a TOTP setup and returns it, as text and as a
// code generator on the harness's clock.
func totpFrom(h *harness, setup response) (string, func() string) {
	h.t.Helper()
	text := setup.get(h.t, "secret")
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(text)
	if err != nil || len(secret) == 0 || !strings.Contains(setup.get(h.t, "otpauth_uri"), "secret="+text) {
		h.t.Fatalf("setup must return a secret, and a URI that contains it: %s", setup.Raw)
	}
	var exp struct {
		ExpiresIn int `json:"expires_in"`
	}
	json.Unmarshal(setup.Body.Data, &exp)
	if exp.ExpiresIn != 600 {
		h.t.Fatalf("setup expires_in %d, want 600", exp.ExpiresIn)
	}
	return text, func() string { return security.TOTPCode(secret, security.TOTPStep(h.env.Clock.Now())) }
}

// signInMethods introspects an access token and returns its amr and
// auth_time.
func signInMethods(h *harness, client, access string) ([]string, int64) {
	h.t.Helper()
	in := h.expect(h.do("POST", "/api/v1/auth/introspect", client, M{"token": access}), 200, "")
	var out struct {
		Active   bool     `json:"active"`
		AMR      []string `json:"amr"`
		AuthTime int64    `json:"auth_time"`
	}
	json.Unmarshal(in.Body.Data, &out)
	if !out.Active {
		h.t.Fatalf("the access token is not active: %s", in.Raw)
	}
	return out.AMR, out.AuthTime
}

var signedInWithTOTP = []string{"pwd", "otp", "mfa"}

// TestTenantPolicyOverHTTP (R15) runs the policy and enrolment at sign-in
// over REST: the codes and details are the service's, through every entry
// that takes an enrollment_token.
func TestTenantPolicyOverHTTP(t *testing.T) {
	t.Run("direct", func(t *testing.T) {
		h := newMFAHarness(t, nil)
		tp := "/api/v1/tenants/" + h.tenantID
		adminID, adminAccess, _ := h.user(h.client, "admin@example.com")
		h.makeAdmin(h.tenantID, adminID)

		// The tenant's administrator reads the policy. Its tag is the tenant's.
		got := h.expect(h.do("GET", tp+"/policy", adminAccess, nil), 200, "")
		tag := etag(t, got)
		if tenantTag := etag(t, h.expect(h.do("GET", tp, adminKey, nil), 200, "")); tenantTag != tag {
			t.Fatalf("the policy's ETag %s is not the tenant's %s", tag, tenantTag)
		}
		if r := h.do("GET", tp+"/policy", adminAccess, nil, "If-None-Match", tag); r.Status != 304 || r.Raw != "" || r.Header.Get("ETag") != tag {
			t.Fatalf("If-None-Match with the policy's tag: %d %q", r.Status, r.Raw)
		}
		p := readPolicy(t, got)
		if p.policyValues != (policyValues{"off", 0, 0, 0, "open"}) || p.Effective != (policyValues{"off", 8, 5, 600, "open"}) ||
			p.Limits.PasswordMinLength != (policyRange{8, 128}) || p.Limits.MaxFailedLogins != (policyRange{3, 5}) ||
			p.Limits.LockoutSeconds != (policyRange{600, 86400}) {
			t.Fatalf("policy: %s", got.Raw)
		}

		// A value outside the limits names its field.
		for name, v := range map[string]any{
			"mfa_required": "sometimes", "password_min_length": 129, "max_failed_logins": 6, "lockout_seconds": 599, "sign_up": "closed",
		} {
			r := h.expect(h.do("PATCH", tp+"/policy", adminAccess, M{name: v}), 400, "validation_failed")
			if !strings.Contains(field(r, name), "must") {
				t.Fatalf("%s: refused without naming the field: %s", name, r.Raw)
			}
		}
		h.expect(h.do("PATCH", tp+"/policy", adminAccess, M{"password_min_length": 12, "colour": "red"}), 400, "invalid_json")

		// A stale If-Match is refused; the current one is accepted.
		upd := h.expect(h.do("PATCH", tp+"/policy", adminAccess, M{"password_min_length": 12}, "If-Match", tag), 200, "")
		if etag(t, upd) == tag || readPolicy(t, upd).PasswordMinLength != 12 || readPolicy(t, upd).Effective.PasswordMinLength != 12 {
			t.Fatalf("the update did not show its change and a new tag: %s", upd.Raw)
		}
		h.expect(h.do("PATCH", tp+"/policy", adminAccess, M{"mfa_required": "all"}, "If-Match", tag), 412, "precondition_failed")
		all := h.expect(h.do("PATCH", tp+"/policy", adminAccess, M{"mfa_required": "all"}, "If-Match", etag(t, upd)), 200, "")
		if p := readPolicy(t, all); p.MFARequired != "all" || p.Effective.MFARequired != "all" || p.PasswordMinLength != 12 {
			t.Fatalf("policy after the update: %s", all.Raw)
		}
		if tenantTag := etag(t, h.expect(h.do("GET", tp, adminKey, nil), 200, "")); tenantTag != etag(t, all) {
			t.Fatal("the update's ETag is not the tenant's")
		}
		// The administrator's own session had no second factor: it stops.
		h.expect(h.do("GET", "/api/v1/users/me", adminAccess, nil), 401, "invalid_token")

		// Ada has no MFA: the password opens nothing and asks for enrolment.
		token := enrolmentAnswer(t, h.login())
		h.seen = append(h.seen, token)
		h.expect(h.do("POST", enrollPath, h.client, M{"enrollment_token": "not-a-token"}), 401, "invalid_enrollment_token")
		h.expect(h.do("POST", enrollPath, h.client, M{}), 401, "invalid_enrollment_token")
		h.expect(h.do("POST", enrollPath, "", M{"enrollment_token": token}), 401, "invalid_client")
		h.expect(h.do("POST", enrollPath, h.client, M{"enrollment_token": token}, "If-Match", "*"), 400, "precondition_not_supported")
		h.expect(h.do("POST", enrollPath, h.client, M{"enrollment_token": token}, "Idempotency-Key", "k"), 400, "validation_failed")
		// An mfa_token is not an enrollment_token.
		h.expect(h.do("POST", "/api/v1/auth/login/mfa", h.client, M{"mfa_token": token, "mfa_code": "000000"}), 401, "invalid_mfa_token")
		setup := h.expect(h.do("POST", enrollPath, h.client, M{"enrollment_token": token}), 200, "")
		text, _ := totpFrom(h.harness, setup)
		h.secret, _ = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(text)
		h.seen = append(h.seen, text)

		second := func(extra M) response {
			body := M{"enrollment_token": token}
			for k, v := range extra {
				body[k] = v
			}
			return h.do("POST", "/api/v1/auth/login/mfa", h.client, body)
		}
		h.expect(second(M{"mfa_code": h.wrongCode()}), 401, "invalid_mfa_code")
		h.expect(second(M{"mfa_code": h.code(), "mfa_token": token}), 400, "invalid_request")
		done := h.expect(second(M{"mfa_code": h.code()}), 200, "")
		signedIn := h.env.Clock.Now().Unix()
		codes := h.recoveryCodes(done)
		if !strings.Contains(done.Raw, `"user":{"id":"`+h.userID) || done.get(t, "refresh_token") == "" {
			t.Fatalf("the enrolment did not sign ada in: %s", done.Raw)
		}
		access := done.get(t, "access_token")
		h.seen = append(h.seen, access, done.get(t, "refresh_token"))
		// The token worked once.
		h.expect(second(M{"mfa_code": h.code()}), 401, "invalid_enrollment_token")
		h.expect(h.do("POST", enrollPath, h.client, M{"enrollment_token": token}), 401, "invalid_enrollment_token")

		amr, authTime := signInMethods(h.harness, h.client, access)
		if !reflect.DeepEqual(amr, signedInWithTOTP) || authTime != signedIn {
			t.Fatalf("introspection: amr %v, auth_time %d; want %v, %d", amr, authTime, signedInWithTOTP, signedIn)
		}
		h.expect(h.do("GET", "/api/v1/users/me", access, nil), 200, "")

		// The rule keeps MFA on, whatever the user sends.
		h.expect(h.do("POST", mfaPath+"/disable", access, M{"password": password, "mfa_code": codes[0]}), 403, "mfa_required_by_policy")
		h.expect(h.do("POST", mfaPath+"/disable", access, M{"password": "wrong", "mfa_code": "000000"}), 403, "mfa_required_by_policy")
		// The next sign-in is an ordinary second step, and the recovery code
		// was not spent by the refusal.
		mfaToken := h.challenge(h.login())
		h.expect(h.second(mfaToken, codes[0]), 200, "")

		logs := h.logs.String()
		if !strings.Contains(logs, enrollPath) {
			t.Fatal("the log was not captured")
		}
		for _, s := range append(h.seen, password) {
			if len(s) > 6 && strings.Contains(logs, s) {
				t.Error("a secret was logged")
			} else if len(s) <= 6 && strings.Contains(logs, `"`+s+`"`) {
				t.Error("a code was logged")
			}
		}
	})

	t.Run("authorize", func(t *testing.T) {
		h := newMFAHarness(t, nil)
		tp := "/api/v1/tenants/" + h.tenantID
		h.expect(h.do("PATCH", tp+"/policy", adminKey, M{"mfa_required": "all"}), 200, "")
		token := enrolmentAnswer(t, h.authorize(authBody(h.spa, "ada@example.com", password)))
		// The token is the browser app's: the backend cannot use it.
		h.expect(h.do("POST", enrollPath, h.client, M{"enrollment_token": token}), 401, "invalid_enrollment_token")
		setup := h.expect(h.do("POST", enrollPath, "", M{"client_id": h.spa, "enrollment_token": token}), 200, "")
		_, code := totpFrom(h.harness, setup)

		with := func(extra M) M {
			m := M{}
			for k, v := range authParams(h.spa) {
				m[k] = v[0]
			}
			for k, v := range extra {
				m[k] = v
			}
			return m
		}
		h.expect(h.authorize(with(M{"enrollment_token": token, "mfa_code": code(), "mfa_token": token})), 400, "invalid_request")
		h.expect(h.authorize(with(M{"enrollment_token": token, "mfa_code": code(), "email": "ada@example.com"})), 400, "invalid_request")
		az := h.expect(h.authorize(with(M{"enrollment_token": token, "mfa_code": code()})), 200, "")
		signedIn := h.env.Clock.Now().Unix()
		h.recoveryCodes(az)
		status, out := h.token(exchange(h.spa, az.get(t, "code")), "")
		access, _ := out["access_token"].(string)
		if status != 200 || access == "" {
			t.Fatalf("exchanging the code returned %d", status)
		}
		amr, authTime := signInMethods(h.harness, h.client, access)
		if !reflect.DeepEqual(amr, signedInWithTOTP) || authTime != signedIn {
			t.Fatalf("introspection: amr %v, auth_time %d; want %v, %d", amr, authTime, signedInWithTOTP, signedIn)
		}
		h.expect(h.authorize(with(M{"enrollment_token": token, "mfa_code": code()})), 401, "invalid_enrollment_token")
	})

	t.Run("sso", func(t *testing.T) {
		w := ssoSetupWith(t, func(o *service.Options) { o.MFAKey = strings.Repeat("m", 32) }, nil)
		h := w.h
		h.expect(h.do("PATCH", w.base+"/policy", adminKey, M{"mfa_required": "all"}), 200, "")
		token := enrolmentAnswer(t, w.authorize(M{"email": "ada@example.com", "password": password}))
		setup := h.expect(h.do("POST", enrollPath, w.signIn, M{"enrollment_token": token}), 200, "")
		_, code := totpFrom(h, setup)

		h.expect(w.authorize(M{"enrollment_token": token, "mfa_code": code(), "mfa_token": token}), 400, "invalid_request")
		r := h.expect(w.authorize(M{"enrollment_token": token, "mfa_code": code()}), 200, "")
		signedIn := h.env.Clock.Now().Unix()
		var done struct {
			Code          string   `json:"code"`
			SSOToken      string   `json:"sso_token"`
			RecoveryCodes []string `json:"recovery_codes"`
		}
		json.Unmarshal(r.Body.Data, &done)
		if !strings.HasPrefix(done.SSOToken, "chso_") || done.Code == "" || len(done.RecoveryCodes) != 10 {
			t.Fatalf("want a code, an sso_token and ten recovery codes: %s", r.Raw)
		}
		status, out := h.token(exchange(w.target, done.Code), "")
		access, _ := out["access_token"].(string)
		if status != 200 || access == "" {
			t.Fatalf("exchanging the code returned %d", status)
		}
		amr, authTime := signInMethods(h, w.backend, access)
		if !reflect.DeepEqual(amr, signedInWithTOTP) || authTime != signedIn {
			t.Fatalf("introspection: amr %v, auth_time %d; want %v, %d", amr, authTime, signedInWithTOTP, signedIn)
		}
		// The shared sign-in gives another code without asking again.
		h.expect(w.authorize(M{"sso_token": done.SSOToken}), 200, "")
	})

	t.Run("no_mfa_key", func(t *testing.T) {
		h := newHarness(t, nil)
		tid, client := h.tenant("acme")
		tp := "/api/v1/tenants/" + tid
		for _, rule := range []string{"admins", "all"} {
			h.expect(h.do("PATCH", tp+"/policy", adminKey, M{"mfa_required": rule}), 403, "mfa_unavailable")
		}
		h.expect(h.do("PATCH", tp+"/policy", adminKey, M{"mfa_required": "off", "password_min_length": 10}), 200, "")
		if p := readPolicy(t, h.expect(h.do("GET", tp+"/policy", adminKey, nil), 200, "")); p.policyValues != (policyValues{"off", 10, 0, 0, "open"}) {
			t.Fatalf("policy: %+v", p)
		}
		h.expect(h.do("POST", enrollPath, client, M{"enrollment_token": "x"}), 403, "mfa_unavailable")
		h.expect(h.do("GET", "/api/v1/tenants/nope/policy", adminKey, nil), 404, "not_found")
	})
}

// The policy has its own operation: creating and updating a tenant refuse its
// fields, and change nothing.
func TestTenantCreateAndUpdateRefusePolicyFields(t *testing.T) {
	h := newMFAHarness(t, nil)
	tp := "/api/v1/tenants/" + h.tenantID
	for name, v := range map[string]any{"mfa_required": "all", "password_min_length": 20, "max_failed_logins": 3, "lockout_seconds": 3600, "sign_up": "invited"} {
		h.expect(h.do("POST", "/api/v1/tenants", adminKey, M{"slug": "other", "name": "Other", name: v}), 400, "invalid_json")
		h.expect(h.do("PATCH", tp, adminKey, M{"name": "Renamed", name: v}), 400, "invalid_json")
	}
	if p := readPolicy(t, h.expect(h.do("GET", tp+"/policy", adminKey, nil), 200, "")); p.policyValues != (policyValues{"off", 0, 0, 0, "open"}) {
		t.Fatalf("a refused request changed the policy: %+v", p)
	}
	if r := h.expect(h.do("GET", tp, adminKey, nil), 200, ""); r.get(t, "name") == "Renamed" {
		t.Fatal("a refused update ran")
	}
	// Nothing was created: the slug is still free.
	other := h.expect(h.do("POST", "/api/v1/tenants", adminKey, M{"slug": "other", "name": "Other"}), 201, "")
	if !strings.Contains(other.Raw, `"mfa_required":"off"`) || !strings.Contains(other.Raw, `"password_min_length":0`) {
		t.Fatalf("a new tenant does not show its policy fields: %s", other.Raw)
	}
	h.expect(h.login(), 200, "")
}

// The enrolment route takes the first code's secret, so it shares the limit of
// every route that takes a credential, and the limit applies first.
func TestEnrollmentRouteIsRateLimited(t *testing.T) {
	h := newMFAHarness(t, func(c *httpapi.Config) { c.Limiter = ratelimit.New(1, 4) })
	limited := false
	for range 5 {
		r := h.do("POST", enrollPath, h.client, M{"enrollment_token": "x"})
		limited = limited || r.Status == 429 && r.code() == "rate_limited" && r.Header.Get("Retry-After") != ""
	}
	if !limited {
		t.Fatal("the enrolment route is not rate limited")
	}
	h.expect(h.do("GET", mfaPath, h.access, nil), 200, "") // takes no credential
}
