package httpapi_test

import (
	"bytes"
	"encoding/base32"
	"encoding/json"
	"log/slog"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

const mfaPath = "/api/v1/users/me/mfa"

// logBuffer collects the server's log.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// mfaHarness is a server with MFA available, and one signed-in user.
type mfaHarness struct {
	*harness
	logs                          *logBuffer
	tenantID, client, spa, userID string
	access                        string
	secret                        []byte
	seen                          []string // values that must never be logged
}

func newMFAHarness(t *testing.T, mod func(*httpapi.Config)) *mfaHarness {
	t.Helper()
	return newMFAHarnessWith(t, nil, mod)
}

// newMFAHarnessWith is newMFAHarness with more service options.
func newMFAHarnessWith(t *testing.T, opt func(*service.Options), mod func(*httpapi.Config)) *mfaHarness {
	t.Helper()
	env := testutil.NewEnv(t, memory.New(), func(o *service.Options) {
		o.MFAKey, o.MaxFailedLogins = strings.Repeat("m", 32), 5
		if opt != nil {
			opt(o)
		}
	})
	h := &mfaHarness{harness: &harness{t: t, env: env}, logs: &logBuffer{}}
	cfg := httpapi.Config{AdminKey: adminKey, Version: "test"}
	if mod != nil {
		mod(&cfg)
	}
	h.srv = httptest.NewServer(httpapi.New(env.Svc, cfg, slog.New(slog.NewJSONHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))))
	t.Cleanup(h.srv.Close)
	h.tenantID, h.client, h.spa = spaSetup(h.harness)
	login := h.expect(h.login(), 200, "")
	h.access = login.get(t, "access_token")
	var out struct{ User struct{ ID string } }
	json.Unmarshal(login.Body.Data, &out)
	h.userID = out.User.ID
	return h
}

func (h *mfaHarness) login() response {
	return h.do("POST", "/api/v1/auth/login", h.client, M{"email": "ada@example.com", "password": password})
}

func (h *mfaHarness) code() string {
	c := security.TOTPCode(h.secret, security.TOTPStep(h.env.Clock.Now()))
	h.seen = append(h.seen, c)
	return c
}

func (h *mfaHarness) wrongCode() string {
	for _, c := range []string{"000000", "111111", "222222", "333333"} {
		if _, ok := security.MatchTOTP(h.secret, c, h.env.Clock.Now()); !ok {
			return c
		}
	}
	panic("unreachable: at most three codes are accepted at once")
}

func (h *mfaHarness) begin() {
	h.t.Helper()
	setup := h.expect(h.do("POST", mfaPath+"/totp", h.access, M{"password": password}), 200, "")
	text := setup.get(h.t, "secret")
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(text)
	if err != nil || !strings.Contains(setup.get(h.t, "otpauth_uri"), "secret="+text) {
		h.t.Fatal("setup must return the secret, and a URI that contains it")
	}
	h.secret, h.seen = secret, append(h.seen, text)
}

// enrol turns MFA on, moves to the next code and returns the recovery codes.
func (h *mfaHarness) enrol() []string {
	h.t.Helper()
	h.begin()
	codes := h.recoveryCodes(h.expect(h.do("POST", mfaPath+"/totp/confirm", h.access, M{"mfa_code": h.code()}), 200, ""))
	h.env.Clock.Advance(time.Minute)
	return codes
}

func (h *mfaHarness) recoveryCodes(r response) []string {
	h.t.Helper()
	var out struct {
		RecoveryCodes []string `json:"recovery_codes"`
	}
	json.Unmarshal(r.Body.Data, &out)
	if len(out.RecoveryCodes) != 10 || r.Header.Get("Cache-Control") != "no-store" {
		h.t.Fatalf("want 10 recovery codes that must not be cached, got %d", len(out.RecoveryCodes))
	}
	h.seen = append(h.seen, out.RecoveryCodes...)
	return out.RecoveryCodes
}

// challenge reads the mfa_token from a response that must contain nothing else.
func (h *mfaHarness) challenge(r response) string {
	h.t.Helper()
	h.expect(r, 401, "mfa_required")
	d := r.Body.Error.Details
	if d["mfa_token"] == "" || d["expires_in"] != "300" || len(r.Body.Data) != 0 {
		h.t.Fatal("want only an mfa_token that lasts 300 seconds")
	}
	h.seen = append(h.seen, d["mfa_token"])
	return d["mfa_token"]
}

func (h *mfaHarness) second(token, code string) response {
	return h.do("POST", "/api/v1/auth/login/mfa", h.client, M{"mfa_token": token, "mfa_code": code})
}

func (h *mfaHarness) status() (enabled bool, left int) {
	h.t.Helper()
	var out struct {
		Enabled bool `json:"enabled"`
		Left    int  `json:"recovery_codes_left"`
	}
	json.Unmarshal(h.expect(h.do("GET", mfaPath, h.access, nil), 200, "").Body.Data, &out)
	return out.Enabled, out.Left
}

func TestMFAOverHTTP(t *testing.T) {
	h := newMFAHarness(t, nil)
	if on, _ := h.status(); on {
		t.Fatal("MFA must start turned off")
	}
	h.expect(h.do("POST", mfaPath+"/totp", h.access, M{"password": "not the password"}), 401, "invalid_credentials")
	h.expect(h.do("POST", mfaPath+"/totp/confirm", h.access, M{"mfa_code": "000000"}), 409, "mfa_not_started")
	recovery := h.enrol()
	if on, left := h.status(); !on || left != 10 {
		t.Fatalf("after setup: enabled=%v, %d recovery codes", on, left)
	}
	h.expect(h.do("POST", mfaPath+"/totp", h.access, M{"password": password}), 409, "mfa_already_enabled")

	token := h.challenge(h.login())
	h.expect(h.second(token, h.wrongCode()), 401, "invalid_mfa_code")
	h.expect(h.second("not-a-token", h.code()), 401, "invalid_mfa_token")
	code := h.code()
	in := h.expect(h.second(token, code), 200, "")
	access, refresh := in.get(t, "access_token"), in.get(t, "refresh_token")
	h.expect(h.do("GET", "/api/v1/users/me", access, nil), 200, "")
	h.expect(h.do("POST", "/api/v1/auth/refresh", h.client, M{"refresh_token": refresh}), 200, "")
	// The token is spent, even with a code that was never used.
	h.expect(h.second(token, recovery[0]), 401, "invalid_mfa_token")
	token = h.challenge(h.login())
	h.expect(h.second(token, code), 401, "invalid_mfa_code")

	h.expect(h.second(token, strings.ToLower(recovery[0])), 200, "")
	h.expect(h.second(token, recovery[2]), 401, "invalid_mfa_token")
	token = h.challenge(h.login())
	h.expect(h.second(token, recovery[0]), 401, "invalid_mfa_code")

	h.env.Clock.Advance(time.Minute)
	replaced := h.recoveryCodes(h.expect(h.do("POST", mfaPath+"/recovery-codes", h.access, M{"password": password, "mfa_code": h.code()}), 200, ""))
	h.expect(h.second(token, recovery[1]), 401, "invalid_mfa_code")
	h.expect(h.do("POST", mfaPath+"/disable", h.access, M{"password": "not the password", "mfa_code": replaced[0]}), 401, "invalid_credentials")
	h.expect(h.do("POST", mfaPath+"/disable", h.access, M{"password": password, "mfa_code": recovery[1]}), 401, "invalid_mfa_code")
	h.expect(h.do("POST", mfaPath+"/disable", h.access, M{"password": password, "mfa_code": replaced[0]}), 204, "")
	h.expect(h.do("POST", mfaPath+"/disable", h.access, M{"password": password, "mfa_code": replaced[1]}), 409, "mfa_not_enabled")
	h.expect(h.login(), 200, "")
	h.expect(h.second(token, replaced[1]), 401, "invalid_mfa_token")

	logs := h.logs.String()
	if !strings.Contains(logs, "/api/v1/auth/login/mfa") {
		t.Fatal("the log was not captured")
	}
	for _, s := range append(h.seen, password, access, refresh) {
		// A six-digit code can appear by chance, for example in a time or a port.
		if len(s) > 6 && strings.Contains(logs, s) {
			t.Error("a secret was logged")
		} else if len(s) <= 6 && strings.Contains(logs, `"`+s+`"`) {
			t.Error("a code was logged")
		}
	}
}

func TestMFAAuthorizeOverHTTP(t *testing.T) {
	h := newMFAHarness(t, nil)
	h.enrol()
	token := h.challenge(h.authorize(authBody(h.spa, "ada@example.com", password)))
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
	code := h.code()
	for name, extra := range map[string]M{
		"password":       {"mfa_token": token, "mfa_code": code, "password": password},
		"email":          {"mfa_token": token, "mfa_code": code, "email": "ada@example.com"},
		"code, no token": {"mfa_code": code, "email": "ada@example.com", "password": password},
	} {
		if r := h.authorize(with(extra)); r.Status != 400 || r.code() != "invalid_request" {
			t.Errorf("%s: got %d %q, want 400 invalid_request", name, r.Status, r.code())
		}
	}
	// The application that asked for the token is the only one that can use it.
	h.expect(h.second(token, code), 401, "invalid_mfa_token")
	// The second step checks the request and the origin again. None of these
	// failures uses up the code.
	h.expect(h.authorize(with(M{"mfa_token": token, "mfa_code": code}), "Origin", "https://evil.example"), 403, "origin_not_allowed")
	h.expect(h.authorize(with(M{"mfa_token": token, "mfa_code": code, "redirect_uri": "https://evil.example/cb"})), 400, "invalid_redirect_uri")

	az := h.expect(h.authorize(with(M{"mfa_token": token, "mfa_code": code}), "Origin", "https://app.example.com"), 200, "")
	status, out := h.token(exchange(h.spa, az.get(t, "code")), "")
	if status != 200 || out["access_token"] == nil {
		t.Fatalf("exchanging the code returned %d", status)
	}
	// The token is spent, even with a code that was never used.
	h.env.Clock.Advance(31 * time.Second)
	h.expect(h.authorize(with(M{"mfa_token": token, "mfa_code": h.code()})), 401, "invalid_mfa_token")
	token = h.challenge(h.authorize(authBody(h.spa, "ada@example.com", password)))
	h.expect(h.authorize(with(M{"mfa_token": token, "mfa_code": code})), 401, "invalid_mfa_code")
}

func TestMFACallers(t *testing.T) {
	h := newMFAHarness(t, nil)
	for _, rt := range [][2]string{
		{"GET", ""}, {"POST", "/totp"}, {"POST", "/totp/confirm"}, {"POST", "/recovery-codes"}, {"POST", "/disable"},
	} {
		var body any
		if rt[0] == "POST" {
			body = M{}
		}
		h.expect(h.do(rt[0], mfaPath+rt[1], "", body), 401, "unauthenticated")
		h.expect(h.do(rt[0], mfaPath+rt[1], adminKey, body), 403, "forbidden")
	}
	h.expect(h.do("POST", "/api/v1/auth/login/mfa", "", M{"mfa_token": "x", "mfa_code": "000000"}), 401, "invalid_client")

	// A browser app has no secret, so its origin must be allowed at both steps.
	h.enrol()
	const origin = "https://app.example.com"
	token := h.challenge(h.do("POST", "/api/v1/auth/login", "", M{"client_id": h.spa, "email": "ada@example.com", "password": password}, "Origin", origin))
	second := M{"client_id": h.spa, "mfa_token": token, "mfa_code": h.code()}
	h.expect(h.do("POST", "/api/v1/auth/login/mfa", "", second, "Origin", "https://evil.example"), 403, "origin_not_allowed")
	h.expect(h.do("POST", "/api/v1/auth/login/mfa", "", second, "Origin", origin), 200, "")
}

func TestMFAResetByAdministrators(t *testing.T) {
	h := newMFAHarness(t, nil)
	_, otherClient := h.tenant("other")
	otherID, otherAccess, _ := h.user(otherClient, "eve@example.com")
	var other struct {
		TenantID string `json:"tenant_id"`
	}
	json.Unmarshal(h.expect(h.do("GET", "/api/v1/users/me", otherAccess, nil), 200, "").Body.Data, &other)
	h.makeAdmin(other.TenantID, otherID)
	otherAccess = h.expect(h.do("POST", "/api/v1/auth/login", otherClient, M{"email": "eve@example.com", "password": password}), 200, "").get(t, "access_token")

	path := "/api/v1/tenants/" + h.tenantID + "/users/" + h.userID + "/mfa"
	h.expect(h.do("DELETE", path, adminKey, nil), 409, "mfa_not_enabled")
	h.enrol()
	h.expect(h.do("DELETE", path, "", nil), 401, "unauthenticated")
	h.expect(h.do("DELETE", path, h.access, nil), 403, "forbidden")
	h.expect(h.do("DELETE", path, otherAccess, nil), 403, "forbidden")
	// An administrator cannot reach another tenant's user through their own tenant.
	h.expect(h.do("DELETE", "/api/v1/tenants/"+other.TenantID+"/users/"+h.userID+"/mfa", otherAccess, nil), 404, "not_found")
	h.challenge(h.login())

	h.expect(h.do("DELETE", path, adminKey, nil), 204, "")
	h.expect(h.login(), 200, "")
}

func TestMFALockOverHTTP(t *testing.T) {
	h := newMFAHarness(t, nil)
	h.enrol()
	token := h.challenge(h.login())
	for range 5 {
		h.expect(h.second(token, h.wrongCode()), 401, "invalid_mfa_code")
	}
	if r := h.expect(h.second(token, h.code()), 423, "account_locked"); r.Header.Get("Retry-After") == "" {
		t.Error("locked response has no Retry-After")
	}
	h.expect(h.do("POST", "/api/v1/tenants/"+h.tenantID+"/users/"+h.userID+"/unlock", adminKey, nil), 200, "")
	h.expect(h.second(token, h.code()), 200, "")
}

// Every request that takes a password or an MFA code is rate limited, and the
// limit applies before anything is checked.
func TestMFAAndPasswordChangesAreRateLimited(t *testing.T) {
	for _, path := range []string{
		"/api/v1/auth/login/mfa", "/api/v1/oauth/authorize",
		mfaPath + "/totp", mfaPath + "/totp/confirm", mfaPath + "/recovery-codes", mfaPath + "/disable",
		"/api/v1/users/me/password",
	} {
		h := newMFAHarness(t, func(c *httpapi.Config) { c.Limiter = ratelimit.New(1, 4) })
		limited := false
		for range 5 {
			r := h.do("POST", path, h.access, M{})
			limited = limited || r.Status == 429 && r.code() == "rate_limited" && r.Header.Get("Retry-After") != ""
		}
		if !limited {
			t.Errorf("%s is not rate limited", path)
		}
		h.expect(h.do("GET", mfaPath, h.access, nil), 200, "") // takes no password or code
	}
}

func TestMFAWithoutAKey(t *testing.T) {
	h := newHarness(t, nil)
	_, client := h.tenant("acme")
	_, access, _ := h.user(client, "ada@example.com")
	h.expect(h.do("GET", mfaPath, access, nil), 200, "")
	h.expect(h.do("POST", mfaPath+"/totp", access, M{"password": password}), 403, "mfa_unavailable")
	h.expect(h.do("POST", "/api/v1/auth/login/mfa", client, M{"mfa_token": "x", "mfa_code": "000000"}), 403, "mfa_unavailable")
}
