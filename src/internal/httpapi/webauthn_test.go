package httpapi_test

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/fido"
	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/service"
)

const (
	keysPath       = mfaPath + "/webauthn"
	keyLoginPath   = "/api/v1/auth/login/mfa/webauthn"
	rpID           = "example.com"
	rpOrigin       = "https://app.example.com"
	secondStepFail = "send mfa_token with mfa_code or with webauthn_challenge_id and webauthn_credential, or enrollment_token with mfa_code, and nothing else"
)

// newWebAuthnHarness is newMFAHarness with the fake verifier wired, or with
// none when on is false.
func newWebAuthnHarness(t *testing.T, on bool, mod func(*httpapi.Config)) *mfaHarness {
	t.Helper()
	return newMFAHarnessWith(t, func(o *service.Options) {
		if on {
			o.WebAuthn = fidotest.Verifier{}
		}
	}, mod)
}

// appID returns the ID of the tenant's application called name.
func (h *mfaHarness) appID(name string) string {
	h.t.Helper()
	var apps []struct{ ID, Name string }
	json.Unmarshal(h.expect(h.do("GET", "/api/v1/tenants/"+h.tenantID+"/applications", adminKey, nil), 200, "").Body.Data, &apps)
	for _, a := range apps {
		if a.Name == name {
			return a.ID
		}
	}
	h.t.Fatalf("no application %q", name)
	return ""
}

// setRP sets an application's relying party and checks that the answer
// carries it.
func (h *mfaHarness) setRP(name, id string, origins ...string) {
	h.t.Helper()
	r := h.expect(h.do("PATCH", "/api/v1/tenants/"+h.tenantID+"/applications/"+h.appID(name), adminKey,
		M{"webauthn_rp_id": id, "webauthn_origins": origins}), 200, "")
	var app struct {
		RPID    string   `json:"webauthn_rp_id"`
		Origins []string `json:"webauthn_origins"`
	}
	json.Unmarshal(r.Body.Data, &app)
	if app.RPID != id || strings.Join(app.Origins, " ") != strings.Join(origins, " ") {
		h.t.Fatalf("the application does not carry its relying party: %s", r.Raw)
	}
}

// newApp creates a confidential application and returns "client_id:client_secret".
func (h *mfaHarness) newApp(name string, extra M) string {
	h.t.Helper()
	body := M{"name": name}
	for k, v := range extra {
		body[k] = v
	}
	app := h.expect(h.do("POST", "/api/v1/tenants/"+h.tenantID+"/applications", adminKey, body), 201, "")
	return app.get(h.t, "client_id") + ":" + app.get(h.t, "client_secret")
}

type keyRegistration struct {
	RegistrationID string               `json:"registration_id"`
	PublicKey      fido.CreationOptions `json:"public_key"`
	ExpiresIn      int                  `json:"expires_in"`
}

// beginKey starts adding a key with the next code.
func (h *mfaHarness) beginKey() keyRegistration {
	h.t.Helper()
	h.env.Clock.Advance(30 * time.Second)
	r := h.expect(h.do("POST", keysPath, h.access, M{"password": password, "mfa_code": h.code()}), 200, "")
	var reg keyRegistration
	json.Unmarshal(r.Body.Data, &reg)
	if !strings.HasPrefix(reg.RegistrationID, "wrg_") || reg.ExpiresIn != 300 || reg.PublicKey.Challenge == "" ||
		reg.PublicKey.RP.ID != rpID || reg.PublicKey.Timeout != 300000 || reg.PublicKey.ExcludeCredentials == nil {
		h.t.Fatalf("not a registration: %s", r.Raw)
	}
	h.seen = append(h.seen, reg.RegistrationID, reg.PublicKey.Challenge)
	return reg
}

func (h *mfaHarness) confirmKey(reg keyRegistration, name, credID string) response {
	cred := fidotest.Registration(rpOrigin, reg.PublicKey, []byte(credID))
	h.seen = append(h.seen, string(cred))
	return h.do("POST", keysPath+"/confirm", h.access, M{"registration_id": reg.RegistrationID, "name": name,
		"credential": json.RawMessage(cred)})
}

// addKey adds a key from start to finish and returns its ID.
func (h *mfaHarness) addKey(name, credID string) string {
	h.t.Helper()
	return h.expect(h.confirmKey(h.beginKey(), name, credID), 201, "").get(h.t, "id")
}

type listedKey struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at"`
	BackedUp   bool       `json:"backed_up"`
}

func (h *mfaHarness) listKeys() []listedKey {
	h.t.Helper()
	r := h.expect(h.do("GET", keysPath, h.access, nil), 200, "")
	var keys []listedKey
	if err := json.Unmarshal(r.Body.Data, &keys); err != nil || keys == nil {
		h.t.Fatalf("the list is not an array: %s", r.Raw)
	}
	return keys
}

func (h *mfaHarness) keyCount() int {
	h.t.Helper()
	var st struct {
		N *int `json:"webauthn_credentials"`
	}
	json.Unmarshal(h.expect(h.do("GET", mfaPath, h.access, nil), 200, "").Body.Data, &st)
	if st.N == nil {
		h.t.Fatal("the MFA status has no webauthn_credentials")
	}
	return *st.N
}

type keyChallenge struct {
	ChallengeID string              `json:"challenge_id"`
	PublicKey   fido.RequestOptions `json:"public_key"`
	ExpiresIn   int                 `json:"expires_in"`
}

// startKeyLogin reads the answer to the start of a sign-in with a key.
func (h *mfaHarness) startKeyLogin(r response) keyChallenge {
	h.t.Helper()
	h.expect(r, 200, "")
	var ch keyChallenge
	json.Unmarshal(r.Body.Data, &ch)
	if !strings.HasPrefix(ch.ChallengeID, "wch_") || ch.ExpiresIn != 300 || ch.PublicKey.Challenge == "" ||
		ch.PublicKey.RPID != rpID || ch.PublicKey.Timeout != 300000 || len(ch.PublicKey.AllowCredentials) == 0 {
		h.t.Fatalf("not a sign-in challenge: %s", r.Raw)
	}
	h.seen = append(h.seen, ch.ChallengeID, ch.PublicKey.Challenge)
	return ch
}

// assertion is the answer of the key credID to ch, from origin.
func (h *mfaHarness) assertion(ch keyChallenge, origin, credID string, count uint32) json.RawMessage {
	cred := fidotest.Assertion(origin, ch.PublicKey, []byte(credID), count)
	h.seen = append(h.seen, string(cred))
	return cred
}

func keyFields(m M, token string, ch keyChallenge, cred json.RawMessage) M {
	m["mfa_token"], m["webauthn_challenge_id"], m["webauthn_credential"] = token, ch.ChallengeID, cred
	return m
}

func (h *mfaHarness) checkNothingLogged() {
	h.t.Helper()
	logs := h.logs.String()
	if !strings.Contains(logs, keyLoginPath) {
		h.t.Fatal("the log was not captured")
	}
	for _, s := range append(h.seen, password) {
		if len(s) > 6 && strings.Contains(logs, s) {
			h.t.Error("a secret was logged")
		} else if len(s) <= 6 && strings.Contains(logs, `"`+s+`"`) {
			h.t.Error("a code was logged")
		}
	}
}

func TestWebAuthnOverHTTP(t *testing.T) {
	h := newWebAuthnHarness(t, true, nil)
	// Without a relying party, then without MFA, no key can be added.
	h.expect(h.do("POST", keysPath, h.access, M{"password": password, "mfa_code": "000000"}), 409, "webauthn_not_configured")
	h.setRP("web", rpID, rpOrigin)
	h.expect(h.do("POST", keysPath, h.access, M{"password": password, "mfa_code": "000000"}), 409, "mfa_not_enabled")
	h.enrol()
	if h.keyCount() != 0 || len(h.listKeys()) != 0 {
		t.Fatal("a new MFA record has keys")
	}

	// Adding a key needs the password and a code.
	h.expect(h.do("POST", keysPath, h.access, M{"password": "not the password", "mfa_code": h.code()}), 401, "invalid_credentials")
	h.expect(h.do("POST", keysPath, h.access, M{"password": password, "mfa_code": h.wrongCode()}), 401, "invalid_mfa_code")
	reg := h.beginKey()
	h.expect(h.do("POST", keysPath+"/confirm", h.access, M{"registration_id": "wrg_unknown", "name": "YubiKey",
		"credential": json.RawMessage(fidotest.Registration(rpOrigin, reg.PublicKey, []byte("key-1")))}), 400, "invalid_webauthn_registration")
	h.expect(h.do("POST", keysPath+"/confirm", h.access, M{"registration_id": reg.RegistrationID, "name": "YubiKey",
		"credential": "not an object"}), 400, "invalid_webauthn_registration")
	h.expect(h.do("POST", keysPath+"/confirm", h.access, M{"registration_id": reg.RegistrationID, "name": "",
		"credential": json.RawMessage(`{}`)}), 400, "validation_failed")
	r := h.expect(h.confirmKey(reg, "YubiKey", "key-1"), 201, "")
	var added map[string]any
	json.Unmarshal(r.Body.Data, &added)
	var fields []string
	for k := range added {
		fields = append(fields, k)
	}
	sort.Strings(fields)
	if strings.Join(fields, ",") != "backed_up,created_at,id,name" || added["name"] != "YubiKey" {
		t.Fatalf("the added key: %s", r.Raw)
	}
	keyID := added["id"].(string)
	// A registration works once.
	h.expect(h.confirmKey(reg, "YubiKey", "key-2"), 400, "invalid_webauthn_registration")
	// A response that does not verify uses the registration up.
	reg = h.beginKey()
	if len(reg.PublicKey.ExcludeCredentials) != 1 {
		t.Fatalf("the user's key is not excluded: %+v", reg.PublicKey.ExcludeCredentials)
	}
	bad := fidotest.Registration("https://evil.example", reg.PublicKey, []byte("key-2"))
	h.expect(h.do("POST", keysPath+"/confirm", h.access, M{"registration_id": reg.RegistrationID, "name": "Evil",
		"credential": json.RawMessage(bad)}), 400, "invalid_webauthn_registration")
	h.expect(h.confirmKey(reg, "YubiKey", "key-2"), 400, "invalid_webauthn_registration")
	// The same authenticator cannot be added twice.
	h.expect(h.confirmKey(h.beginKey(), "Again", "key-1"), 409, "webauthn_credential_exists")
	if keys := h.listKeys(); len(keys) != 1 || keys[0].ID != keyID || keys[0].Name != "YubiKey" || keys[0].LastUsedAt != nil {
		t.Fatalf("list: %+v", keys)
	}
	if h.keyCount() != 1 {
		t.Fatal("the MFA status does not count the key")
	}

	// Signing in with the key.
	token := h.challenge(h.login())
	h.expect(h.do("POST", keyLoginPath, h.client, M{"mfa_token": "not-a-token"}), 401, "invalid_mfa_token")
	h.expect(h.do("POST", keyLoginPath, "", M{"mfa_token": token}), 401, "invalid_client")
	ch := h.startKeyLogin(h.do("POST", keyLoginPath, h.client, M{"mfa_token": token}))
	if c := ch.PublicKey.AllowCredentials[0]; c.Type != "public-key" || c.ID != "a2V5LTE" {
		t.Fatalf("allowCredentials: %+v", ch.PublicKey.AllowCredentials)
	}
	// Mixed or partial second steps are refused before anything is used.
	for name, body := range map[string]M{
		"key and code":        keyFields(M{"mfa_code": h.code()}, token, ch, h.assertion(ch, rpOrigin, "key-1", 1)),
		"only a challenge_id": {"mfa_token": token, "webauthn_challenge_id": ch.ChallengeID},
		"only a credential":   {"mfa_token": token, "webauthn_credential": h.assertion(ch, rpOrigin, "key-1", 1)},
		"key without token":   {"webauthn_challenge_id": ch.ChallengeID, "webauthn_credential": h.assertion(ch, rpOrigin, "key-1", 1)},
	} {
		r := h.do("POST", "/api/v1/auth/login/mfa", h.client, body)
		if r.Status != 400 || r.code() != "invalid_request" || r.Body.Error.Message != secondStepFail {
			t.Errorf("%s: got %d %q, want 400 invalid_request: %s", name, r.Status, r.code(), r.Raw)
		}
	}
	in := h.expect(h.do("POST", "/api/v1/auth/login/mfa", h.client, keyFields(M{}, token, ch, h.assertion(ch, rpOrigin, "key-1", 1))), 200, "")
	access := in.get(t, "access_token")
	h.expect(h.do("GET", "/api/v1/users/me", access, nil), 200, "")
	// The token is spent: it starts nothing more and finishes nothing more.
	h.expect(h.do("POST", keyLoginPath, h.client, M{"mfa_token": token}), 401, "invalid_mfa_token")
	h.expect(h.do("POST", "/api/v1/auth/login/mfa", h.client, keyFields(M{}, token, ch, h.assertion(ch, rpOrigin, "key-1", 2))), 401, "invalid_mfa_token")
	// A challenge works once, even with a right answer and a new token.
	token = h.challenge(h.login())
	h.expect(h.do("POST", "/api/v1/auth/login/mfa", h.client, keyFields(M{}, token, ch, h.assertion(ch, rpOrigin, "key-1", 2))), 401, "invalid_webauthn_credential")
	// A wrong answer is the same code.
	ch = h.startKeyLogin(h.do("POST", keyLoginPath, h.client, M{"mfa_token": token}))
	h.expect(h.do("POST", "/api/v1/auth/login/mfa", h.client, keyFields(M{}, token, ch, h.assertion(ch, "https://evil.example", "key-1", 3))), 401, "invalid_webauthn_credential")
	// A JSON null credential is no credential: this is a code step.
	h.env.Clock.Advance(30 * time.Second)
	h.expect(h.do("POST", "/api/v1/auth/login/mfa", h.client, M{"mfa_token": token, "mfa_code": h.code(), "webauthn_credential": nil}), 200, "")
	if keys := h.listKeys(); keys[0].LastUsedAt == nil {
		t.Fatal("the use was not recorded")
	}

	// Applications without a relying party, or with another one, cannot start.
	plain := h.newApp("plain", nil)
	other := h.newApp("other", M{"webauthn_rp_id": "example.org", "webauthn_origins": []string{"https://example.org"}})
	for client, code := range map[string]string{plain: "webauthn_not_configured", other: "webauthn_not_available"} {
		tok := h.challenge(h.do("POST", "/api/v1/auth/login", client, M{"email": "ada@example.com", "password": password}))
		h.expect(h.do("POST", keyLoginPath, client, M{"mfa_token": tok}), 409, code)
	}

	// At most ten keys.
	for i := 2; i <= 10; i++ {
		h.addKey("Key", "key-"+string(rune('0'+i)))
	}
	h.env.Clock.Advance(30 * time.Second)
	h.expect(h.do("POST", keysPath, h.access, M{"password": password, "mfa_code": h.code()}), 409, "too_many_webauthn_credentials")

	// Removing a key needs the password.
	h.expect(h.do("POST", keysPath+"/"+keyID+"/remove", h.access, M{"password": "not the password"}), 401, "invalid_credentials")
	h.expect(h.do("POST", keysPath+"/no-such-key/remove", h.access, M{"password": password}), 404, "not_found")
	h.expect(h.do("POST", keysPath+"/"+keyID+"/remove", h.access, M{"password": password}), 204, "")
	if h.keyCount() != 9 || len(h.listKeys()) != 9 {
		t.Fatal("the key was not removed")
	}
	h.checkNothingLogged()
}

// A browser app has no secret, so its origin must be allowed at every step.
func TestWebAuthnAuthorizeOverHTTP(t *testing.T) {
	h := newWebAuthnHarness(t, true, nil)
	h.setRP("web", rpID, rpOrigin)
	h.setRP("Acme <SPA>", rpID, rpOrigin)
	h.enrol()
	h.addKey("YubiKey", "key-1")

	token := h.challenge(h.authorize(authBody(h.spa, "ada@example.com", password), "Origin", rpOrigin))
	start := M{"client_id": h.spa, "mfa_token": token}
	h.expect(h.do("POST", keyLoginPath, "", start, "Origin", "https://evil.example"), 403, "origin_not_allowed")
	// The token belongs to the application that asked for it.
	h.expect(h.do("POST", keyLoginPath, h.client, M{"mfa_token": token}), 401, "invalid_mfa_token")
	ch := h.startKeyLogin(h.do("POST", keyLoginPath, "", start, "Origin", rpOrigin))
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
	cred := h.assertion(ch, rpOrigin, "key-1", 1)
	for name, extra := range map[string]M{
		"key and code":        keyFields(M{"mfa_code": h.code()}, token, ch, cred),
		"key and password":    keyFields(M{"email": "ada@example.com", "password": password}, token, ch, cred),
		"only a challenge_id": {"mfa_token": token, "webauthn_challenge_id": ch.ChallengeID},
	} {
		if r := h.authorize(with(extra), "Origin", rpOrigin); r.Status != 400 || r.code() != "invalid_request" {
			t.Errorf("%s: got %d %q, want 400 invalid_request", name, r.Status, r.code())
		}
	}
	// The request and the origin are checked again, before the challenge is used.
	h.expect(h.authorize(with(keyFields(M{}, token, ch, cred)), "Origin", "https://evil.example"), 403, "origin_not_allowed")
	h.expect(h.authorize(with(keyFields(M{"redirect_uri": "https://evil.example/cb"}, token, ch, cred)), "Origin", rpOrigin), 400, "invalid_redirect_uri")
	az := h.expect(h.authorize(with(keyFields(M{}, token, ch, cred)), "Origin", rpOrigin), 200, "")
	status, out := h.token(exchange(h.spa, az.get(t, "code")), "")
	if status != 200 || out["access_token"] == nil {
		t.Fatalf("exchanging the code returned %d", status)
	}
	// The token is spent.
	h.expect(h.authorize(with(keyFields(M{}, token, ch, h.assertion(ch, rpOrigin, "key-1", 2))), "Origin", rpOrigin), 401, "invalid_mfa_token")
	// The challenge works once, even with a new token.
	token = h.challenge(h.authorize(authBody(h.spa, "ada@example.com", password), "Origin", rpOrigin))
	h.expect(h.authorize(with(keyFields(M{}, token, ch, h.assertion(ch, rpOrigin, "key-1", 2))), "Origin", rpOrigin), 401, "invalid_webauthn_credential")
	h.checkNothingLogged()
}

// Without a verifier every WebAuthn route, and every WebAuthn field, answers
// 404 not_found, whatever the request, as if it did not exist.
func TestWebAuthnOffWithoutVerifier(t *testing.T) {
	h := newWebAuthnHarness(t, false, nil)
	h.setRP("web", rpID, rpOrigin)
	h.setRP("Acme <SPA>", rpID, rpOrigin)
	h.enrol()
	for _, rt := range []struct {
		method, path, auth string
		body               M
	}{
		{"POST", keysPath, h.access, M{"password": password, "mfa_code": h.code()}},
		{"POST", keysPath + "/confirm", h.access, M{"registration_id": "wrg_x", "name": "Key", "credential": M{}}},
		{"GET", keysPath, h.access, nil},
		{"POST", keysPath + "/some-key/remove", h.access, M{"password": password}},
		{"POST", keyLoginPath, h.client, M{"mfa_token": "x"}},
	} {
		var body any
		if rt.body != nil {
			body = rt.body
		}
		h.expect(h.do(rt.method, rt.path, rt.auth, body), 404, "not_found")
		h.expect(h.do(rt.method, rt.path, "", body), 404, "not_found")
		if rt.method == "POST" {
			h.expect(h.do(rt.method, rt.path, rt.auth, "not json"), 404, "not_found")
		}
	}
	token := h.challenge(h.login())
	for name, body := range map[string]M{
		"both":                {"mfa_token": token, "webauthn_challenge_id": "wch_x", "webauthn_credential": M{}},
		"only a challenge_id": {"mfa_token": token, "webauthn_challenge_id": "wch_x"},
		"only a credential":   {"mfa_token": token, "webauthn_credential": M{}},
		"with a code":         {"mfa_token": token, "mfa_code": h.code(), "webauthn_credential": "x"},
		"without a client":    {"webauthn_challenge_id": "wch_x"},
	} {
		auth := h.client
		if name == "without a client" {
			auth = ""
		}
		if r := h.do("POST", "/api/v1/auth/login/mfa", auth, body); r.Status != 404 || r.code() != "not_found" {
			t.Errorf("login, %s: got %d %q, want 404 not_found", name, r.Status, r.code())
		}
		for k, v := range authParams(h.spa) {
			body[k] = v[0]
		}
		if r := h.authorize(body, "Origin", rpOrigin); r.Status != 404 || r.code() != "not_found" {
			t.Errorf("authorize, %s: got %d %q, want 404 not_found", name, r.Status, r.code())
		}
	}
	// The MFA status still has the field; no key counts.
	if h.keyCount() != 0 {
		t.Fatal("keys counted while WebAuthn is off")
	}
	// Nothing was used up: the code still signs in.
	h.expect(h.second(token, h.code()), 200, "")
}

// A code step keeps its answers: without a usable mfa_token it is 401
// invalid_mfa_token, never 400 invalid_request, whether WebAuthn is on or off.
func TestLoginMFACodeOnlyIsUnchanged(t *testing.T) {
	for _, on := range []bool{true, false} {
		h := newWebAuthnHarness(t, on, nil)
		h.enrol()
		for name, body := range map[string]M{
			"empty token":   {"mfa_token": "", "mfa_code": h.code()},
			"no token":      {"mfa_code": h.code()},
			"nothing":       {},
			"null key":      {"mfa_code": h.code(), "webauthn_credential": nil},
			"unknown token": {"mfa_token": "not-a-token", "mfa_code": h.code()},
		} {
			r := h.do("POST", "/api/v1/auth/login/mfa", h.client, body)
			if r.Status != 401 || r.code() != "invalid_mfa_token" {
				t.Errorf("WebAuthn on=%v, %s: got %d %q, want 401 invalid_mfa_token", on, name, r.Status, r.code())
			}
		}
		token := h.challenge(h.login())
		h.expect(h.second(token, h.wrongCode()), 401, "invalid_mfa_code")
		h.expect(h.second(token, h.code()), 200, "")
	}
}

// Every WebAuthn route is rate limited before anything is checked: adding a
// key takes the password and a code, and the sign-in start takes an
// mfa_token and creates a challenge each time.
func TestWebAuthnRoutesAreRateLimited(t *testing.T) {
	for _, rt := range [][2]string{
		{"POST", keysPath}, {"POST", keysPath + "/confirm"}, {"GET", keysPath}, {"POST", keysPath + "/some-key/remove"},
		{"POST", keyLoginPath}, {"POST", "/api/v1/auth/login/mfa"},
	} {
		h := newWebAuthnHarness(t, true, func(c *httpapi.Config) { c.Limiter = ratelimit.New(1, 4) })
		limited := false
		for range 5 {
			var body any
			if rt[0] == "POST" {
				body = M{}
			}
			r := h.do(rt[0], rt[1], h.access, body)
			limited = limited || r.Status == 429 && r.code() == "rate_limited" && r.Header.Get("Retry-After") != ""
		}
		if !limited {
			t.Errorf("%s %s is not rate limited", rt[0], rt[1])
		}
	}
}
