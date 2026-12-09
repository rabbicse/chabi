package httpapi_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/fido"
	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/service"
)

const (
	passkeysPath     = "/api/v1/users/me/passkeys"
	passkeyStartPath = "/api/v1/auth/passkey/start"
	passkeyEndPath   = "/api/v1/auth/passkey/finish"
)

// newPasskeyHarness is a harness with the fake verifier and, when on, passkeys.
// The users have no MFA unless a test enrols one.
func newPasskeyHarness(t *testing.T, on bool, mod func(*httpapi.Config)) *mfaHarness {
	t.Helper()
	h := newMFAHarnessWith(t, func(o *service.Options) {
		o.WebAuthn = fidotest.Verifier{}
		o.Passkeys = on
	}, mod)
	h.setRP("web", rpID, rpOrigin)
	h.setRP("Acme <SPA>", rpID, rpOrigin)
	return h
}

type passkeyReg struct {
	RegistrationID string               `json:"registration_id"`
	PublicKey      fido.CreationOptions `json:"public_key"`
	ExpiresIn      int                  `json:"expires_in"`
}

func (h *mfaHarness) beginPasskey() passkeyReg {
	h.t.Helper()
	r := h.expect(h.do("POST", passkeysPath, h.access, M{"password": password}), 200, "")
	var reg passkeyReg
	json.Unmarshal(r.Body.Data, &reg)
	if !strings.HasPrefix(reg.RegistrationID, "prg_") || reg.ExpiresIn != 300 || reg.PublicKey.Challenge == "" ||
		reg.PublicKey.AuthenticatorSelection.ResidentKey != "required" {
		h.t.Fatalf("not a passkey registration: %s", r.Raw)
	}
	h.seen = append(h.seen, reg.RegistrationID, reg.PublicKey.Challenge)
	return reg
}

func (h *mfaHarness) passkeyOf(reg passkeyReg, credID string) fidotest.Passkey {
	handle, err := base64.RawURLEncoding.DecodeString(reg.PublicKey.User.ID)
	if err != nil {
		h.t.Fatal(err)
	}
	return fidotest.Passkey{Origin: rpOrigin, Challenge: reg.PublicKey.Challenge, CredID: []byte(credID),
		UserHandle: handle, BackupEligible: true, BackupState: true}
}

func (h *mfaHarness) confirmPasskey(reg passkeyReg, name string, pk fidotest.Passkey) response {
	cred := pk.Registration()
	h.seen = append(h.seen, string(cred))
	return h.do("POST", passkeysPath+"/confirm", h.access, M{"registration_id": reg.RegistrationID, "name": name,
		"credential": json.RawMessage(cred)})
}

// addPasskey adds a passkey and returns it and its ID.
func (h *mfaHarness) addPasskey(name, credID string) (fidotest.Passkey, string) {
	h.t.Helper()
	reg := h.beginPasskey()
	pk := h.passkeyOf(reg, credID)
	return pk, h.expect(h.confirmPasskey(reg, name, pk), 201, "").get(h.t, "id")
}

type passkeyChallenge struct {
	ChallengeID string              `json:"challenge_id"`
	PublicKey   fido.RequestOptions `json:"public_key"`
	ExpiresIn   int                 `json:"expires_in"`
}

// startPasskey starts a sign-in as a public client from an allowed origin.
func (h *mfaHarness) startPasskey() passkeyChallenge {
	h.t.Helper()
	r := h.expect(h.do("POST", passkeyStartPath, "", M{"client_id": h.spa}, "Origin", rpOrigin), 200, "")
	var ch passkeyChallenge
	json.Unmarshal(r.Body.Data, &ch)
	if !strings.HasPrefix(ch.ChallengeID, "pch_") || ch.ExpiresIn != 300 || ch.PublicKey.Challenge == "" ||
		ch.PublicKey.RPID != rpID || ch.PublicKey.AllowCredentials == nil || len(ch.PublicKey.AllowCredentials) != 0 ||
		ch.PublicKey.UserVerification != "required" {
		h.t.Fatalf("not a passkey challenge: %s", r.Raw)
	}
	h.seen = append(h.seen, ch.ChallengeID, ch.PublicKey.Challenge)
	return ch
}

func (h *mfaHarness) passkeyAssertion(ch passkeyChallenge, pk fidotest.Passkey, origin string) json.RawMessage {
	pk.Challenge, pk.Origin = ch.PublicKey.Challenge, origin
	cred := pk.Assertion()
	h.seen = append(h.seen, string(cred))
	return cred
}

func (h *mfaHarness) finishPasskey(ch passkeyChallenge, cred json.RawMessage, origin string) response {
	return h.do("POST", passkeyEndPath, "", M{"client_id": h.spa, "challenge_id": ch.ChallengeID, "credential": cred}, "Origin", origin)
}

func TestPasskeyRoutesOff(t *testing.T) {
	h := newPasskeyHarness(t, false, nil)
	for _, rt := range []struct {
		method, path, auth string
		body               any
	}{
		{"POST", passkeyStartPath, "", M{"client_id": h.spa}},
		{"POST", passkeyEndPath, "", M{"client_id": h.spa}},
		{"POST", passkeysPath, h.access, M{"password": password}},
		{"POST", passkeysPath + "/confirm", h.access, M{}},
		{"GET", passkeysPath, h.access, nil},
		{"POST", passkeysPath + "/pk_x/remove", h.access, M{"password": password}},
		{"GET", "/api/v1/tenants/" + h.tenantID + "/users/" + h.userID + "/passkeys", adminKey, nil},
		{"DELETE", "/api/v1/tenants/" + h.tenantID + "/users/" + h.userID + "/passkeys/pk_x", adminKey, nil},
	} {
		h.expect(h.do(rt.method, rt.path, rt.auth, rt.body), 404, "not_found")
		h.expect(h.do(rt.method, rt.path, "", rt.body), 404, "not_found")
		if rt.method == "POST" {
			// The body is not read: even one that is not JSON gives the same answer.
			h.expect(h.do(rt.method, rt.path, rt.auth, "not json"), 404, "not_found")
		}
	}
	body := M{"passkey_challenge_id": "pch_x"}
	for k, v := range authParams(h.spa) {
		body[k] = v[0]
	}
	h.expect(h.authorize(body, "Origin", rpOrigin), 404, "not_found")
	delete(body, "passkey_challenge_id")
	body["passkey_credential"] = M{}
	h.expect(h.authorize(body, "Origin", rpOrigin), 404, "not_found")
}

func TestPasskeyFlowREST(t *testing.T) {
	h := newPasskeyHarness(t, true, nil)
	if r := h.expect(h.do("GET", passkeysPath, h.access, nil), 200, ""); strings.TrimSpace(string(r.Body.Data)) != "[]" {
		t.Fatalf("a new user has passkeys: %s", r.Raw)
	}
	// Adding needs the password.
	h.expect(h.do("POST", passkeysPath, h.access, M{"password": "not the password"}), 401, "invalid_credentials")
	h.expect(h.do("POST", passkeysPath, "", M{"password": password}), 401, "unauthenticated")
	reg := h.beginPasskey()
	pk := h.passkeyOf(reg, "pk-1")
	h.expect(h.do("POST", passkeysPath+"/confirm", h.access, M{"registration_id": "prg_unknown", "name": "Laptop",
		"credential": json.RawMessage(pk.Registration())}), 400, "invalid_passkey_registration")
	r := h.expect(h.confirmPasskey(reg, "Laptop", pk), 201, "")
	id := r.get(t, "id")
	if r.get(t, "name") != "Laptop" || id == "" {
		t.Fatalf("the added passkey: %s", r.Raw)
	}
	var listed []listedKey
	json.Unmarshal(h.expect(h.do("GET", passkeysPath, h.access, nil), 200, "").Body.Data, &listed)
	if len(listed) != 1 || listed[0].ID != id || listed[0].LastUsedAt != nil || !listed[0].BackedUp {
		t.Fatalf("list: %+v", listed)
	}
	// It is not a security key.
	if h.keyCount() != 0 && len(h.listKeys()) != 0 {
		t.Fatal("a passkey is not an MFA key")
	}

	// Sign in with it alone.
	ch := h.startPasskey()
	in := h.expect(h.finishPasskey(ch, h.passkeyAssertion(ch, pk, rpOrigin), rpOrigin), 200, "")
	access := in.get(t, "access_token")
	if access == "" || in.get(t, "refresh_token") == "" {
		t.Fatalf("no tokens: %s", in.Raw)
	}
	var out struct{ User struct{ Email string } }
	json.Unmarshal(in.Body.Data, &out)
	if out.User.Email != "ada@example.com" {
		t.Fatalf("the user: %s", in.Raw)
	}
	h.expect(h.do("GET", "/api/v1/users/me", access, nil), 200, "")
	// A challenge works once.
	h.expect(h.finishPasskey(ch, h.passkeyAssertion(ch, pk, rpOrigin), rpOrigin), 401, "invalid_passkey")

	// The code flow.
	ch = h.startPasskey()
	cred := h.passkeyAssertion(ch, pk, rpOrigin)
	body := M{"passkey_challenge_id": ch.ChallengeID, "passkey_credential": cred}
	for k, v := range authParams(h.spa) {
		body[k] = v[0]
	}
	az := h.expect(h.authorize(body, "Origin", rpOrigin), 200, "")
	if status, tok := h.token(exchange(h.spa, az.get(t, "code")), ""); status != 200 || tok["access_token"] == nil {
		t.Fatalf("exchanging the code returned %d", status)
	}
	// A passkey and a password together are refused.
	ch = h.startPasskey()
	body["passkey_challenge_id"], body["passkey_credential"] = ch.ChallengeID, h.passkeyAssertion(ch, pk, rpOrigin)
	body["email"], body["password"] = "ada@example.com", password
	if r := h.authorize(body, "Origin", rpOrigin); r.Status != 400 {
		t.Fatalf("passkey with password: %d %s", r.Status, r.Raw)
	}

	// Removing needs the password.
	h.expect(h.do("POST", passkeysPath+"/"+id+"/remove", h.access, M{"password": "not the password"}), 401, "invalid_credentials")
	h.expect(h.do("POST", passkeysPath+"/no-such/remove", h.access, M{"password": password}), 404, "not_found")
	h.expect(h.do("POST", passkeysPath+"/"+id+"/remove", h.access, M{"password": password}), 204, "")
	if r := h.expect(h.do("GET", passkeysPath, h.access, nil), 200, ""); strings.TrimSpace(string(r.Body.Data)) != "[]" {
		t.Fatalf("the passkey was not removed: %s", r.Raw)
	}
	logs := h.logs.String()
	for _, s := range append(h.seen, password) {
		if len(s) > 6 && strings.Contains(logs, s) {
			t.Error("a secret was logged")
		}
	}
}

func TestPasskeyClientAuthentication(t *testing.T) {
	h := newPasskeyHarness(t, true, nil)
	for _, path := range []string{passkeyStartPath, passkeyEndPath} {
		// A confidential client needs its secret.
		h.expect(h.do("POST", path, "", M{"client_id": strings.Split(h.client, ":")[0]}), 401, "invalid_client")
		h.expect(h.do("POST", path, "", M{}), 401, "invalid_client")
		// A public client is refused from an origin that is not allowed.
		h.expect(h.do("POST", path, "", M{"client_id": h.spa}, "Origin", "https://evil.example"), 403, "origin_not_allowed")
	}
	// A confidential client with its secret may start.
	h.expect(h.do("POST", passkeyStartPath, h.client, M{}), 200, "")
	h.expect(h.do("POST", passkeyStartPath, "", M{"client_id": h.spa}, "Origin", rpOrigin), 200, "")
}

func TestPasskeyRoutesRefuseConditionalHeaders(t *testing.T) {
	h := newPasskeyHarness(t, true, nil)
	for _, rt := range [][2]string{
		{"POST", passkeyStartPath}, {"POST", passkeyEndPath}, {"POST", passkeysPath}, {"POST", passkeysPath + "/confirm"},
		{"GET", passkeysPath}, {"POST", passkeysPath + "/some/remove"},
		{"GET", "/api/v1/tenants/" + h.tenantID + "/users/" + h.userID + "/passkeys"},
		{"DELETE", "/api/v1/tenants/" + h.tenantID + "/users/" + h.userID + "/passkeys/some"},
	} {
		for _, hdr := range []string{"If-Match", "Idempotency-Key"} {
			var body any
			if rt[0] == "POST" {
				body = M{}
			}
			if r := h.do(rt[0], rt[1], adminKey, body, hdr, `"x"`); r.Status != 400 {
				t.Errorf("%s %s with %s: got %d, want 400: %s", rt[0], rt[1], hdr, r.Status, r.Raw)
			}
		}
	}
}

func TestPasskeyRoutesThrottled(t *testing.T) {
	for _, rt := range []struct{ method, path string }{
		{"GET", passkeysPath}, {"POST", passkeyStartPath}, {"POST", passkeyEndPath},
		{"POST", passkeysPath}, {"POST", passkeysPath + "/confirm"}, {"POST", passkeysPath + "/some/remove"},
	} {
		h := newPasskeyHarness(t, true, nil)
		// A second server on the same service, with a budget of one request per address.
		srv := &harness{t: t, env: h.env, srv: newServer(t, h.env, func(c *httpapi.Config) { c.Limiter = ratelimit.New(60, 1) })}
		var body any
		if rt.method == "POST" {
			body = M{"client_id": h.spa}
		}
		srv.do(rt.method, rt.path, h.access, body, "Origin", rpOrigin)
		r := srv.do(rt.method, rt.path, h.access, body, "Origin", rpOrigin)
		if r.Status != 429 || r.code() != "rate_limited" || r.Header.Get("Retry-After") == "" {
			t.Errorf("%s %s is not rate limited: %d %s", rt.method, rt.path, r.Status, r.Raw)
		}
	}
}

func TestPasskeyErrorsREST(t *testing.T) {
	h := newPasskeyHarness(t, true, nil)
	pk, _ := h.addPasskey("Laptop", "pk-1")
	ch := h.startPasskey()
	// A bad answer: the wrong origin, an unknown credential, an unknown challenge.
	h.expect(h.finishPasskey(ch, h.passkeyAssertion(ch, pk, "https://evil.example"), rpOrigin), 401, "invalid_passkey")
	ch = h.startPasskey()
	other := pk
	other.CredID = []byte("not-registered")
	h.expect(h.finishPasskey(ch, h.passkeyAssertion(ch, other, rpOrigin), rpOrigin), 401, "invalid_passkey")
	h.expect(h.do("POST", passkeyEndPath, "", M{"client_id": h.spa, "challenge_id": "pch_unknown",
		"credential": json.RawMessage(pk.Assertion())}, "Origin", rpOrigin), 401, "invalid_passkey")
	// A user locked by wrong passwords is refused.
	for range 5 {
		h.do("POST", "/api/v1/auth/login", h.client, M{"email": "ada@example.com", "password": "not the password"})
	}
	ch = h.startPasskey()
	h.expect(h.finishPasskey(ch, h.passkeyAssertion(ch, pk, rpOrigin), rpOrigin), 423, "account_locked")
}

func TestPasskeyTooManyREST(t *testing.T) {
	h := newPasskeyHarness(t, true, nil)
	for i := range 10 {
		h.addPasskey("Key", "pk-"+string(rune('a'+i)))
	}
	h.expect(h.do("POST", passkeysPath, h.access, M{"password": password}), 409, "too_many_passkeys")
}

func TestPasskeyAdminREST(t *testing.T) {
	h := newPasskeyHarness(t, true, nil)
	_, id := h.addPasskey("Laptop", "pk-1")
	base := "/api/v1/tenants/" + h.tenantID + "/users/" + h.userID + "/passkeys"

	// Not an administrator.
	h.expect(h.do("GET", base, h.access, nil), 403, "forbidden")
	h.expect(h.do("DELETE", base+"/"+id, h.access, nil), 403, "forbidden")

	// An administrator of another tenant.
	otherID, otherClient := h.tenant("other")
	adminID, adminTok, _ := h.user(otherClient, "boss@example.com")
	h.makeAdmin(otherID, adminID)
	h.expect(h.do("GET", base, adminTok, nil), 403, "forbidden")
	h.expect(h.do("DELETE", base+"/"+id, adminTok, nil), 403, "forbidden")
	// A user of another tenant, through the right tenant's path, is not found.
	h.expect(h.do("GET", "/api/v1/tenants/"+otherID+"/users/"+h.userID+"/passkeys", adminKey, nil), 404, "not_found")
	h.expect(h.do("DELETE", "/api/v1/tenants/"+otherID+"/users/"+h.userID+"/passkeys/"+id, adminKey, nil), 404, "not_found")

	// The tenant's administrator lists and removes.
	_, tok, _ := h.user(h.client, "root@example.com")
	rootID := ""
	var users []struct{ ID, Email string }
	json.Unmarshal(h.expect(h.do("GET", "/api/v1/tenants/"+h.tenantID+"/users", adminKey, nil), 200, "").Body.Data, &users)
	for _, u := range users {
		if u.Email == "root@example.com" {
			rootID = u.ID
		}
	}
	h.makeAdmin(h.tenantID, rootID)
	var list []listedKey
	json.Unmarshal(h.expect(h.do("GET", base, tok, nil), 200, "").Body.Data, &list)
	if len(list) != 1 || list[0].ID != id {
		t.Fatalf("the administrator's list: %+v", list)
	}
	h.expect(h.do("DELETE", base+"/no-such", tok, nil), 404, "not_found")
	h.expect(h.do("DELETE", base+"/"+id, tok, nil), 204, "")
	if r := h.expect(h.do("GET", base, adminKey, nil), 200, ""); strings.TrimSpace(string(r.Body.Data)) != "[]" {
		t.Fatalf("not removed: %s", r.Raw)
	}
}
