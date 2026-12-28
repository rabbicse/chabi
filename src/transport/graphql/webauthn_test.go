package graphqlapi_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/fido"
	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
	"github.com/rabbicse/chabi/src/internal/service"
)

const (
	rpID           = "example.com"
	rpOrigin       = "https://app.example.com"
	secondStepFail = "send mfa_token with mfa_code or with webauthn_challenge_id and webauthn_credential, or enrollment_token with mfa_code, and nothing else"
)

const (
	beginKeyMutation = `mutation($p: String!, $c: String!) {
		beginWebauthnRegistration(password: $p, mfaCode: $c) { registrationId publicKey expiresIn }
	}`
	confirmKeyMutation = `mutation($r: String!, $n: String!, $c: String!) {
		confirmWebauthnRegistration(registrationId: $r, name: $n, credential: $c) { id name createdAt lastUsedAt backedUp }
	}`
	listKeysQuery      = `{ myWebauthnCredentials { id name createdAt lastUsedAt backedUp } }`
	removeKeyMutation  = `mutation($id: ID!, $p: String!) { removeWebauthnCredential(id: $id, password: $p) }`
	beginLoginMutation = `mutation($t: String!, $c: String, $s: String) {
		beginWebauthnLogin(mfaToken: $t, clientId: $c, clientSecret: $s) { challengeId publicKey expiresIn }
	}`
	loginKeyMutation = `mutation($c: String, $t: String!, $code: String, $id: String, $cred: String) {
		loginMfa(clientId: $c, mfaToken: $t, mfaCode: $code, webauthnChallengeId: $id, webauthnCredential: $cred) {
			tokens { accessToken } user { email }
		}
	}`
)

func withWebAuthn(on bool) func(*setup) {
	return func(s *setup) {
		s.Service = func(o *service.Options) {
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
	r := h.ok(h.gql(adminKey, `query($t: ID!) { applications(tenantId: $t) { items { id name } } }`, M{"t": tenantID}))
	id := ""
	for i := range r.at("applications.items").([]any) {
		p := "applications.items." + string(rune('0'+i))
		if r.str(p+".name") == name {
			id = r.str(p + ".id")
		}
	}
	if id == "" {
		h.t.Fatalf("no application %q", name)
	}
	u := h.ok(h.gql(adminKey, `mutation($t: ID!, $id: ID!, $rp: String, $o: [String!]) {
		updateApplication(tenantId: $t, id: $id, input: {webauthnRpId: $rp, webauthnOrigins: $o}) { webauthnRpId webauthnOrigins }
	}`, M{"t": tenantID, "id": id, "rp": rpID, "o": []string{rpOrigin}}))
	if u.str("updateApplication.webauthnRpId") != rpID || u.str("updateApplication.webauthnOrigins.0") != rpOrigin {
		h.t.Fatalf("the application does not carry its relying party: %s", u.Raw)
	}
}

// publicApp creates a public application and returns its client ID.
func (h *harness) publicApp(tenantID string) string {
	h.t.Helper()
	return h.ok(h.gql(adminKey, `mutation($t: ID!, $uri: String!) {
		createApplication(tenantId: $t, input: {name: "Acme <SPA>", type: "public", redirectUris: [$uri], allowedOrigins: ["https://app.example.com"],
			webauthnRpId: "example.com", webauthnOrigins: ["https://app.example.com"]}) { application { clientId webauthnRpId } }
	}`, M{"t": tenantID, "uri": redirectURI})).str("createApplication.application.clientId")
}

// keyCode is the next MFA code; every add uses one up.
func (h *harness) keyCode(secret []byte) string {
	h.env.Clock.Advance(30 * time.Second)
	return totp(h, secret)
}

func (h *harness) beginKey(access string, secret []byte) (string, fido.CreationOptions) {
	h.t.Helper()
	r := h.ok(h.gql(access, beginKeyMutation, M{"p": password, "c": h.keyCode(secret)}))
	var opts fido.CreationOptions
	if err := json.Unmarshal([]byte(r.str("beginWebauthnRegistration.publicKey")), &opts); err != nil {
		h.t.Fatalf("publicKey is not options JSON: %s", r.Raw)
	}
	id := r.str("beginWebauthnRegistration.registrationId")
	if !strings.HasPrefix(id, "wrg_") || r.num("beginWebauthnRegistration.expiresIn") != 300 || opts.RP.ID != rpID || opts.Timeout != 300000 {
		h.t.Fatalf("not a registration: %s", r.Raw)
	}
	return id, opts
}

func (h *harness) confirmKey(access, regID string, opts fido.CreationOptions, name, credID string) result {
	return h.gql(access, confirmKeyMutation, M{"r": regID, "n": name, "c": string(fidotest.Registration(rpOrigin, opts, []byte(credID)))})
}

func (h *harness) addKey(access string, secret []byte, name, credID string) string {
	h.t.Helper()
	regID, opts := h.beginKey(access, secret)
	return h.ok(h.confirmKey(access, regID, opts, name, credID)).str("confirmWebauthnRegistration.id")
}

// startLogin starts a sign-in with a key and returns the challenge ID and options.
func (h *harness) startLogin(auth string, vars M, headers ...string) (string, fido.RequestOptions) {
	h.t.Helper()
	r := h.ok(h.gql(auth, beginLoginMutation, vars, headers...))
	var opts fido.RequestOptions
	if err := json.Unmarshal([]byte(r.str("beginWebauthnLogin.publicKey")), &opts); err != nil {
		h.t.Fatalf("publicKey is not options JSON: %s", r.Raw)
	}
	id := r.str("beginWebauthnLogin.challengeId")
	if !strings.HasPrefix(id, "wch_") || r.num("beginWebauthnLogin.expiresIn") != 300 || opts.RPID != rpID ||
		opts.Timeout != 300000 || len(opts.AllowCredentials) == 0 {
		h.t.Fatalf("not a sign-in challenge: %s", r.Raw)
	}
	return id, opts
}

func assertion(opts fido.RequestOptions, origin, credID string, count uint32) string {
	return string(fidotest.Assertion(origin, opts, []byte(credID), count))
}

func TestWebAuthn(t *testing.T) {
	h := newHarness(t, withWebAuthn(true))
	tid, client := h.tenant("acme")
	_, access, _ := h.user(client, "ada@example.com")

	// Without a relying party, then without MFA, no key can be added.
	h.fails(h.gql(access, beginKeyMutation, M{"p": password, "c": "000000"}), "webauthn_not_configured")
	h.setRP(tid, "web")
	h.fails(h.gql(access, beginKeyMutation, M{"p": password, "c": "000000"}), "mfa_not_enabled")
	secret, _ := h.enrol(access)
	if r := h.ok(h.gql(access, `{ myMfa { webauthnCredentials } myWebauthnCredentials { id } }`, nil)); r.num("myMfa.webauthnCredentials") != 0 ||
		len(r.at("myWebauthnCredentials").([]any)) != 0 {
		t.Fatalf("a new MFA record has keys: %s", r.Raw)
	}

	h.fails(h.gql(access, beginKeyMutation, M{"p": "not the password", "c": h.keyCode(secret)}), "invalid_credentials")
	h.fails(h.gql(access, beginKeyMutation, M{"p": password, "c": "000000"}), "invalid_mfa_code")
	regID, opts := h.beginKey(access, secret)
	good := string(fidotest.Registration(rpOrigin, opts, []byte("key-1")))
	h.fails(h.gql(access, confirmKeyMutation, M{"r": "wrg_unknown", "n": "YubiKey", "c": good}), "invalid_webauthn_registration")
	h.fails(h.gql(access, confirmKeyMutation, M{"r": regID, "n": "YubiKey", "c": "not an object"}), "invalid_webauthn_registration")
	h.fails(h.gql(access, confirmKeyMutation, M{"r": regID, "n": "", "c": "{}"}), "validation_failed")
	r := h.ok(h.gql(access, confirmKeyMutation, M{"r": regID, "n": "YubiKey", "c": good}))
	keyID := r.str("confirmWebauthnRegistration.id")
	if r.str("confirmWebauthnRegistration.name") != "YubiKey" || r.at("confirmWebauthnRegistration.lastUsedAt") != nil ||
		r.at("confirmWebauthnRegistration.backedUp") == nil || r.str("confirmWebauthnRegistration.createdAt") == "" {
		t.Fatalf("the added key: %s", r.Raw)
	}
	// A registration works once; a response that does not verify uses it up.
	h.fails(h.confirmKey(access, regID, opts, "YubiKey", "key-2"), "invalid_webauthn_registration")
	regID, opts = h.beginKey(access, secret)
	if !strings.Contains(h.str(h.gql(access, beginKeyMutation, M{"p": password, "c": h.keyCode(secret)}),
		"beginWebauthnRegistration.publicKey"), `"excludeCredentials":[{`) {
		t.Fatal("the user's key is not excluded")
	}
	bad := string(fidotest.Registration("https://evil.example", opts, []byte("key-2")))
	h.fails(h.gql(access, confirmKeyMutation, M{"r": regID, "n": "Evil", "c": bad}), "invalid_webauthn_registration")
	h.fails(h.confirmKey(access, regID, opts, "YubiKey", "key-2"), "invalid_webauthn_registration")
	// The same authenticator cannot be added twice.
	regID, opts = h.beginKey(access, secret)
	h.fails(h.confirmKey(access, regID, opts, "Again", "key-1"), "webauthn_credential_exists")
	if r := h.ok(h.gql(access, listKeysQuery, nil)); len(r.at("myWebauthnCredentials").([]any)) != 1 ||
		r.str("myWebauthnCredentials.0.id") != keyID || r.at("myWebauthnCredentials.0.lastUsedAt") != nil {
		t.Fatalf("list: %s", r.Raw)
	}
	if h.ok(h.gql(access, `{ myMfa { webauthnCredentials } }`, nil)).num("myMfa.webauthnCredentials") != 1 {
		t.Fatal("the MFA status does not count the key")
	}

	// Signing in with the key.
	token := h.challenge(h.gql(client, loginMutation, M{"email": "ada@example.com", "password": password}))
	h.fails(h.gql(client, beginLoginMutation, M{"t": "not-a-token"}), "invalid_mfa_token")
	h.fails(h.gql("", beginLoginMutation, M{"t": token}), "invalid_client")
	chID, ro := h.startLogin(client, M{"t": token})
	if c := ro.AllowCredentials[0]; c.Type != "public-key" || c.ID != "a2V5LTE" {
		t.Fatalf("allowCredentials: %+v", ro.AllowCredentials)
	}
	cred := assertion(ro, rpOrigin, "key-1", 1)
	// Mixed or partial second steps are refused before anything is used.
	for name, v := range map[string]M{
		"key and code":        {"t": token, "code": totp(h, secret), "id": chID, "cred": cred},
		"only a challenge_id": {"t": token, "id": chID},
		"only a credential":   {"t": token, "cred": cred},
		"key without token":   {"t": "", "id": chID, "cred": cred},
	} {
		r := h.gql(client, loginKeyMutation, v)
		if len(r.Errors) != 1 || r.Errors[0].Extensions.Code != "invalid_request" || r.Errors[0].Message != secondStepFail {
			t.Errorf("%s: got %v %q, want invalid_request: %s", name, r.codes(), r.Raw, secondStepFail)
		}
	}
	in := h.ok(h.gql(client, loginKeyMutation, M{"t": token, "id": chID, "cred": cred}))
	h.ok(h.gql(in.str("loginMfa.tokens.accessToken"), `{ me { user { id } } }`, nil))
	// The token is spent: it starts nothing more and finishes nothing more.
	h.fails(h.gql(client, beginLoginMutation, M{"t": token}), "invalid_mfa_token")
	h.fails(h.gql(client, loginKeyMutation, M{"t": token, "id": chID, "cred": assertion(ro, rpOrigin, "key-1", 2)}), "invalid_mfa_token")
	// A challenge works once, even with a right answer and a new token.
	token = h.challenge(h.gql(client, loginMutation, M{"email": "ada@example.com", "password": password}))
	h.fails(h.gql(client, loginKeyMutation, M{"t": token, "id": chID, "cred": assertion(ro, rpOrigin, "key-1", 2)}), "invalid_webauthn_credential")
	// A wrong answer is the same code.
	chID, ro = h.startLogin(client, M{"t": token})
	h.fails(h.gql(client, loginKeyMutation, M{"t": token, "id": chID, "cred": assertion(ro, "https://evil.example", "key-1", 3)}), "invalid_webauthn_credential")
	// A code step still works, and the use was recorded.
	h.env.Clock.Advance(30 * time.Second)
	h.ok(h.gql(client, loginKeyMutation, M{"t": token, "code": totp(h, secret)}))
	if h.ok(h.gql(access, listKeysQuery, nil)).at("myWebauthnCredentials.0.lastUsedAt") == nil {
		t.Fatal("the use was not recorded")
	}

	// Removing a key needs the password.
	h.fails(h.gql(access, removeKeyMutation, M{"id": keyID, "p": "not the password"}), "invalid_credentials")
	h.fails(h.gql(access, removeKeyMutation, M{"id": "no-such-key", "p": password}), "not_found")
	if r := h.ok(h.gql(access, removeKeyMutation, M{"id": keyID, "p": password})); r.at("removeWebauthnCredential") != true {
		t.Fatalf("remove: %s", r.Raw)
	}
	if len(h.ok(h.gql(access, listKeysQuery, nil)).at("myWebauthnCredentials").([]any)) != 0 {
		t.Fatal("the key was not removed")
	}
	for _, s := range []string{chID, regID, good, cred, password, token} {
		if strings.Contains(h.logs.String(), s) {
			t.Error("a secret was logged")
		}
	}
}

func (h *harness) str(r result, path string) string {
	h.t.Helper()
	return h.ok(r).str(path)
}

func TestWebAuthnAuthorize(t *testing.T) {
	h := newHarness(t, withWebAuthn(true))
	tid, backend := h.tenant("acme")
	spa := h.publicApp(tid)
	_, access, _ := h.user(backend, "ada@example.com")
	h.setRP(tid, "web")
	secret, _ := h.enrol(access)
	h.addKey(access, secret, "YubiKey", "key-1")

	token := h.challenge(h.gql("", authorizeMutation, M{"in": authorizeInput(spa)}))
	chID, ro := h.startLogin("", M{"t": token, "c": spa}, "Origin", rpOrigin)
	h.fails(h.gql("", beginLoginMutation, M{"t": token, "c": spa}, "Origin", "https://evil.example"), "origin_not_allowed")
	cred := assertion(ro, rpOrigin, "key-1", 1)
	with := func(extra M) M {
		in := authorizeInput(spa)
		delete(in, "email")
		delete(in, "password")
		for k, v := range extra {
			in[k] = v
		}
		return in
	}
	for name, extra := range map[string]M{
		"key and code":        {"mfaToken": token, "mfaCode": totp(h, secret), "webauthnChallengeId": chID, "webauthnCredential": cred},
		"key and password":    {"mfaToken": token, "password": password, "webauthnChallengeId": chID, "webauthnCredential": cred},
		"only a challenge_id": {"mfaToken": token, "webauthnChallengeId": chID},
	} {
		if r := h.gql("", authorizeMutation, M{"in": with(extra)}, "Origin", rpOrigin); len(r.Errors) != 1 || r.Errors[0].Extensions.Code != "invalid_request" {
			t.Errorf("%s: got %v, want invalid_request", name, r.codes())
		}
	}
	good := M{"mfaToken": token, "webauthnChallengeId": chID, "webauthnCredential": cred}
	h.fails(h.gql("", authorizeMutation, M{"in": with(good)}, "Origin", "https://evil.example"), "origin_not_allowed")
	az := h.ok(h.gql("", authorizeMutation, M{"in": with(good)}, "Origin", rpOrigin))
	h.ok(h.gql("", tokenMutation, M{"in": exchange(spa, az.str("authorize.code"))}))
	again := M{"mfaToken": token, "webauthnChallengeId": chID, "webauthnCredential": assertion(ro, rpOrigin, "key-1", 2)}
	// The token is spent.
	h.fails(h.gql("", authorizeMutation, M{"in": with(again)}, "Origin", rpOrigin), "invalid_mfa_token")
	// The challenge works once, even with a new token.
	again["mfaToken"] = h.challenge(h.gql("", authorizeMutation, M{"in": authorizeInput(spa)}))
	h.fails(h.gql("", authorizeMutation, M{"in": with(again)}, "Origin", rpOrigin), "invalid_webauthn_credential")
}

func TestWebAuthnErrors(t *testing.T) {
	// Without a verifier every operation and every WebAuthn field is
	// not_found, before authentication, passwords or counting.
	h := newHarness(t, withWebAuthn(false))
	tid, client := h.tenant("acme")
	spa := h.publicApp(tid)
	_, access, _ := h.user(client, "ada@example.com")
	secret, _ := h.enrol(access)
	token := h.challenge(h.gql(client, loginMutation, M{"email": "ada@example.com", "password": password}))
	for _, auth := range []string{access, ""} {
		for _, q := range []string{
			beginKeyMutation, confirmKeyMutation, listKeysQuery, removeKeyMutation, beginLoginMutation,
		} {
			h.fails(h.gql(auth, q, M{"p": password, "c": "x", "r": "x", "n": "x", "id": "x", "t": token}), "not_found")
		}
	}
	for name, v := range map[string]M{
		"both":                {"t": token, "id": "wch_x", "cred": "{}"},
		"only a challenge_id": {"t": token, "id": "wch_x"},
		"only a credential":   {"t": token, "cred": "{}"},
		"with a code":         {"t": token, "code": totp(h, secret), "cred": "x"},
	} {
		h.fails(h.gql(client, loginKeyMutation, v), "not_found")
		h.fails(h.gql("", loginKeyMutation, v), "not_found")
		in := authorizeInput(spa)
		in["mfaToken"], in["webauthnChallengeId"], in["webauthnCredential"] = token, "wch_x", "{}"
		if name == "only a challenge_id" {
			delete(in, "webauthnCredential")
		}
		h.fails(h.gql("", authorizeMutation, M{"in": in}, "Origin", rpOrigin), "not_found")
	}
	if h.ok(h.gql(access, `{ myMfa { webauthnCredentials } }`, nil)).num("myMfa.webauthnCredentials") != 0 {
		t.Fatal("keys counted while WebAuthn is off")
	}
	// Nothing was used up: the code still signs in.
	h.ok(h.gql(client, loginKeyMutation, M{"t": token, "code": totp(h, secret)}))

	// A code step keeps its answers whether WebAuthn is on or off.
	for _, on := range []bool{true, false} {
		h := newHarness(t, withWebAuthn(on))
		_, client := h.tenant("acme")
		_, access, _ := h.user(client, "ada@example.com")
		secret, _ := h.enrol(access)
		for name, v := range map[string]M{
			"empty token":   {"t": "", "code": totp(h, secret)},
			"unknown token": {"t": "not-a-token", "code": totp(h, secret)},
			"null key":      {"t": "", "code": totp(h, secret), "cred": nil},
		} {
			if r := h.gql(client, loginKeyMutation, v); len(r.Errors) != 1 || r.Errors[0].Extensions.Code != "invalid_mfa_token" {
				t.Errorf("WebAuthn on=%v, %s: got %v, want invalid_mfa_token", on, name, r.codes())
			}
		}
	}

	// With a verifier: wrong answers and mixing.
	h = newHarness(t, withWebAuthn(true))
	tid, client = h.tenant("acme")
	_, access, _ = h.user(client, "ada@example.com")
	h.setRP(tid, "web")
	secret, _ = h.enrol(access)
	h.addKey(access, secret, "YubiKey", "key-1")
	token = h.challenge(h.gql(client, loginMutation, M{"email": "ada@example.com", "password": password}))
	h.fails(h.gql(client, loginKeyMutation, M{"t": token, "id": "wch_unknown", "cred": "not an object"}), "invalid_webauthn_credential")
	chID, ro := h.startLogin(client, M{"t": token})
	r := h.gql(client, loginKeyMutation, M{"t": token, "code": "000000", "id": chID, "cred": assertion(ro, rpOrigin, "key-1", 1)})
	if len(r.Errors) != 1 || r.Errors[0].Extensions.Code != "invalid_request" {
		t.Fatalf("mixing: %s", r.Raw)
	}
	h.fails(h.gql(client, loginKeyMutation, M{"t": token, "id": chID, "cred": assertion(ro, "https://evil.example", "key-1", 1)}), "invalid_webauthn_credential")
}

// Every new field except myMfa is rate limited before anything is checked.
func TestWebAuthnIsRateLimited(t *testing.T) {
	fields := []string{
		`mutation { beginWebauthnRegistration(password: "p", mfaCode: "000000") { registrationId } }`,
		`mutation { confirmWebauthnRegistration(registrationId: "x", name: "n", credential: "{}") { id } }`,
		`{ myWebauthnCredentials { id } }`,
		`mutation { removeWebauthnCredential(id: "x", password: "p") }`,
		`mutation { beginWebauthnLogin(mfaToken: "x") { challengeId } }`,
		`mutation { loginMfa(mfaToken: "x", webauthnChallengeId: "y", webauthnCredential: "{}") { tokens { accessToken } } }`,
	}
	for _, on := range []bool{true, false} {
		h := newHarness(t, func(s *setup) {
			withWebAuthn(on)(s)
			s.API.Limiter = fixedLimiter(1)
		})
		_, client := h.tenant("acme")
		if r := h.gql(client, loginMutation, M{"email": "a@example.com", "password": "p"}); r.codeAt("login") != "invalid_credentials" {
			t.Fatalf("first request: %s", r.Raw)
		}
		for _, q := range fields {
			for _, auth := range []string{"", client, adminKey} {
				if r := h.gql(auth, q, nil); len(r.Errors) != 1 || r.Errors[0].Extensions.Code != "rate_limited" {
					t.Errorf("on=%v %s: got %s, want rate_limited", on, q, r.Raw)
				}
			}
		}
		// The status takes no password or code, so it is not limited.
		h.fails(h.gql("", `{ myMfa { webauthnCredentials } }`, nil), "unauthenticated")
	}
}
