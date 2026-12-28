package graphqlapi_test

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

const (
	loginMFAMutation = `mutation($token: String!, $code: String!) {
		loginMfa(mfaToken: $token, mfaCode: $code) { tokens { accessToken refreshToken } user { email } }
	}`
	myMFAQuery = `{ myMfa { enabled enabledAt recoveryCodesLeft } }`
)

func withMFA(s *setup) {
	s.Service = func(o *service.Options) { o.MFAKey, o.MaxFailedLogins = strings.Repeat("m", 32), 5 }
}

func totp(h *harness, secret []byte) string {
	return testutil.TOTP(h.env.Clock, secret)
}

// enrol turns MFA on and moves to the next code. It returns the secret and
// the recovery codes.
func (h *harness) enrol(access string) (secret []byte, recovery []string) {
	h.t.Helper()
	r := h.ok(h.gql(access, `mutation($p: String!) { beginTotp(password: $p) { secret otpauthUri expiresIn } }`, M{"p": password}))
	text := r.str("beginTotp.secret")
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(text)
	if err != nil || !strings.Contains(r.str("beginTotp.otpauthUri"), "secret="+text) || r.num("beginTotp.expiresIn") != 600 {
		h.t.Fatal("beginTotp must return the secret, a URI that contains it, and 600 seconds")
	}
	r = h.ok(h.gql(access, `mutation($c: String!) { confirmTotp(mfaCode: $c) }`, M{"c": totp(h, secret)}))
	for _, c := range r.at("confirmTotp").([]any) {
		recovery = append(recovery, c.(string))
	}
	if len(recovery) != 10 || r.Header.Get("Cache-Control") != "no-store" {
		h.t.Fatalf("want 10 recovery codes that must not be cached, got %d", len(recovery))
	}
	h.env.Clock.Advance(time.Minute)
	return secret, recovery
}

// challenge reads the mfa_token from a response that must contain nothing else.
func (h *harness) challenge(r result) string {
	h.t.Helper()
	h.fails(r, "mfa_required")
	d := r.Errors[0].Extensions.Details
	if d["mfa_token"] == "" || d["expires_in"] != "300" {
		h.t.Fatal("want an mfa_token that lasts 300 seconds")
	}
	return d["mfa_token"]
}

func TestMFA(t *testing.T) {
	h := newHarness(t, withMFA)
	_, client := h.tenant("acme")
	_, access, _ := h.user(client, "ada@example.com")
	creds := M{"email": "ada@example.com", "password": password}

	if r := h.ok(h.gql(access, myMFAQuery, nil)); r.at("myMfa.enabled") != false || r.at("myMfa.enabledAt") != nil {
		t.Fatalf("MFA must start turned off: %s", r.Raw)
	}
	h.fails(h.gql(access, `mutation { beginTotp(password: "not the password") { secret } }`, nil), "invalid_credentials")
	secret, recovery := h.enrol(access)
	if r := h.ok(h.gql(access, myMFAQuery, nil)); r.at("myMfa.enabled") != true || r.at("myMfa.enabledAt") == nil || r.num("myMfa.recoveryCodesLeft") != 10 {
		t.Fatalf("after setup: %s", r.Raw)
	}

	token := h.challenge(h.gql(client, loginMutation, creds))
	h.fails(h.gql(client, loginMFAMutation, M{"token": "not-a-token", "code": totp(h, secret)}), "invalid_mfa_token")
	in := h.ok(h.gql(client, loginMFAMutation, M{"token": token, "code": totp(h, secret)}))
	h.ok(h.gql(in.str("loginMfa.tokens.accessToken"), `{ me { user { id } } }`, nil))
	// The token is spent, even with a code that was never used.
	h.fails(h.gql(client, loginMFAMutation, M{"token": token, "code": recovery[0]}), "invalid_mfa_token")
	token = h.challenge(h.gql(client, loginMutation, creds))
	h.fails(h.gql(client, loginMFAMutation, M{"token": token, "code": totp(h, secret)}), "invalid_mfa_code")
	h.ok(h.gql(client, loginMFAMutation, M{"token": token, "code": recovery[0]}))
	// The application must identify itself again.
	token = h.challenge(h.gql(client, loginMutation, creds))
	h.fails(h.gql("", loginMFAMutation, M{"token": token, "code": recovery[1]}), "invalid_client")

	const regenerate = `mutation($p: String!, $c: String!) { regenerateRecoveryCodes(password: $p, mfaCode: $c) }`
	h.fails(h.gql(access, regenerate, M{"p": "not the password", "c": recovery[1]}), "invalid_credentials")
	r := h.ok(h.gql(access, regenerate, M{"p": password, "c": recovery[1]}))
	replaced := r.at("regenerateRecoveryCodes").([]any)
	if len(replaced) != 10 {
		t.Fatalf("got %d new recovery codes", len(replaced))
	}
	const disable = `mutation($p: String!, $c: String!) { disableMfa(password: $p, mfaCode: $c) }`
	h.fails(h.gql(access, disable, M{"p": password, "c": recovery[2]}), "invalid_mfa_code")
	if r := h.ok(h.gql(access, disable, M{"p": password, "c": replaced[0]})); r.at("disableMfa") != true {
		t.Fatalf("disableMfa: %s", r.Raw)
	}
	h.ok(h.gql(client, loginMutation, creds))

	for _, s := range append(recovery, token, security.EncodeTOTPSecret(secret), replaced[0].(string), password) {
		if strings.Contains(h.logs.String(), s) {
			t.Error("a secret was logged")
		}
	}
}

func TestMFAAuthorize(t *testing.T) {
	h := newHarness(t, withMFA)
	tid, backend := h.tenant("acme")
	spa := h.ok(h.gql(adminKey, `mutation($t: ID!, $uri: String!) {
		createApplication(tenantId: $t, input: {name: "SPA", type: "public", redirectUris: [$uri], allowedOrigins: ["https://app.example.com"]}) {
			application { clientId }
		}
	}`, M{"t": tid, "uri": redirectURI})).str("createApplication.application.clientId")
	_, access, _ := h.user(backend, "ada@example.com")
	secret, _ := h.enrol(access)

	token := h.challenge(h.gql("", authorizeMutation, M{"in": authorizeInput(spa)}))
	code := totp(h, secret)
	mixed := authorizeInput(spa)
	mixed["mfaToken"], mixed["mfaCode"] = token, code
	h.fails(h.gql("", authorizeMutation, M{"in": mixed}), "invalid_request")
	in := authorizeInput(spa)
	delete(in, "email")
	delete(in, "password")
	h.fails(h.gql("", authorizeMutation, M{"in": in}), "invalid_credentials")
	in["mfaToken"], in["mfaCode"] = token, code
	h.fails(h.gql("", authorizeMutation, M{"in": in}, "Origin", "https://evil.example"), "origin_not_allowed")
	az := h.ok(h.gql("", authorizeMutation, M{"in": in}, "Origin", "https://app.example.com"))
	h.ok(h.gql("", tokenMutation, M{"in": exchange(spa, az.str("authorize.code"))}))

	// loginMfa checks the application's origin too.
	h.env.Clock.Advance(time.Minute)
	const login = `mutation($c: String!) { login(clientId: $c, email: "ada@example.com", password: "` + password + `") { user { id } } }`
	const second = `mutation($c: String!, $t: String!, $m: String!) { loginMfa(clientId: $c, mfaToken: $t, mfaCode: $m) { user { id } } }`
	vars := M{"c": spa, "t": h.challenge(h.gql("", login, M{"c": spa}, "Origin", "https://app.example.com")), "m": totp(h, secret)}
	h.fails(h.gql("", second, vars, "Origin", "https://evil.example"), "origin_not_allowed")
	h.ok(h.gql("", second, vars, "Origin", "https://app.example.com"))
}

func TestMFACallers(t *testing.T) {
	h := newHarness(t, withMFA)
	tid, client := h.tenant("acme")
	uid, access, _ := h.user(client, "ada@example.com")
	for _, q := range []string{
		myMFAQuery,
		`mutation { beginTotp(password: "p") { secret } }`,
		`mutation { confirmTotp(mfaCode: "000000") }`,
		`mutation { regenerateRecoveryCodes(password: "p", mfaCode: "000000") }`,
		`mutation { disableMfa(password: "p", mfaCode: "000000") }`,
	} {
		h.fails(h.gql("", q, nil), "unauthenticated")
		h.fails(h.gql(adminKey, q, nil), "forbidden")
	}

	// managementFields checks who may use resetUserMfa. This checks its effect.
	const reset = `mutation($t: ID!, $id: ID!) { resetUserMfa(tenantId: $t, id: $id) }`
	h.fails(h.gql(adminKey, reset, M{"t": tid, "id": uid}), "mfa_not_enabled")
	h.enrol(access)
	if r := h.ok(h.gql(adminKey, reset, M{"t": tid, "id": uid})); r.at("resetUserMfa") != true {
		t.Fatalf("resetUserMfa: %s", r.Raw)
	}
	h.ok(h.gql(client, loginMutation, M{"email": "ada@example.com", "password": password}))
}
