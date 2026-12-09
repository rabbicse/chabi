package graphqlapi_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/fido"
	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
	"github.com/rabbicse/chabi/src/internal/service"
)

const (
	beginPasskeyMutation = `mutation($p: String!, $c: String) {
		beginPasskeyRegistration(password: $p, mfaCode: $c) { registrationId publicKey expiresIn }
	}`
	confirmPasskeyMutation = `mutation($r: String!, $n: String!, $c: String!) {
		confirmPasskeyRegistration(registrationId: $r, name: $n, credential: $c) { id name createdAt lastUsedAt backedUp }
	}`
	listPasskeysQuery     = `{ myPasskeys { id name createdAt lastUsedAt backedUp } }`
	removePasskeyMutation = `mutation($id: ID!, $p: String!) { removePasskey(id: $id, password: $p) }`
	startPasskeyMutation  = `mutation($c: String, $s: String) {
		beginPasskeyLogin(clientId: $c, clientSecret: $s) { challengeId publicKey expiresIn }
	}`
	finishPasskeyMutation = `mutation($c: String, $s: String, $id: String!, $cred: String!, $d: String) {
		finishPasskeyLogin(clientId: $c, clientSecret: $s, challengeId: $id, credential: $cred, deviceToken: $d) {
			tokens { accessToken refreshToken } user { email }
		}
	}`
	userPasskeysQuery   = `query($t: ID!, $u: ID!) { userPasskeys(tenantId: $t, userId: $u) { id name backedUp } }`
	removeUserPasskeyOp = `mutation($t: ID!, $u: ID!, $k: ID!) { removeUserPasskey(tenantId: $t, userId: $u, passkeyId: $k) }`
)

func withPasskeys(on bool) func(*setup) {
	return func(s *setup) {
		s.Service = func(o *service.Options) {
			o.MFAKey, o.MaxFailedLogins = strings.Repeat("m", 32), 5
			o.WebAuthn = fidotest.Verifier{}
			o.Passkeys = on
		}
	}
}

// passkeyEnv is a tenant with a confidential application, a public one with a
// relying party, and one user.
type passkeyEnv struct {
	*harness
	tenant, client, spa, userID, access string
}

func newPasskeyEnv(t *testing.T, on bool, mod func(*setup)) *passkeyEnv {
	t.Helper()
	h := newHarness(t, func(s *setup) {
		withPasskeys(on)(s)
		if mod != nil {
			mod(s)
		}
	})
	e := &passkeyEnv{harness: h}
	e.tenant, e.client = h.tenant("acme")
	e.spa = h.publicApp(e.tenant)
	h.setRP(e.tenant, "web")
	e.userID, e.access, _ = h.user(e.client, "ada@example.com")
	return e
}

func (e *passkeyEnv) begin() (string, fido.CreationOptions) {
	e.t.Helper()
	r := e.ok(e.gql(e.access, beginPasskeyMutation, M{"p": password}))
	var opts fido.CreationOptions
	if err := json.Unmarshal([]byte(r.str("beginPasskeyRegistration.publicKey")), &opts); err != nil {
		e.t.Fatalf("publicKey is not options JSON: %s", r.Raw)
	}
	id := r.str("beginPasskeyRegistration.registrationId")
	if !strings.HasPrefix(id, "prg_") || r.num("beginPasskeyRegistration.expiresIn") != 300 ||
		opts.AuthenticatorSelection.ResidentKey != "required" {
		e.t.Fatalf("not a passkey registration: %s", r.Raw)
	}
	return id, opts
}

func (e *passkeyEnv) passkeyOf(opts fido.CreationOptions, credID string) fidotest.Passkey {
	handle, err := base64.RawURLEncoding.DecodeString(opts.User.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return fidotest.Passkey{Origin: rpOrigin, Challenge: opts.Challenge, CredID: []byte(credID), UserHandle: handle,
		BackupEligible: true, BackupState: true}
}

func (e *passkeyEnv) add(name, credID string) (fidotest.Passkey, string) {
	e.t.Helper()
	regID, opts := e.begin()
	pk := e.passkeyOf(opts, credID)
	r := e.ok(e.gql(e.access, confirmPasskeyMutation, M{"r": regID, "n": name, "c": string(pk.Registration())}))
	return pk, r.str("confirmPasskeyRegistration.id")
}

func (e *passkeyEnv) start() (string, fido.RequestOptions) {
	e.t.Helper()
	r := e.ok(e.gql("", startPasskeyMutation, M{"c": e.spa}, "Origin", rpOrigin))
	var opts fido.RequestOptions
	if err := json.Unmarshal([]byte(r.str("beginPasskeyLogin.publicKey")), &opts); err != nil {
		e.t.Fatalf("publicKey is not options JSON: %s", r.Raw)
	}
	id := r.str("beginPasskeyLogin.challengeId")
	if !strings.HasPrefix(id, "pch_") || r.num("beginPasskeyLogin.expiresIn") != 300 || opts.RPID != rpID ||
		len(opts.AllowCredentials) != 0 || opts.UserVerification != "required" {
		e.t.Fatalf("not a passkey challenge: %s", r.Raw)
	}
	return id, opts
}

func passkeyAssertion(pk fidotest.Passkey, opts fido.RequestOptions, origin string) string {
	pk.Challenge, pk.Origin = opts.Challenge, origin
	return string(pk.Assertion())
}

func TestPasskeyGraphQL(t *testing.T) {
	e := newPasskeyEnv(t, true, nil)
	if r := e.ok(e.gql(e.access, listPasskeysQuery, nil)); len(r.at("myPasskeys").([]any)) != 0 {
		t.Fatalf("a new user has passkeys: %s", r.Raw)
	}
	// Adding needs the password and a signed-in user.
	e.fails(e.gql(e.access, beginPasskeyMutation, M{"p": "not the password"}), "invalid_credentials")
	e.fails(e.gql("", beginPasskeyMutation, M{"p": password}), "unauthenticated")
	regID, opts := e.begin()
	pk := e.passkeyOf(opts, "pk-1")
	good := string(pk.Registration())
	e.fails(e.gql(e.access, confirmPasskeyMutation, M{"r": "prg_unknown", "n": "Laptop", "c": good}), "invalid_passkey_registration")
	r := e.ok(e.gql(e.access, confirmPasskeyMutation, M{"r": regID, "n": "Laptop", "c": good}))
	id := r.str("confirmPasskeyRegistration.id")
	if r.str("confirmPasskeyRegistration.name") != "Laptop" || id == "" || r.at("confirmPasskeyRegistration.lastUsedAt") != nil ||
		r.at("confirmPasskeyRegistration.backedUp") != true {
		t.Fatalf("the added passkey: %s", r.Raw)
	}
	if r := e.ok(e.gql(e.access, listPasskeysQuery, nil)); len(r.at("myPasskeys").([]any)) != 1 || r.str("myPasskeys.0.id") != id {
		t.Fatalf("list: %s", r.Raw)
	}

	// Sign in with it alone.
	chID, ro := e.start()
	cred := passkeyAssertion(pk, ro, rpOrigin)
	in := e.ok(e.gql("", finishPasskeyMutation, M{"c": e.spa, "id": chID, "cred": cred}, "Origin", rpOrigin))
	if in.str("finishPasskeyLogin.user.email") != "ada@example.com" || in.str("finishPasskeyLogin.tokens.refreshToken") == "" {
		t.Fatalf("sign in: %s", in.Raw)
	}
	e.ok(e.gql(in.str("finishPasskeyLogin.tokens.accessToken"), `{ me { user { id } } }`, nil))
	// A challenge works once.
	e.fails(e.gql("", finishPasskeyMutation, M{"c": e.spa, "id": chID, "cred": cred}, "Origin", rpOrigin), "invalid_passkey")
	if e.ok(e.gql(e.access, listPasskeysQuery, nil)).at("myPasskeys.0.lastUsedAt") == nil {
		t.Fatal("the use was not recorded")
	}

	// The code flow: no MFA is asked and no code is needed.
	chID, ro = e.start()
	az := authorizeInput(e.spa)
	delete(az, "email")
	delete(az, "password")
	az["passkeyChallengeId"], az["passkeyCredential"] = chID, passkeyAssertion(pk, ro, rpOrigin)
	code := e.ok(e.gql("", authorizeMutation, M{"in": az}, "Origin", rpOrigin)).str("authorize.code")
	e.ok(e.gql("", tokenMutation, M{"in": exchange(e.spa, code)}))
	// A passkey with a password, or with an MFA code, is refused.
	for name, extra := range map[string]M{"password": {"password": password, "email": "ada@example.com"}, "mfa code": {"mfaToken": "x", "mfaCode": "000000"}} {
		chID, ro = e.start()
		in := authorizeInput(e.spa)
		delete(in, "email")
		delete(in, "password")
		in["passkeyChallengeId"], in["passkeyCredential"] = chID, passkeyAssertion(pk, ro, rpOrigin)
		for k, v := range extra {
			in[k] = v
		}
		if r := e.gql("", authorizeMutation, M{"in": in}, "Origin", rpOrigin); len(r.Errors) != 1 || r.Errors[0].Extensions.Code != "invalid_request" {
			t.Errorf("passkey with %s: got %v, want invalid_request: %s", name, r.codes(), r.Raw)
		}
	}
	// A confidential application finishes with its secret.
	cid, secret, _ := strings.Cut(e.client, ":")
	e.fails(e.gql("", startPasskeyMutation, M{"c": cid}), "invalid_client")
	e.ok(e.gql("", startPasskeyMutation, M{"c": cid, "s": secret}))

	// Removing needs the password.
	e.fails(e.gql(e.access, removePasskeyMutation, M{"id": id, "p": "not the password"}), "invalid_credentials")
	e.fails(e.gql(e.access, removePasskeyMutation, M{"id": "no-such", "p": password}), "not_found")
	if r := e.ok(e.gql(e.access, removePasskeyMutation, M{"id": id, "p": password})); r.at("removePasskey") != true {
		t.Fatalf("remove: %s", r.Raw)
	}
	if len(e.ok(e.gql(e.access, listPasskeysQuery, nil)).at("myPasskeys").([]any)) != 0 {
		t.Fatal("the passkey was not removed")
	}
	for _, s := range []string{chID, regID, good, cred, password} {
		if strings.Contains(e.logs.String(), s) {
			t.Error("a secret was logged")
		}
	}
}

// Off: every field and every passkey argument is not_found, before anything is read.
func TestPasskeyGraphQLOff(t *testing.T) {
	e := newPasskeyEnv(t, false, nil)
	cid, secret, _ := strings.Cut(e.client, ":")
	for _, auth := range []string{e.access, "", adminKey} {
		for name, q := range map[string]struct {
			doc  string
			vars M
		}{
			"begin":   {beginPasskeyMutation, M{"p": password}},
			"confirm": {confirmPasskeyMutation, M{"r": "x", "n": "x", "c": "x"}},
			"list":    {listPasskeysQuery, nil},
			"remove":  {removePasskeyMutation, M{"id": "x", "p": password}},
			"start":   {startPasskeyMutation, M{"c": cid, "s": secret}},
			"finish":  {finishPasskeyMutation, M{"c": cid, "s": secret, "id": "x", "cred": "x"}},
			// Unknown and wrong client credentials: still not_found, not invalid_client.
			"start, unknown client":  {startPasskeyMutation, M{"c": "no-such-client", "s": "wrong"}},
			"start, wrong secret":    {startPasskeyMutation, M{"c": cid, "s": "wrong"}},
			"finish, unknown client": {finishPasskeyMutation, M{"c": "no-such-client", "s": "wrong", "id": "x", "cred": "x"}},
			"finish, wrong secret":   {finishPasskeyMutation, M{"c": cid, "s": "wrong", "id": "x", "cred": "x"}},
			"admin":                  {userPasskeysQuery, M{"t": e.tenant, "u": e.userID}},
			"adminrm":                {removeUserPasskeyOp, M{"t": e.tenant, "u": e.userID, "k": "x"}},
		} {
			if r := e.gql(auth, q.doc, q.vars); len(r.Errors) != 1 || r.Errors[0].Extensions.Code != "not_found" {
				t.Errorf("%s as %q: got %v, want not_found: %s", name, auth, r.codes(), r.Raw)
			}
		}
	}
	for _, extra := range []M{{"passkeyChallengeId": "pch_x"}, {"passkeyCredential": "{}"}, {"passkeyChallengeId": "pch_x", "passkeyCredential": "{}"}} {
		in := authorizeInput(e.spa)
		for k, v := range extra {
			in[k] = v
		}
		e.fails(e.gql("", authorizeMutation, M{"in": in}, "Origin", rpOrigin), "not_found")
	}
	// Without passkey arguments authorize is as it was.
	e.ok(e.gql("", authorizeMutation, M{"in": authorizeInput(e.spa)}, "Origin", rpOrigin))
}

func TestPasskeyGraphQLThrottled(t *testing.T) {
	fields := []string{
		`mutation { beginPasskeyRegistration(password: "p") { registrationId } }`,
		`mutation { confirmPasskeyRegistration(registrationId: "x", name: "n", credential: "{}") { id } }`,
		`{ myPasskeys { id } }`,
		`mutation { removePasskey(id: "x", password: "p") }`,
		`mutation { beginPasskeyLogin { challengeId } }`,
		`mutation { finishPasskeyLogin(challengeId: "x", credential: "{}") { tokens { accessToken } } }`,
		`mutation { authorize(input: {clientId: "x", redirectUri: "https://a.example/cb", codeChallenge: "c", codeChallengeMethod: "S256", passkeyChallengeId: "y", passkeyCredential: "{}"}) { code } }`,
	}
	for _, on := range []bool{true, false} {
		for _, q := range fields {
			h := newHarness(t, func(s *setup) { withPasskeys(on)(s); s.API.Limiter = fixedLimiter(1) })
			_, client := h.tenant("acme")
			if r := h.gql(client, loginMutation, M{"email": "a@example.com", "password": "p"}); r.codeAt("login") != "invalid_credentials" {
				t.Fatalf("first request: %s", r.Raw)
			}
			for _, auth := range []string{"", client, adminKey} {
				if r := h.gql(auth, q, nil); len(r.Errors) != 1 || r.Errors[0].Extensions.Code != "rate_limited" {
					t.Errorf("on=%v %s: got %s, want rate_limited", on, q, r.Raw)
				}
			}
		}
	}
}

func TestPasskeyGraphQLErrors(t *testing.T) {
	e := newPasskeyEnv(t, true, nil)
	pk, _ := e.add("Laptop", "pk-1")
	chID, ro := e.start()
	e.fails(e.gql("", finishPasskeyMutation, M{"c": e.spa, "id": chID, "cred": passkeyAssertion(pk, ro, "https://evil.example")}, "Origin", rpOrigin), "invalid_passkey")
	chID, ro = e.start()
	other := pk
	other.CredID = []byte("not-registered")
	e.fails(e.gql("", finishPasskeyMutation, M{"c": e.spa, "id": chID, "cred": passkeyAssertion(other, ro, rpOrigin)}, "Origin", rpOrigin), "invalid_passkey")
	e.fails(e.gql("", finishPasskeyMutation, M{"c": e.spa, "id": "pch_unknown", "cred": "not an object"}, "Origin", rpOrigin), "invalid_passkey")
	// An origin that is not allowed, for both steps.
	e.fails(e.gql("", startPasskeyMutation, M{"c": e.spa}, "Origin", "https://evil.example"), "origin_not_allowed")
	e.fails(e.gql("", finishPasskeyMutation, M{"c": e.spa, "id": chID, "cred": "{}"}, "Origin", "https://evil.example"), "origin_not_allowed")
	// An authenticator that did not store a discoverable credential.
	regID, opts := e.begin()
	nd := e.passkeyOf(opts, "pk-2")
	no := false
	nd.CredProps = &no
	e.fails(e.gql(e.access, confirmPasskeyMutation, M{"r": regID, "n": "Bad", "c": string(nd.Registration())}), "passkey_not_discoverable")
	// A locked user is refused.
	for range 5 {
		e.gql(e.client, loginMutation, M{"email": "ada@example.com", "password": "not the password"})
	}
	chID, ro = e.start()
	e.fails(e.gql("", finishPasskeyMutation, M{"c": e.spa, "id": chID, "cred": passkeyAssertion(pk, ro, rpOrigin)}, "Origin", rpOrigin), "account_locked")
	// The limit of ten.
	e2 := newPasskeyEnv(t, true, nil)
	for i := range 10 {
		e2.add("Key", "pk-"+string(rune('a'+i)))
	}
	e2.fails(e2.gql(e2.access, beginPasskeyMutation, M{"p": password}), "too_many_passkeys")
}

func TestPasskeyGraphQLAdmin(t *testing.T) {
	e := newPasskeyEnv(t, true, nil)
	_, id := e.add("Laptop", "pk-1")
	vars := M{"t": e.tenant, "u": e.userID}
	rm := M{"t": e.tenant, "u": e.userID, "k": id}

	// Not an administrator.
	e.fails(e.gql(e.access, userPasskeysQuery, vars), "forbidden")
	e.fails(e.gql(e.access, removeUserPasskeyOp, rm), "forbidden")
	e.fails(e.gql("", userPasskeysQuery, vars), "unauthenticated")

	// An administrator of another tenant.
	otherID, otherClient := e.tenantNamed("other")
	adminID, adminTok, _ := e.user(otherClient, "boss@example.com")
	e.makeAdmin(otherID, adminID)
	e.fails(e.gql(adminTok, userPasskeysQuery, vars), "forbidden")
	e.fails(e.gql(adminTok, removeUserPasskeyOp, rm), "forbidden")
	// The right tenant's user named under another tenant is not found.
	e.fails(e.gql(adminKey, userPasskeysQuery, M{"t": otherID, "u": e.userID}), "not_found")
	e.fails(e.gql(adminKey, removeUserPasskeyOp, M{"t": otherID, "u": e.userID, "k": id}), "not_found")

	// The tenant's administrator lists and removes.
	rootID, tok, _ := e.user(e.client, "root@example.com")
	e.makeAdmin(e.tenant, rootID)
	if r := e.ok(e.gql(tok, userPasskeysQuery, vars)); len(r.at("userPasskeys").([]any)) != 1 || r.str("userPasskeys.0.id") != id {
		t.Fatalf("the administrator's list: %s", r.Raw)
	}
	e.fails(e.gql(tok, removeUserPasskeyOp, M{"t": e.tenant, "u": e.userID, "k": "no-such"}), "not_found")
	if r := e.ok(e.gql(tok, removeUserPasskeyOp, rm)); r.at("removeUserPasskey") != true {
		t.Fatalf("remove: %s", r.Raw)
	}
	if len(e.ok(e.gql(adminKey, userPasskeysQuery, vars)).at("userPasskeys").([]any)) != 0 {
		t.Fatal("not removed")
	}
}

// tenantNamed creates a second tenant with a confidential application.
func (e *passkeyEnv) tenantNamed(slug string) (string, string) { return e.harness.tenant(slug) }
