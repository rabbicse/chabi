package graphqlapi_test

import (
	"strings"
	"testing"
	"time"

	graphql "github.com/graph-gophers/graphql-go"
	"github.com/graph-gophers/graphql-go/ast"

	graphqlapi "github.com/rabbicse/chabi/src/transport/graphql"
)

const (
	deviceLogin = `mutation($email: String!, $password: String!, $device: String) {
		login(email: $email, password: $password, deviceToken: $device) { tokens { accessToken refreshToken } device { id token } }
	}`
	deviceLoginMFA = `mutation($token: String!, $code: String!, $device: String, $remember: Boolean) {
		loginMfa(mfaToken: $token, mfaCode: $code, deviceToken: $device, rememberDevice: $remember) {
			tokens { accessToken } device { id token }
		}
	}`
	myDevicesQuery = `{ myDevices { total items { id tenantId userId name lastIp userAgent createdAt lastSeenAt trustedUntil } } }`
)

// The Device type has no field for the token, its hash or the trust stamp.
func TestDeviceTypeHasNoSecrets(t *testing.T) {
	schema := graphql.MustParseSchema(graphqlapi.Schema, nil, graphql.UseStringDescriptions())
	for _, f := range schema.AST().Types["Device"].(*ast.ObjectTypeDefinition).Fields {
		if name := strings.ToLower(f.Name); strings.Contains(name, "token") || strings.Contains(name, "hash") || strings.Contains(name, "stamp") {
			t.Errorf("Device.%s must not exist", f.Name)
		}
	}
}

func TestDevices(t *testing.T) {
	h := newHarness(t, nil)
	tid, client := h.tenant("acme")
	uid, access, _ := h.user(client, "ada@example.com")
	creds := func(device string) M { return M{"email": "ada@example.com", "password": password, "device": device} }

	first := h.ok(h.gql(client, deviceLogin, creds("")))
	laptop, token := first.str("login.device.id"), first.str("login.device.token")
	if !strings.HasPrefix(token, "chd_") {
		t.Fatalf("a new device must come with its token: %s", first.Raw)
	}
	again := h.ok(h.gql(client, deviceLogin, creds(token)))
	if again.str("login.device.id") != laptop || again.at("login.device.token") != nil {
		t.Fatalf("a known device must be reused, and its token never shown again: %s", again.Raw)
	}

	list := h.ok(h.gql(access, myDevicesQuery, nil))
	if list.num("myDevices.total") != 2 || strings.Contains(list.Raw, token) {
		t.Fatalf("want 2 devices and no token: %s", list.Raw)
	}
	sessions := h.ok(h.gql(access, `{ mySessions { items { deviceId } } }`, nil))
	if strings.Count(sessions.Raw, laptop) != 2 {
		t.Fatalf("both laptop sessions must name the device: %s", sessions.Raw)
	}

	rename := `mutation($d: ID!, $n: String!) { renameMyDevice(deviceId: $d, name: $n) { id name } }`
	if r := h.ok(h.gql(access, rename, M{"d": laptop, "n": " Work laptop "})); r.str("renameMyDevice.name") != "Work laptop" {
		t.Fatalf("rename: %s", r.Raw)
	}
	h.fails(h.gql(access, rename, M{"d": laptop, "n": "bad\nname"}), "validation_failed")

	// Bob can neither rename nor remove Ada's device.
	_, bob, _ := h.user(client, "bob@example.com")
	h.fails(h.gql(bob, rename, M{"d": laptop, "n": "mine"}), "not_found")
	h.fails(h.gql(bob, `mutation($d: ID!) { removeMyDevice(deviceId: $d) }`, M{"d": laptop}), "not_found")

	// Removing the laptop signs out its sessions only.
	h.ok(h.gql(access, `mutation($d: ID!) { removeMyDevice(deviceId: $d) }`, M{"d": laptop}))
	for _, r := range []result{first, again} {
		h.fails(h.gql(r.str("login.tokens.accessToken"), `{ me { user { id } } }`, nil), "invalid_token")
	}
	h.ok(h.gql(access, `{ me { user { id } } }`, nil))

	// An administrator lists and removes a user's devices.
	userDevices := `query($t: ID!, $u: ID!) { userDevices(tenantId: $t, userId: $u) { total items { id } } }`
	r := h.ok(h.gql(adminKey, userDevices, M{"t": tid, "u": uid}))
	if r.num("userDevices.total") != 1 {
		t.Fatalf("want 1 device left: %s", r.Raw)
	}
	h.fails(h.gql(bob, userDevices, M{"t": tid, "u": uid}), "forbidden")
	h.ok(h.gql(adminKey, `mutation($t: ID!, $u: ID!, $d: ID!) { removeUserDevice(tenantId: $t, userId: $u, deviceId: $d) }`,
		M{"t": tid, "u": uid, "d": r.str("userDevices.items.0.id")}))
	h.fails(h.gql(access, `{ me { user { id } } }`, nil), "invalid_token")
	if strings.Contains(h.logs.String(), token) {
		t.Fatal("a device token was logged")
	}
}

func TestRememberDevice(t *testing.T) {
	h := newHarness(t, withMFA)
	tid, client := h.tenant("acme")
	_, access, _ := h.user(client, "ada@example.com")
	update := `mutation($t: ID!, $d: Int) { updateTenant(id: $t, mfaRememberDays: $d) { mfaRememberDays } }`
	h.fails(h.gql(adminKey, update, M{"t": tid, "d": 31}), "validation_failed")
	h.fails(h.gql(access, update, M{"t": tid, "d": 7}), "forbidden")
	if r := h.ok(h.gql(adminKey, update, M{"t": tid, "d": 7})); r.num("updateTenant.mfaRememberDays") != 7 {
		t.Fatalf("updateTenant: %s", r.Raw)
	}
	secret, _ := h.enrol(access)
	creds := func(device string) M { return M{"email": "ada@example.com", "password": password, "device": device} }

	token := h.challenge(h.gql(client, deviceLogin, creds("")))
	in := h.ok(h.gql(client, deviceLoginMFA, M{"token": token, "code": totp(h, secret), "remember": true}))
	device, deviceToken := in.str("loginMfa.device.id"), in.str("loginMfa.device.token")
	if r := h.ok(h.gql(access, myDevicesQuery, nil)); !strings.Contains(r.Raw, `"trustedUntil":"`) {
		t.Fatalf("the remembered device must be trusted: %s", r.Raw)
	}
	if r := h.ok(h.gql(client, deviceLogin, creds(deviceToken))); r.str("login.device.id") != device {
		t.Fatalf("a remembered device must skip the MFA step: %s", r.Raw)
	}
	h.challenge(h.gql(client, deviceLogin, creds("")))

	// authorize takes the same fields.
	spa := h.ok(h.gql(adminKey, `mutation($t: ID!, $uri: String!) {
		createApplication(tenantId: $t, input: {name: "SPA", type: "public", redirectUris: [$uri], trackDevices: true}) { application { clientId } }
	}`, M{"t": tid, "uri": redirectURI})).str("createApplication.application.clientId")
	in2 := authorizeInput(spa)
	in2["deviceToken"] = deviceToken
	az := h.ok(h.gql("", `mutation($in: AuthorizeInput!) { authorize(input: $in) { code device { id token } } }`, M{"in": in2}))
	if az.str("authorize.device.id") != device || az.at("authorize.device.token") != nil {
		t.Fatalf("authorize must use the remembered device: %s", az.Raw)
	}

	h.ok(h.gql(access, `mutation { forgetRememberedDevices }`, nil))
	h.challenge(h.gql(client, deviceLogin, creds(deviceToken)))
	h.env.Clock.Advance(time.Minute)
	token = h.challenge(h.gql("", `mutation($in: AuthorizeInput!) { authorize(input: $in) { code } }`, M{"in": in2}))
	in3 := authorizeInput(spa)
	delete(in3, "email")
	delete(in3, "password")
	in3["mfaToken"], in3["mfaCode"], in3["deviceToken"], in3["rememberDevice"] = token, totp(h, secret), deviceToken, true
	h.ok(h.gql("", `mutation($in: AuthorizeInput!) { authorize(input: $in) { code } }`, M{"in": in3}))
	if r := h.ok(h.gql(client, deviceLogin, creds(deviceToken))); r.str("login.device.id") != device {
		t.Fatalf("rememberDevice at authorize must trust the device again: %s", r.Raw)
	}
}

// Known devices are off for an application until it turns on trackDevices.
func TestDevicesAreOffByDefault(t *testing.T) {
	h := newHarness(t, nil)
	tid, _ := h.tenant("acme")
	app := h.ok(h.gql(adminKey, `mutation($t: ID!) {
		createApplication(tenantId: $t, input: {name: "plain"}) { application { id clientId trackDevices } clientSecret }
	}`, M{"t": tid}))
	if app.at("createApplication.application.trackDevices") != false {
		t.Fatalf("tracking must be off by default: %s", app.Raw)
	}
	client := app.str("createApplication.application.clientId") + ":" + app.str("createApplication.clientSecret")
	h.ok(h.gql(client, `mutation { register(email: "ada@example.com", password: "`+password+`") { id } }`, nil))
	creds := M{"email": "ada@example.com", "password": password, "device": "chd_x"}
	if r := h.ok(h.gql(client, deviceLogin, creds)); r.at("login.device") != nil {
		t.Fatalf("a non-tracking application must not answer with a device: %s", r.Raw)
	}
	on := h.ok(h.gql(adminKey, `mutation($t: ID!, $id: ID!) { updateApplication(tenantId: $t, id: $id, input: {trackDevices: true}) { trackDevices } }`,
		M{"t": tid, "id": app.str("createApplication.application.id")}))
	if on.at("updateApplication.trackDevices") != true {
		t.Fatalf("tracking was not turned on: %s", on.Raw)
	}
	if r := h.ok(h.gql(client, deviceLogin, creds)); r.str("login.device.id") == "" {
		t.Fatalf("a tracking application must answer with a device: %s", r.Raw)
	}
}
