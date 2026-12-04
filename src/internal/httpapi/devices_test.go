package httpapi_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/security"
)

const devicesPath = "/api/v1/users/me/devices"

type grant struct {
	ID    string `json:"id"`
	Token string `json:"token"`
}

// deviceOf reads the device a sign-in answered with.
func deviceOf(t *testing.T, r response) grant {
	t.Helper()
	var out struct {
		Device *grant `json:"device"`
	}
	if err := json.Unmarshal(r.Body.Data, &out); err != nil || out.Device == nil || out.Device.ID == "" {
		t.Fatalf("a sign-in must name its device: %s", r.Raw)
	}
	return *out.Device
}

type deviceRow struct {
	ID           string  `json:"id"`
	UserID       string  `json:"user_id"`
	Name         string  `json:"name"`
	TrustedUntil *string `json:"trusted_until"`
}

func deviceList(t *testing.T, r response) []deviceRow {
	t.Helper()
	var out []deviceRow
	if err := json.Unmarshal(r.Body.Data, &out); err != nil {
		t.Fatalf("not a device list: %s", r.Raw)
	}
	return out
}

// noDeviceSecrets fails if a response shows a device token, its hash or the
// trust stamp.
func noDeviceSecrets(t *testing.T, r response, tokens ...string) {
	t.Helper()
	for _, field := range []string{`"token"`, "token_hash", "trust_stamp", "TokenHash", "TrustStamp"} {
		if strings.Contains(r.Raw, field) {
			t.Fatalf("a device list shows %s: %s", field, r.Raw)
		}
	}
	for _, tok := range tokens {
		if strings.Contains(r.Raw, tok) || strings.Contains(r.Raw, security.HashToken(tok)) {
			t.Fatalf("a device list shows a device token or its hash: %s", r.Raw)
		}
	}
}

func (h *mfaHarness) loginOn(token string) response {
	return h.do("POST", "/api/v1/auth/login", h.client, M{"email": "ada@example.com", "password": password, "device_token": token})
}

func TestDevicesOverHTTP(t *testing.T) {
	h := newMFAHarness(t, nil)
	first := h.expect(h.login(), 200, "")
	laptop := deviceOf(t, first)
	if laptop.Token == "" || !strings.HasPrefix(laptop.Token, "chd_") {
		t.Fatalf("a new device must come with its token: %s", first.Raw)
	}
	h.seen = append(h.seen, laptop.Token)
	again := h.expect(h.loginOn(laptop.Token), 200, "")
	if d := deviceOf(t, again); d.ID != laptop.ID || d.Token != "" {
		t.Fatalf("a known device must be reused, and its token never shown again: %s", again.Raw)
	}
	// An unknown token is no token: a new device, not an error.
	phone := deviceOf(t, h.expect(h.loginOn("chd_not-a-device"), 200, ""))
	if phone.ID == laptop.ID || phone.Token == "" {
		t.Fatal("an unknown device token must make a new device")
	}
	h.seen = append(h.seen, phone.Token)

	list := h.expect(h.do("GET", devicesPath, h.access, nil), 200, "")
	noDeviceSecrets(t, list, laptop.Token, phone.Token)
	if list.Body.Meta.Pagination.Total != 3 { // the harness's own sign-in, the laptop and the phone
		t.Fatalf("want 3 devices: %s", list.Raw)
	}
	sessions := h.expect(h.do("GET", "/api/v1/users/me/sessions", h.access, nil), 200, "")
	if strings.Count(sessions.Raw, `"device_id":"`+laptop.ID+`"`) != 2 {
		t.Fatalf("both laptop sessions must name the device: %s", sessions.Raw)
	}

	// Renaming.
	renamed := h.expect(h.do("PATCH", devicesPath+"/"+laptop.ID, h.access, M{"name": "  Work laptop "}), 200, "")
	if renamed.get(t, "name") != "Work laptop" {
		t.Fatalf("the name must be trimmed: %s", renamed.Raw)
	}
	noDeviceSecrets(t, renamed, laptop.Token)
	h.expect(h.do("PATCH", devicesPath+"/"+laptop.ID, h.access, M{"name": " "}), 400, "validation_failed")
	h.expect(h.do("PATCH", devicesPath+"/"+laptop.ID, h.access, M{"name": strings.Repeat("x", 65)}), 400, "validation_failed")
	h.expect(h.do("PATCH", devicesPath+"/unknown", h.access, M{"name": "x"}), 404, "not_found")

	// Another user can neither see, rename nor remove Ada's devices.
	h.expect(h.do("POST", "/api/v1/auth/register", h.client, M{"email": "bob@example.com", "password": password}), 201, "")
	bob := h.expect(h.do("POST", "/api/v1/auth/login", h.client, M{"email": "bob@example.com", "password": password, "device_token": laptop.Token}), 200, "")
	if d := deviceOf(t, bob); d.ID == laptop.ID || d.Token == "" {
		t.Fatal("another user's device token must make a new device")
	}
	bobAccess := bob.get(t, "access_token")
	if r := h.expect(h.do("GET", devicesPath, bobAccess, nil), 200, ""); strings.Contains(r.Raw, laptop.ID) {
		t.Fatal("Bob sees Ada's device")
	}
	h.expect(h.do("PATCH", devicesPath+"/"+laptop.ID, bobAccess, M{"name": "mine"}), 404, "not_found")
	h.expect(h.do("DELETE", devicesPath+"/"+laptop.ID, bobAccess, nil), 404, "not_found")

	// Removing the laptop signs out both of its sessions, and nothing else.
	h.expect(h.do("DELETE", devicesPath+"/"+laptop.ID, h.access, nil), 204, "")
	for _, r := range []response{first, again} {
		h.expect(h.do("GET", "/api/v1/users/me", r.get(t, "access_token"), nil), 401, "invalid_token")
		h.expect(h.do("POST", "/api/v1/auth/refresh", h.client, M{"refresh_token": r.get(t, "refresh_token")}), 401, "invalid_refresh_token")
	}
	h.expect(h.do("GET", "/api/v1/users/me", h.access, nil), 200, "")
	h.expect(h.do("DELETE", devicesPath+"/"+laptop.ID, h.access, nil), 404, "not_found")
	if d := deviceOf(t, h.expect(h.loginOn(laptop.Token), 200, "")); d.ID == laptop.ID {
		t.Fatal("a removed device's token must not bring it back")
	}

	logs := h.logs.String()
	for _, s := range []string{laptop.Token, phone.Token} {
		if strings.Contains(logs, s) {
			t.Fatal("a device token was logged")
		}
	}
}

func TestAdminDevicesOverHTTP(t *testing.T) {
	h := newMFAHarness(t, nil)
	base := "/api/v1/tenants/" + h.tenantID + "/users/" + h.userID + "/devices"
	phone := h.expect(h.login(), 200, "")
	phoneDevice := deviceOf(t, phone)

	list := h.expect(h.do("GET", base, adminKey, nil), 200, "")
	noDeviceSecrets(t, list, phoneDevice.Token)
	if list.Body.Meta.Pagination.Total != 2 {
		t.Fatalf("want 2 devices: %s", list.Raw)
	}
	// Ada is not an administrator.
	h.expect(h.do("GET", base, h.access, nil), 403, "forbidden")
	h.expect(h.do("DELETE", base+"/"+phoneDevice.ID, h.access, nil), 403, "forbidden")
	// A user of another tenant, through this tenant's path, is not found.
	other, _ := h.tenant("other")
	h.expect(h.do("GET", "/api/v1/tenants/"+other+"/users/"+h.userID+"/devices", adminKey, nil), 404, "not_found")
	h.expect(h.do("DELETE", "/api/v1/tenants/"+other+"/users/"+h.userID+"/devices/"+phoneDevice.ID, adminKey, nil), 404, "not_found")
	h.expect(h.do("DELETE", base+"/unknown", adminKey, nil), 404, "not_found")

	h.expect(h.do("DELETE", base+"/"+phoneDevice.ID, adminKey, nil), 204, "")
	h.expect(h.do("GET", "/api/v1/users/me", phone.get(t, "access_token"), nil), 401, "invalid_token")
	h.expect(h.do("GET", "/api/v1/users/me", h.access, nil), 200, "")
	if r := h.expect(h.do("GET", base, adminKey, nil), 200, ""); r.Body.Meta.Pagination.Total != 1 {
		t.Fatalf("want 1 device left: %s", r.Raw)
	}
}

func TestRememberDeviceOverHTTP(t *testing.T) {
	h := newMFAHarness(t, nil)
	tenant := "/api/v1/tenants/" + h.tenantID
	h.expect(h.do("POST", "/api/v1/tenants", adminKey, M{"slug": "new", "name": "New", "mfa_remember_days": 7}), 400, "validation_failed")
	h.expect(h.do("PATCH", tenant, adminKey, M{"mfa_remember_days": 31}), 400, "validation_failed")
	h.expect(h.do("PATCH", tenant, adminKey, M{"mfa_remember_days": -1}), 400, "validation_failed")
	h.expect(h.do("PATCH", tenant, h.access, M{"mfa_remember_days": 7}), 403, "forbidden")
	if r := h.expect(h.do("GET", tenant, adminKey, nil), 200, ""); !strings.Contains(r.Raw, `"mfa_remember_days":0`) {
		t.Fatalf("remembering must start turned off: %s", r.Raw)
	}
	if r := h.expect(h.do("PATCH", tenant, adminKey, M{"mfa_remember_days": 7}), 200, ""); !strings.Contains(r.Raw, `"mfa_remember_days":7`) {
		t.Fatalf("the tenant must show its setting: %s", r.Raw)
	}
	h.enrol()

	// The MFA step with remember_device trusts the device it made.
	token := h.challenge(h.login())
	in := h.expect(h.do("POST", "/api/v1/auth/login/mfa", h.client, M{"mfa_token": token, "mfa_code": h.code(), "remember_device": true}), 200, "")
	device := deviceOf(t, in)
	h.seen = append(h.seen, device.Token)
	list := h.expect(h.do("GET", devicesPath, h.access, nil), 200, "")
	noDeviceSecrets(t, list, device.Token)
	for _, d := range deviceList(t, list) {
		if (d.ID == device.ID) != (d.TrustedUntil != nil) {
			t.Fatalf("only the remembered device must be trusted: %s", list.Raw)
		}
	}

	// Its token now signs in with the password alone; no token still needs the code.
	skipped := h.expect(h.loginOn(device.Token), 200, "")
	if d := deviceOf(t, skipped); d.ID != device.ID {
		t.Fatal("the skip must stay on the remembered device")
	}
	h.challenge(h.login())
	h.expect(h.do("POST", "/api/v1/auth/login", h.client, M{"email": "ada@example.com", "password": "wrong password", "device_token": device.Token}), 401, "invalid_credentials")

	// Forgetting remembered devices brings the MFA step back, and keeps the session.
	h.expect(h.do("POST", devicesPath+"/forget-remembered", h.access, nil), 204, "")
	h.challenge(h.loginOn(device.Token))
	h.expect(h.do("GET", "/api/v1/users/me", skipped.get(t, "access_token"), nil), 200, "")
	for _, d := range deviceList(t, h.expect(h.do("GET", devicesPath, h.access, nil), 200, "")) {
		if d.TrustedUntil != nil {
			t.Fatal("a forgotten device is still trusted")
		}
	}

	// The authorization endpoint takes the same fields, and its code's session is on the device.
	h.env.Clock.Advance(60e9)
	az := h.authorize(authBody(h.spa, "ada@example.com", password))
	mfaToken := h.challenge(az)
	body := authBody(h.spa, "", "")
	delete(body, "email")
	delete(body, "password")
	body["mfa_token"], body["mfa_code"], body["device_token"], body["remember_device"] = mfaToken, h.code(), device.Token, true
	code := h.expect(h.authorize(body, "Origin", "https://app.example.com"), 200, "")
	if d := deviceOf(t, code); d.ID != device.ID || d.Token != "" {
		t.Fatalf("authorize must use the known device: %s", code.Raw)
	}
	again := authBody(h.spa, "ada@example.com", password)
	again["device_token"] = device.Token
	if d := deviceOf(t, h.expect(h.authorize(again, "Origin", "https://app.example.com"), 200, "")); d.ID != device.ID {
		t.Fatal("a remembered device must skip the MFA step at authorize")
	}
	status, tokens := h.token(exchange(h.spa, code.get(t, "code")), "")
	if status != 200 {
		t.Fatalf("token exchange: %d %v", status, tokens)
	}
	if _, ok := tokens["device"]; ok {
		t.Fatal("the token endpoint must not return a device")
	}
	sessions := h.expect(h.do("GET", "/api/v1/users/me/sessions", tokens["access_token"].(string), nil), 200, "")
	if !strings.Contains(sessions.Raw, `"device_id":"`+device.ID+`"`) {
		t.Fatalf("the code's session must be on the device: %s", sessions.Raw)
	}

	if strings.Contains(h.logs.String(), device.Token) {
		t.Fatal("a device token was logged")
	}
}

// Known devices are off for an application until it turns on track_devices.
func TestDevicesAreOffByDefaultOverHTTP(t *testing.T) {
	h := newHarness(t, nil)
	tid, _ := h.tenant("acme")
	app := h.expect(h.do("POST", "/api/v1/tenants/"+tid+"/applications", adminKey, M{"name": "plain"}), 201, "")
	if !strings.Contains(app.Raw, `"track_devices":false`) {
		t.Fatalf("tracking must be off by default and shown: %s", app.Raw)
	}
	client := app.get(t, "client_id") + ":" + app.get(t, "client_secret")
	h.expect(h.do("POST", "/api/v1/auth/register", client, M{"email": "ada@example.com", "password": password}), 201, "")
	in := h.expect(h.do("POST", "/api/v1/auth/login", client, M{"email": "ada@example.com", "password": password, "device_token": "chd_x"}), 200, "")
	if strings.Contains(in.Raw, `"device"`) {
		t.Fatalf("a non-tracking application must not answer with a device: %s", in.Raw)
	}
	on := h.expect(h.do("PATCH", "/api/v1/tenants/"+tid+"/applications/"+app.get(t, "id"), adminKey, M{"track_devices": true}), 200, "")
	if !strings.Contains(on.Raw, `"track_devices":true`) {
		t.Fatalf("tracking was not turned on: %s", on.Raw)
	}
	in = h.expect(h.do("POST", "/api/v1/auth/login", client, M{"email": "ada@example.com", "password": password}), 200, "")
	deviceOf(t, in)
}
