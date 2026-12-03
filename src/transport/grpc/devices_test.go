package grpcapi_test

import (
	"strings"
	"testing"

	"google.golang.org/grpc/codes"

	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

func TestDevices(t *testing.T) {
	h := newHarness(t, nil)
	tid, c := h.tenant("acme")
	uid, tok := h.user(c, "ada@example.com")
	me := h.bearer(tok.GetAccessToken())
	devices := chabipb.NewDeviceServiceClient(h.conn)
	login := func(device string) *chabipb.LoginResponse {
		t.Helper()
		return must(h.auth.Login(h.basic(c), &chabipb.LoginRequest{Email: "ada@example.com", Password: password, DeviceToken: device}))(t)
	}

	first := login("")
	laptop := first.GetDevice()
	if laptop.GetId() == "" || !strings.HasPrefix(laptop.GetToken(), "chd_") {
		t.Fatalf("a new device must come with its token: %v", first)
	}
	again := login(laptop.GetToken())
	if again.GetDevice().GetId() != laptop.GetId() || again.GetDevice().GetToken() != "" {
		t.Fatal("a known device must be reused, and its token never shown again")
	}
	list := must(h.account.ListMyDevices(me, &chabipb.ListMyDevicesRequest{}))(t)
	if list.GetTotal() != 2 || strings.Contains(list.String(), laptop.GetToken()) {
		t.Fatalf("want 2 devices and no token: %v", list)
	}
	sessions := must(h.account.ListMySessions(me, &chabipb.ListMySessionsRequest{}))(t)
	if strings.Count(sessions.String(), laptop.GetId()) != 2 {
		t.Fatalf("both laptop sessions must name the device: %v", sessions)
	}

	renamed := must(h.account.RenameMyDevice(me, &chabipb.RenameMyDeviceRequest{DeviceId: laptop.GetId(), Name: " Work laptop "}))(t)
	if renamed.GetDevice().GetName() != "Work laptop" {
		t.Fatalf("rename: %v", renamed)
	}
	_, err := h.account.RenameMyDevice(me, &chabipb.RenameMyDeviceRequest{DeviceId: laptop.GetId(), Name: ""})
	expect(t, err, codes.InvalidArgument, "validation_failed")

	// Bob can neither rename nor remove Ada's device, nor list it as an administrator.
	_, bobTok := h.user(c, "bob@example.com")
	bob := h.bearer(bobTok.GetAccessToken())
	_, err = h.account.RenameMyDevice(bob, &chabipb.RenameMyDeviceRequest{DeviceId: laptop.GetId(), Name: "mine"})
	expect(t, err, codes.NotFound, "not_found")
	_, err = h.account.RemoveMyDevice(bob, &chabipb.RemoveMyDeviceRequest{DeviceId: laptop.GetId()})
	expect(t, err, codes.NotFound, "not_found")
	_, err = devices.ListUserDevices(bob, &chabipb.ListUserDevicesRequest{TenantId: tid, UserId: uid})
	expect(t, err, codes.PermissionDenied, "forbidden")

	// Removing the laptop signs out its sessions only.
	must(h.account.RemoveMyDevice(me, &chabipb.RemoveMyDeviceRequest{DeviceId: laptop.GetId()}))(t)
	for _, r := range []*chabipb.LoginResponse{first, again} {
		_, err = h.account.GetMe(h.bearer(r.GetTokens().GetAccessToken()), &chabipb.GetMeRequest{})
		expect(t, err, codes.Unauthenticated, "invalid_token")
	}
	must(h.account.GetMe(me, &chabipb.GetMeRequest{}))(t)

	// An administrator lists and removes a user's devices.
	left := must(devices.ListUserDevices(h.root(), &chabipb.ListUserDevicesRequest{TenantId: tid, UserId: uid}))(t)
	if left.GetTotal() != 1 {
		t.Fatalf("want 1 device left: %v", left)
	}
	must(devices.RemoveUserDevice(h.root(), &chabipb.RemoveUserDeviceRequest{TenantId: tid, UserId: uid, DeviceId: left.GetDevices()[0].GetId()}))(t)
	_, err = h.account.GetMe(me, &chabipb.GetMeRequest{})
	expect(t, err, codes.Unauthenticated, "invalid_token")
	if strings.Contains(h.logs.String(), laptop.GetToken()) {
		t.Fatal("a device token was logged")
	}
}

func TestRememberDevice(t *testing.T) {
	h := newHarness(t, withMFA)
	tid, c := h.tenant("acme")
	_, tok := h.user(c, "ada@example.com")
	me := h.bearer(tok.GetAccessToken())
	days := func(n int32) *chabipb.UpdateTenantRequest {
		return &chabipb.UpdateTenantRequest{TenantId: tid, MfaRememberDays: &n}
	}
	_, err := h.tenants.UpdateTenant(h.root(), days(31))
	expect(t, err, codes.InvalidArgument, "validation_failed")
	_, err = h.tenants.UpdateTenant(me, days(7))
	expect(t, err, codes.PermissionDenied, "forbidden")
	if r := must(h.tenants.UpdateTenant(h.root(), days(7)))(t); r.GetTenant().GetMfaRememberDays() != 7 {
		t.Fatalf("UpdateTenant: %v", r)
	}
	secret, _ := h.enrol(tok.GetAccessToken())
	login := func(device string) (*chabipb.LoginResponse, error) {
		return h.auth.Login(h.basic(c), &chabipb.LoginRequest{Email: "ada@example.com", Password: password, DeviceToken: device})
	}

	_, err = login("")
	in := must(h.auth.LoginMFA(h.basic(c), &chabipb.LoginMFARequest{MfaToken: challenge(t, err), MfaCode: totp(h, secret), RememberDevice: true}))(t)
	device := in.GetDevice()
	list := must(h.account.ListMyDevices(me, &chabipb.ListMyDevicesRequest{}))(t)
	for _, d := range list.GetDevices() {
		if (d.GetId() == device.GetId()) != (d.GetTrustedUntil() != nil) {
			t.Fatalf("only the remembered device must be trusted: %v", list)
		}
	}
	if r := must(login(device.GetToken()))(t); r.GetDevice().GetId() != device.GetId() {
		t.Fatal("a remembered device must skip the MFA step")
	}

	// Authorize takes the same fields.
	spa := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{
		TenantId: tid, Name: "SPA", Type: "public", RedirectUris: []string{redirectURI}, TrackDevices: true,
	}))(t).GetApplication().GetClientId()
	req := authorizeRequest(spa)
	req.DeviceToken = device.GetToken()
	if az := must(h.oauth.Authorize(h.ctx(), req))(t); az.GetDevice().GetId() != device.GetId() || az.GetDevice().GetToken() != "" {
		t.Fatalf("Authorize must use the remembered device: %v", az)
	}

	must(h.account.ForgetRememberedDevices(me, &chabipb.ForgetRememberedDevicesRequest{}))(t)
	_, err = login(device.GetToken())
	challenge(t, err)
}

// Known devices are off for an application until it turns on track_devices.
func TestDevicesAreOffByDefault(t *testing.T) {
	h := newHarness(t, nil)
	tid, _ := h.tenant("acme")
	app := must(h.apps.CreateApplication(h.root(), &chabipb.CreateApplicationRequest{TenantId: tid, Name: "plain"}))(t)
	if app.GetApplication().GetTrackDevices() {
		t.Fatal("tracking must be off by default")
	}
	c := client{app.GetApplication().GetClientId(), app.GetClientSecret()}
	must(h.auth.Register(h.basic(c), &chabipb.RegisterRequest{Email: "ada@example.com", Password: password}))(t)
	login := &chabipb.LoginRequest{Email: "ada@example.com", Password: password, DeviceToken: "chd_x"}
	if r := must(h.auth.Login(h.basic(c), login))(t); r.GetDevice() != nil {
		t.Fatalf("a non-tracking application must not answer with a device: %v", r)
	}
	on := true
	up := must(h.apps.UpdateApplication(h.root(), &chabipb.UpdateApplicationRequest{TenantId: tid, Id: app.GetApplication().GetId(), TrackDevices: &on}))(t)
	if !up.GetApplication().GetTrackDevices() {
		t.Fatal("tracking was not turned on")
	}
	if r := must(h.auth.Login(h.basic(c), login))(t); r.GetDevice().GetId() == "" {
		t.Fatal("a tracking application must answer with a device")
	}
}
