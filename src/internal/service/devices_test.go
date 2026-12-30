package service_test

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
)

func withDevice(token string) service.Meta {
	m := meta
	m.DeviceToken = token
	return m
}

func (w *world) device(tenantID, userID, id string) *domain.Device {
	w.t.Helper()
	d, err := w.Store.GetDevice(ctx, tenantID, userID, id)
	must(w.t, err)
	return d
}

func (w *world) devices(u *domain.User) []*domain.Device {
	w.t.Helper()
	list, _, err := w.Store.ListDevices(ctx, u.TenantID, u.ID, store.Page{})
	must(w.t, err)
	return list
}

func (w *world) session(id string) *domain.Session {
	w.t.Helper()
	s, err := w.Store.GetSession(ctx, id)
	must(w.t, err)
	return s
}

func (w *world) newDeviceMails(to string) int {
	n := 0
	for _, m := range w.Mail.Messages {
		if m.To == to && m.Subject == service.NewDeviceSubject {
			n++
		}
	}
	return n
}

func TestSignInCreatesAndReusesADevice(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	m := meta
	m.UserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15"
	tok, _, err := w.Svc.Login(ctx, w.app, u.Email, password, m)
	must(t, err)
	if tok.Device == nil || tok.Device.ID == "" || !strings.HasPrefix(tok.Device.Token, "chd_") {
		t.Fatalf("a new device must be returned with its token: %+v", tok.Device)
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(tok.Device.Token, "chd_"))
	if err != nil || len(raw) != 32 {
		t.Fatalf("the token must carry 32 random bytes in base64url: %d, %v", len(raw), err)
	}
	d := w.device(w.tenant.ID, u.ID, tok.Device.ID)
	if d.TokenHash != security.HashToken(tok.Device.Token) || d.Name != "Safari on macOS" || d.LastIP != meta.IP ||
		d.UserAgent != m.UserAgent || d.TrustedUntil != nil {
		t.Fatalf("unexpected device %+v", d)
	}
	if s := w.session(tok.SessionID); s.DeviceID != d.ID {
		t.Fatalf("the session is on device %q, want %q", s.DeviceID, d.ID)
	}
	// The first device is not news to anyone.
	if w.newDeviceMails(u.Email) != 0 || w.events("user.device.new") != 1 {
		t.Fatal("the first device must be audited but not emailed")
	}

	w.Clock.Advance(time.Hour)
	m2 := withDevice(tok.Device.Token)
	m2.IP = "198.51.100.7"
	again, _, err := w.Svc.Login(ctx, w.app, u.Email, password, m2)
	must(t, err)
	if again.Device == nil || again.Device.ID != d.ID || again.Device.Token != "" {
		t.Fatalf("a known device is returned without its token: %+v", again.Device)
	}
	if s := w.session(again.SessionID); s.DeviceID != d.ID {
		t.Fatal("the second session is not on the same device")
	}
	got := w.device(w.tenant.ID, u.ID, d.ID)
	if !got.LastSeenAt.Equal(w.Clock.Now()) || got.LastIP != "198.51.100.7" || len(w.devices(u)) != 1 {
		t.Fatalf("the device was not reused and touched: %+v", got)
	}
}

func TestDeviceNames(t *testing.T) {
	for ua, want := range map[string]string{
		"": "Unknown device",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36":                             "Chrome on Windows",
		"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36 Edg/120.0":                   "Edge on Windows",
		"Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0":                                                                  "Firefox on Linux",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Mobile/15E148 Safari/604.1": "Safari on iPhone",
		"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Mobile Safari/537.36":                       "Chrome on Android",
		"okhttp/4.12.0":      "Unknown device",
		"Dart/3.2 (dart:io)": "Unknown device",
		"MyApp/1.0 (iPad; iOS 17.0) CFNetwork/1474 Darwin/23.0.0": "iPad",
		"<script>alert(1)</script> Firefox/1 Windows":             "Firefox on Windows",
	} {
		if got := service.DeviceName(ua); got != want {
			t.Errorf("DeviceName(%q) = %q, want %q", ua, got, want)
		}
	}
}

// A device token that is not the user's is treated as no token: a new device
// is made, silently, and the other device is left alone.
func TestForeignDeviceTokensAreIgnored(t *testing.T) {
	w := newWorld(t, nil)
	ada, bob := w.register("ada@example.com"), w.register("bob@example.com")
	bobs := w.login(bob.Email).Device
	otherTenant, otherApp, _ := w.newTenant("beta")
	eve, err := w.Svc.Register(ctx, otherApp, service.RegisterInput{Email: "eve@example.com", Password: password}, meta)
	must(t, err)
	eveTok, _, err := w.Svc.Login(ctx, otherApp, eve.Email, password, meta)
	must(t, err)
	w.Clock.Advance(time.Minute)
	before := w.device(w.tenant.ID, bob.ID, bobs.ID)

	for name, token := range map[string]string{
		"another user's": bobs.Token, "another tenant's": eveTok.Device.Token, "unknown": security.NewToken("chd_"),
		"too long": "chd_" + strings.Repeat("a", 600),
	} {
		tok, _, err := w.Svc.Login(ctx, w.app, ada.Email, password, withDevice(token))
		if err != nil {
			t.Fatalf("%s token: %v", name, err)
		}
		if tok.Device == nil || tok.Device.ID == bobs.ID || tok.Device.ID == eveTok.Device.ID || tok.Device.Token == "" {
			t.Fatalf("%s token: got device %+v, want a new one", name, tok.Device)
		}
		if s := w.session(tok.SessionID); s.DeviceID != tok.Device.ID {
			t.Fatalf("%s token: the session is on device %q", name, s.DeviceID)
		}
	}
	if after := w.device(w.tenant.ID, bob.ID, bobs.ID); !after.LastSeenAt.Equal(before.LastSeenAt) || after.LastIP != before.LastIP {
		t.Fatal("another user's sign-in touched the device")
	}
	if n := len(w.devices(ada)); n != 4 {
		t.Fatalf("ada has %d devices, want 4", n)
	}
	// Each layer refuses them on its own, not only the store's checks.
	adaUser, _ := w.Store.GetUser(ctx, w.tenant.ID, ada.ID)
	for _, token := range []string{bobs.Token, eveTok.Device.Token} {
		if d, err := service.KnownDevice(w.Svc, ctx, adaUser, token); err != nil || d != nil {
			t.Fatalf("another user's token names device %v, %v", d, err)
		}
	}
	bobUser, _ := w.Store.GetUser(ctx, w.tenant.ID, bob.ID)
	if d, err := service.KnownDevice(w.Svc, ctx, bobUser, bobs.Token); err != nil || d == nil || d.ID != bobs.ID {
		t.Fatalf("the owner's token names %v, %v", d, err)
	}
	_ = otherTenant
}

func TestNewDeviceEmail(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	first := w.login(u.Email).Device
	w.login(u.Email) // no token: a second device
	if w.newDeviceMails(u.Email) != 1 {
		t.Fatal("a sign-in from a new device must email the user")
	}
	msg, _ := w.Mail.Last(u.Email)
	list := w.devices(u)
	second := list[0]
	if second.ID == first.ID {
		second = list[1]
	}
	if !strings.Contains(msg.Body, second.Name) || !strings.Contains(msg.Body, meta.IP) {
		t.Fatalf("the email does not say which device: %q", msg.Body)
	}
	for _, d := range list {
		if strings.Contains(msg.Body, d.TokenHash) {
			t.Fatal("the email contains a token hash")
		}
	}
	if strings.Contains(msg.Body, first.Token) || strings.Contains(msg.Body, "chd_") {
		t.Fatal("the email contains a device token")
	}
	events, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{Type: "user.device.new"}, store.Page{})
	must(t, err)
	notified := map[string]string{}
	for _, e := range events {
		notified[e.Metadata["device_id"]] = e.Metadata["notified"]
	}
	if len(events) != 2 || notified[first.ID] != "false" || notified[second.ID] != "true" {
		t.Fatalf("unexpected audit events: %v", notified)
	}
	// A known device sends nothing.
	w.Svc.Login(ctx, w.app, u.Email, password, withDevice(first.Token))
	if w.newDeviceMails(u.Email) != 1 {
		t.Fatal("a known device was reported as new")
	}
}

func TestRefreshKeepsTheDevice(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	tok := w.login(u.Email)
	w.Clock.Advance(time.Hour)
	m := meta
	m.IP = "198.51.100.8"
	again, err := w.Svc.Refresh(ctx, w.app, tok.RefreshToken, m)
	must(t, err)
	if again.Device != nil || w.session(tok.SessionID).DeviceID != tok.Device.ID {
		t.Fatal("refresh must keep the session's device and return none")
	}
	d := w.device(w.tenant.ID, u.ID, tok.Device.ID)
	if !d.LastSeenAt.Equal(w.Clock.Now()) || d.LastIP != "198.51.100.8" {
		t.Fatalf("refresh did not touch the device: %+v", d)
	}
}

func TestRemovingADeviceSignsOutItsSessions(t *testing.T) {
	w := newWorld(t, nil)
	u, other := w.register("ada@example.com"), w.register("bob@example.com")
	t1 := w.login(u.Email)
	t2, _, err := w.Svc.Login(ctx, w.app, u.Email, password, withDevice(t1.Device.Token))
	must(t, err)
	elsewhere := w.login(u.Email)
	p := w.principal(elsewhere)

	// Nobody else's device can be removed.
	theirs := w.login(other.Email)
	wantErr(t, w.Svc.RemoveDevice(ctx, p.TenantID, p.UserID, theirs.Device.ID, meta), domain.ErrNotFound)
	otherTenant, _, _ := w.newTenant("beta")
	wantErr(t, w.Svc.RemoveDevice(ctx, otherTenant.ID, u.ID, t1.Device.ID, meta), domain.ErrNotFound)
	_, _, err = w.Svc.ListDevices(ctx, otherTenant.ID, u.ID, service.PageRequest{})
	wantErr(t, err, domain.ErrNotFound)

	must(t, w.Svc.RemoveDevice(ctx, p.TenantID, p.UserID, t1.Device.ID, meta))
	for _, tok := range []*service.Tokens{t1, t2} {
		_, err := w.Svc.Authenticate(ctx, tok.AccessToken)
		wantErr(t, err, domain.ErrInvalidToken)
		_, err = w.Svc.Refresh(ctx, w.app, tok.RefreshToken, meta)
		wantErr(t, err, domain.ErrInvalidRefreshToken)
	}
	w.principal(elsewhere)
	w.principal(theirs)
	list, total, err := w.Svc.ListDevices(ctx, u.TenantID, u.ID, service.PageRequest{Limit: 10})
	must(t, err)
	if total.Total != 1 || list[0].ID != elsewhere.Device.ID {
		t.Fatalf("devices after removal: %v", list)
	}
	if w.events("user.device.removed") != 1 {
		t.Fatal("the removal was not audited")
	}
	// The token of a removed device is unknown: the next sign-in is a new device.
	again, _, err := w.Svc.Login(ctx, w.app, u.Email, password, withDevice(t1.Device.Token))
	must(t, err)
	if again.Device.ID == t1.Device.ID || again.Device.Token == "" {
		t.Fatal("a removed device came back")
	}
}

func TestRenameDevice(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	tok := w.login(u.Email)
	p := w.principal(tok)
	for _, bad := range []string{"", "   ", strings.Repeat("x", domain.MaxDeviceNameLength+1), "a\x00b", "line\nbreak", "del\x7f"} {
		_, err := w.Svc.RenameDevice(ctx, p, tok.Device.ID, bad, meta)
		wantField(t, err, "name")
	}
	d, err := w.Svc.RenameDevice(ctx, p, tok.Device.ID, "  Work laptop ✓ ", meta)
	must(t, err)
	if d.Name != "Work laptop ✓" {
		t.Fatalf("name = %q", d.Name)
	}
	if _, err := w.Svc.RenameDevice(ctx, p, tok.Device.ID, strings.Repeat("é", domain.MaxDeviceNameLength), meta); err != nil {
		t.Fatalf("a name of %d characters was refused: %v", domain.MaxDeviceNameLength, err)
	}
	other := w.register("bob@example.com")
	theirs := w.login(other.Email)
	_, err = w.Svc.RenameDevice(ctx, p, theirs.Device.ID, "mine", meta)
	wantErr(t, err, domain.ErrNotFound)
}

// The cap removes the least recently seen device with no active session, or,
// if every device has one, the least recently seen device.
func TestDeviceCap(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	var toks []*service.Tokens
	for range service.MaxDevicesPerUser {
		toks = append(toks, w.login(u.Email))
		w.Clock.Advance(time.Second)
	}
	must(t, w.Svc.Logout(ctx, w.app, toks[10].RefreshToken, meta))
	w.login(u.Email)
	if n := len(w.devices(u)); n != service.MaxDevicesPerUser {
		t.Fatalf("%d devices, want %d", n, service.MaxDevicesPerUser)
	}
	if _, err := w.Store.GetDevice(ctx, u.TenantID, u.ID, toks[10].Device.ID); err == nil {
		t.Fatal("the device without a session was kept")
	}
	if _, err := w.Store.GetDevice(ctx, u.TenantID, u.ID, toks[0].Device.ID); err != nil {
		t.Fatal("an older device with an active session was removed first")
	}
	w.login(u.Email)
	if _, err := w.Store.GetDevice(ctx, u.TenantID, u.ID, toks[0].Device.ID); err == nil {
		t.Fatal("the least recently seen device was kept")
	}
	_, err := w.Svc.Authenticate(ctx, toks[0].AccessToken)
	wantErr(t, err, domain.ErrInvalidToken)
	if n := len(w.devices(u)); n != service.MaxDevicesPerUser || w.events("user.device.evicted") != 2 {
		t.Fatalf("%d devices, %d evictions", n, w.events("user.device.evicted"))
	}
}

func TestTenantRememberDaysIsValidated(t *testing.T) {
	w := newWorld(t, nil)
	for _, bad := range []int{-1, service.MaxMFARememberDays + 1} {
		_, err := w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{MFARememberDays: ptr(bad)}, meta)
		wantField(t, err, "mfa_remember_days")
	}
	tn, err := w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{MFARememberDays: ptr(30)}, meta)
	must(t, err)
	if tn.MFARememberDays != 30 || tn.Name != "acme" {
		t.Fatalf("tenant = %+v", tn)
	}
	// It is set by updating a tenant, never on creation.
	_, err = w.Svc.CreateTenant(ctx, service.TenantInput{Slug: ptr("beta"), Name: ptr("beta"), MFARememberDays: ptr(7)}, meta)
	wantField(t, err, "mfa_remember_days")
	if _, n, err := w.Store.ListTenants(ctx, store.Page{}); err != nil || n != 1 {
		t.Fatalf("%d tenants (%v), the refused one must not be stored", n, err)
	}
}

// ---- remembering a device ----

// rememberWorld is an mfaWorld whose tenant remembers devices for a week.
func newRememberWorld(t *testing.T) *mfaWorld {
	t.Helper()
	w := newMFAWorld(t)
	_, err := w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{MFARememberDays: ptr(7)}, meta)
	must(t, err)
	return w
}

// remember signs in with both steps and asks to remember the device.
func (w *mfaWorld) remember(token string) *service.Tokens {
	w.t.Helper()
	m := withDevice(token)
	tok, u, err := w.Svc.Login(ctx, w.app, w.user.Email, password, m)
	mfaToken := challengeFrom(w.t, tok == nil && u == nil, err)
	w.Clock.Advance(time.Minute)
	m.RememberDevice = true
	tok, _, err = w.Svc.LoginMFA(ctx, w.app, mfaToken, w.code(), m)
	must(w.t, err)
	return tok
}

// skips reports whether a password sign-in with the device token skips MFA.
func (w *mfaWorld) skips(token string) bool {
	w.t.Helper()
	tok, _, err := w.Svc.Login(ctx, w.app, w.user.Email, password, withDevice(token))
	if err == nil {
		if tok.Device == nil || tok.Device.Token != "" || w.session(tok.SessionID).DeviceID != tok.Device.ID {
			w.t.Fatal("a skipped MFA step must sign in on the remembered device")
		}
		return true
	}
	wantErr(w.t, err, domain.ErrMFARequired)
	return false
}

func TestRememberedDeviceSkipsMFA(t *testing.T) {
	w := newRememberWorld(t)
	tok := w.remember("")
	token := tok.Device.Token
	d := w.device(w.tenant.ID, w.user.ID, tok.Device.ID)
	if d.TrustedUntil == nil || !d.TrustedUntil.Equal(w.Clock.Now().Add(7*24*time.Hour)) || w.events("user.device.remembered") != 1 {
		t.Fatalf("trusted until %v, want a week from now", d.TrustedUntil)
	}
	if !w.skips(token) || w.events("user.mfa.skipped") != 1 {
		t.Fatal("a remembered device must skip MFA, audited")
	}
	// Other devices still need a code, and the password is always needed.
	if w.skips("") || w.skips(security.NewToken("chd_")) {
		t.Fatal("only the remembered device skips MFA")
	}
	_, _, err := w.Svc.Login(ctx, w.app, w.user.Email, "wrong password!", withDevice(token))
	wantErr(t, err, domain.ErrInvalidCredentials)

	// A sign-in that skipped the step does not extend the trust.
	until := *w.device(w.tenant.ID, w.user.ID, d.ID).TrustedUntil
	w.Clock.Advance(24 * time.Hour)
	m := withDevice(token)
	m.RememberDevice = true
	_, _, err = w.Svc.Login(ctx, w.app, w.user.Email, password, m)
	must(t, err)
	if got := w.device(w.tenant.ID, w.user.ID, d.ID).TrustedUntil; !got.Equal(until) {
		t.Fatalf("trust moved to %v", got)
	}

	// It runs out.
	w.Clock.Advance(6 * 24 * time.Hour)
	if w.skips(token) {
		t.Fatal("trust outlived mfa_remember_days")
	}
}

func TestRememberingNeedsTheTenantAndTheMFAStep(t *testing.T) {
	w := newMFAWorld(t) // the tenant does not remember devices
	tok := w.remember("")
	if d := w.device(w.tenant.ID, w.user.ID, tok.Device.ID); d.TrustedUntil != nil {
		t.Fatal("a tenant with mfa_remember_days 0 remembered a device")
	}
	if w.skips(tok.Device.Token) {
		t.Fatal("MFA was skipped")
	}

	// A password-only sign-in cannot remember a device.
	_, err := w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{MFARememberDays: ptr(7)}, meta)
	must(t, err)
	plain := w.register("bob@example.com")
	m := meta
	m.RememberDevice = true
	ptok, _, err := w.Svc.Login(ctx, w.app, plain.Email, password, m)
	must(t, err)
	if d := w.device(w.tenant.ID, plain.ID, ptok.Device.ID); d.TrustedUntil != nil {
		t.Fatal("a sign-in without the MFA step remembered the device")
	}

	// Turning the option off stops every skip at once.
	token := tok.Device.Token
	w.remember(token)
	if !w.skips(token) {
		t.Fatal("the device was not remembered")
	}
	_, err = w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{MFARememberDays: ptr(0)}, meta)
	must(t, err)
	if w.skips(token) {
		t.Fatal("trust was honoured after the tenant turned remembering off")
	}
}

func TestRememberedDeviceInTheCodeFlow(t *testing.T) {
	w := newRememberWorld(t)
	app, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("spa"), Type: ptr(domain.AppPublic),
		RedirectURIs: &[]string{"https://app.example.com/cb"}, TrackDevices: ptr(true)}, meta)
	must(t, err)
	verifier := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	req := service.AuthorizeRequest{ClientID: app.ClientID, RedirectURI: "https://app.example.com/cb",
		CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), CodeChallengeMethod: "S256"}

	_, err = w.Svc.AuthorizeWithPassword(ctx, req, w.user.Email, password, "", meta)
	mfaToken := challengeFrom(t, true, err)
	m := meta
	m.RememberDevice = true
	res, err := w.Svc.AuthorizeWithMFA(ctx, req, mfaToken, w.code(), "", m)
	must(t, err)
	if res.Device == nil || res.Device.Token == "" {
		t.Fatal("the authorization must return the new device")
	}
	tok, _, err := w.Svc.ExchangeCode(ctx, app.Application, res.Code, req.RedirectURI, verifier, meta)
	must(t, err)
	if tok.Device != nil || w.session(tok.SessionID).DeviceID != res.Device.ID {
		t.Fatal("the code's session must be on the device")
	}

	again, err := w.Svc.AuthorizeWithPassword(ctx, req, w.user.Email, password, "", withDevice(res.Device.Token))
	must(t, err)
	if again.Device == nil || again.Device.ID != res.Device.ID || again.Device.Token != "" {
		t.Fatalf("got device %+v, want the remembered one without its token", again.Device)
	}
}

// Each of these ends the trust of every device of the user.
func TestRememberedDevicesAreForgotten(t *testing.T) {
	for name, forget := range map[string]func(w *mfaWorld, d *service.DeviceGrant){
		"password changed": func(w *mfaWorld, _ *service.DeviceGrant) {
			must(w.t, w.Svc.ChangePassword(ctx, w.p, password, password+"!", meta))
			must(w.t, w.Svc.ChangePassword(ctx, w.p, password+"!", password, meta))
		},
		"password reset": func(w *mfaWorld, _ *service.DeviceGrant) {
			must(w.t, w.Svc.ForgotPassword(ctx, w.app, w.user.Email, meta))
			must(w.t, w.Svc.ResetPassword(ctx, w.lastToken("chp_"), password, meta))
		},
		"MFA turned off": func(w *mfaWorld, _ *service.DeviceGrant) {
			w.Clock.Advance(time.Minute)
			must(w.t, w.Svc.DisableMFA(ctx, w.p, password, w.code(), meta))
			w.p = w.principal(w.login(w.user.Email))
			w.enrol()
		},
		"MFA reset": func(w *mfaWorld, _ *service.DeviceGrant) {
			must(w.t, w.Svc.ResetUserMFA(ctx, w.tenant.ID, w.user.ID, meta))
			w.p = w.principal(w.login(w.user.Email))
			w.enrol()
		},
		"user disabled": func(w *mfaWorld, _ *service.DeviceGrant) {
			for _, status := range []string{domain.StatusDisabled, domain.StatusActive} {
				_, err := w.Svc.UpdateUser(ctx, w.tenant.ID, w.user.ID, service.UserInput{Status: ptr(status)}, meta)
				must(w.t, err)
			}
		},
		"forget all": func(w *mfaWorld, _ *service.DeviceGrant) {
			must(w.t, w.Svc.ForgetRememberedDevices(ctx, w.p, meta))
		},
		"locked": func(w *mfaWorld, _ *service.DeviceGrant) {
			for range 5 {
				w.Svc.Login(ctx, w.app, w.user.Email, "wrong password!", meta)
			}
			if u, _ := w.Store.GetUser(ctx, w.tenant.ID, w.user.ID); u.LockedUntil == nil {
				w.t.Fatal("the user is not locked")
			}
			w.Clock.Advance(time.Hour)
		},
		"MFA locked": func(w *mfaWorld, _ *service.DeviceGrant) {
			for range 5 {
				w.Svc.LoginMFA(ctx, w.app, w.challenge(), w.wrongCode(), meta)
			}
			if w.record().LockedUntil == nil {
				w.t.Fatal("MFA is not locked")
			}
			w.Clock.Advance(time.Hour)
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newRememberWorld(t)
			tok := w.remember("")
			other := w.remember("") // a second remembered device
			if !w.skips(tok.Device.Token) || !w.skips(other.Device.Token) {
				t.Fatal("the devices were not remembered")
			}
			forget(w, tok.Device)
			for _, d := range []*service.DeviceGrant{tok.Device, other.Device} {
				if got := w.device(w.tenant.ID, w.user.ID, d.ID); got.TrustedUntil != nil {
					t.Fatalf("device %s is still trusted until %v", d.ID, got.TrustedUntil)
				}
				if w.skips(d.Token) {
					t.Fatal("MFA was skipped after the trust was forgotten")
				}
			}
		})
	}
}

// The trust is bound to the password and MFA setup it was granted under, so
// it ends with them even if clearing it failed or raced.
func TestTrustIsBoundToPasswordAndMFA(t *testing.T) {
	for name, change := range map[string]func(w *mfaWorld){
		"password hash": func(w *mfaWorld) {
			u, _ := w.Store.GetUser(ctx, w.tenant.ID, w.user.ID)
			h, err := (security.PasswordHasher{Iterations: 1001}).Hash(password)
			must(w.t, err)
			u.PasswordHash = h
			must(w.t, w.Store.UpdateUser(ctx, u, time.Time{}))
		},
		"MFA record": func(w *mfaWorld) {
			rec := w.record()
			must(w.t, w.Store.DeleteMFA(ctx, rec))
			rec.ID = security.NewID()
			must(w.t, w.Store.CreateMFA(ctx, rec))
			// The secret is sealed for the old ID; set up a new one.
			fresh := w.record()
			must(w.t, w.Store.DeleteMFA(ctx, fresh))
			w.p = w.principal(w.login(w.user.Email))
			w.enrol()
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newRememberWorld(t)
			tok := w.remember("")
			change(w)
			if w.device(w.tenant.ID, w.user.ID, tok.Device.ID).TrustedUntil == nil {
				t.Fatal("this test needs the trust to be left in place")
			}
			if w.skips(tok.Device.Token) {
				t.Fatal("trust survived a change of " + name)
			}
		})
	}
}

func TestOPAQUESignInSkipsMFAOnARememberedDevice(t *testing.T) {
	ow := newOPAQUEWorld(t, withMFA)
	w := &mfaWorld{world: ow.world}
	w.user = w.register("ada@example.com")
	w.p = w.principal(w.login(w.user.Email))
	w.enrol()
	_, err := w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{MFARememberDays: ptr(7)}, meta)
	must(t, err)
	rec := ow.registerOPAQUE(w.user)

	opaqueSignIn := func(m service.Meta) (*service.Tokens, error) {
		st, err := w.Svc.OPAQUELoginStart(ctx, w.app, w.user.Email, ke1, m)
		must(t, err)
		tok, _, err := w.Svc.OPAQUELoginFinish(ctx, w.app, st.LoginID, proof(rec.Record, ke1), m)
		return tok, err
	}
	_, err = opaqueSignIn(meta)
	mfaToken := challengeFrom(t, true, err)
	m := meta
	m.RememberDevice = true
	tok, _, err := w.Svc.LoginMFA(ctx, w.app, mfaToken, w.code(), m)
	must(t, err)
	again, err := opaqueSignIn(withDevice(tok.Device.Token))
	must(t, err)
	if again.Device.ID != tok.Device.ID || w.events("user.mfa.skipped") != 1 {
		t.Fatal("an OPAQUE sign-in on a remembered device must skip MFA")
	}

	// Registering a new record is a password change.
	p := w.principal(again)
	must(t, ow.switchTo(p))
	if w.device(w.tenant.ID, w.user.ID, tok.Device.ID).TrustedUntil != nil {
		t.Fatal("switching to a new OPAQUE record kept the trust")
	}
}

func TestDeviceTokensStayOutOfTheAuditTrail(t *testing.T) {
	w := newRememberWorld(t)
	tok := w.remember("")
	w.skips(tok.Device.Token)
	p := w.principal(tok)
	_, err := w.Svc.RenameDevice(ctx, p, tok.Device.ID, "Laptop", meta)
	must(t, err)
	must(t, w.Svc.ForgetRememberedDevices(ctx, p, meta))
	must(t, w.Svc.RemoveDevice(ctx, p.TenantID, p.UserID, tok.Device.ID, meta))
	hash := security.HashToken(tok.Device.Token)
	events, _, err := w.Store.ListAuditEvents(ctx, w.tenant.ID, store.AuditFilter{}, store.Page{Limit: 1000})
	must(t, err)
	for _, e := range events {
		all := e.IP + e.UserAgent + e.RequestID + e.ActorID + e.TargetID
		for _, v := range e.Metadata {
			all += v
		}
		if strings.Contains(all, tok.Device.Token) || strings.Contains(all, hash) {
			t.Fatalf("audit event %s holds the device token or its hash", e.Type)
		}
	}
	for _, typ := range []string{"user.device.new", "user.device.remembered", "user.mfa.skipped", "user.device.renamed",
		"user.devices.forgotten", "user.device.removed"} {
		if w.events(typ) == 0 {
			t.Errorf("no %s event", typ)
		}
	}
}

func TestOPAQUEResetForgetsRememberedDevices(t *testing.T) {
	ow := newOPAQUEWorld(t, withMFA)
	w := &mfaWorld{world: ow.world}
	w.user = w.register("ada@example.com")
	w.p = w.principal(w.login(w.user.Email))
	w.enrol()
	_, err := w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{MFARememberDays: ptr(7)}, meta)
	must(t, err)
	tok := w.remember("")
	token := ow.resetToken(w.user.Email)
	r := ow.resetStart(token)
	must(t, w.Svc.OPAQUEResetFinish(ctx, token, r.RegistrationID, upload(r), meta))
	if w.device(w.tenant.ID, w.user.ID, tok.Device.ID).TrustedUntil != nil {
		t.Fatal("an OPAQUE password reset kept the trust")
	}
}

func TestLegacyLockForgetsRememberedDevices(t *testing.T) {
	w := &mfaWorld{world: newWorld(t, withMFA)}
	app, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("legacy"),
		RedirectURIs: &[]string{"https://app.example.com/cb"}}, meta)
	must(t, err)
	u, err := w.Svc.LegacyRegister(ctx, app.Application, "ada", "ada@example.com",
		base64.RawURLEncoding.EncodeToString([]byte("salt-salt-salt-1")), base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")), meta)
	must(t, err)
	w.user = u.User
	must(t, w.Svc.ForgotPassword(ctx, app.Application, "ada@example.com", meta))
	must(t, w.Svc.ResetPassword(ctx, w.lastToken("chp_"), password, meta))
	w.p = w.principal(w.login("ada@example.com"))
	w.enrol()
	_, err = w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{MFARememberDays: ptr(7)}, meta)
	must(t, err)
	tok := w.remember("")
	for range 5 {
		id, _, _, err := w.Svc.LegacyChallenge(ctx, app.Application, "ada")
		must(t, err)
		w.Svc.LegacyVerify(ctx, app.Application, "ada", id, make([]byte, 32), meta)
	}
	if u, _ := w.Store.GetUser(ctx, w.tenant.ID, w.user.ID); u.LockedUntil == nil {
		t.Fatal("the user is not locked")
	}
	if w.device(w.tenant.ID, w.user.ID, tok.Device.ID).TrustedUntil != nil {
		t.Fatal("a lock from legacy sign-in kept the trust")
	}
}

// A remembered device does not skip a locked MFA step, even if its trust
// survived the lock (because clearing it failed, or a grant raced it).
func TestRememberedDeviceDoesNotSkipALockedMFA(t *testing.T) {
	w := newRememberWorld(t)
	tok := w.remember("")
	before := w.device(w.tenant.ID, w.user.ID, tok.Device.ID)
	for range 5 {
		w.Svc.LoginMFA(ctx, w.app, w.challenge(), w.wrongCode(), meta)
	}
	if w.record().LockedUntil == nil {
		t.Fatal("MFA is not locked")
	}
	must(t, w.Store.SetDeviceTrust(ctx, w.tenant.ID, w.user.ID, tok.Device.ID, *before.TrustedUntil, before.TrustStamp))
	got, _, err := w.Svc.Login(ctx, w.app, w.user.Email, password, withDevice(tok.Device.Token))
	if err == nil || got != nil {
		t.Fatal("a remembered device skipped a locked MFA step")
	}
	w.Clock.Advance(time.Hour)
	if !w.skips(tok.Device.Token) {
		t.Fatal("the trust should apply again once the lock is over")
	}
}

// An application that does not track devices signs in exactly as before
// known devices: no device, no email, no device in the answer, and any
// device_token it sends is ignored.
func TestDevicesAreOffUnlessTheApplicationTracksThem(t *testing.T) {
	w := newWorld(t, nil)
	u := w.register("ada@example.com")
	known, _, err := w.Svc.Login(ctx, w.app, u.Email, password, meta) // w.app tracks devices
	must(t, err)
	plain, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("plain"),
		Type: ptr(domain.AppPublic), RedirectURIs: &[]string{"https://app.example.com/cb"}}, meta)
	must(t, err)
	if plain.TrackDevices {
		t.Fatal("tracking must be off by default")
	}
	mailsBefore := len(w.Mail.Messages)
	for _, token := range []string{"", known.Device.Token} {
		tok, _, err := w.Svc.Login(ctx, plain.Application, u.Email, password, withDevice(token))
		must(t, err)
		if tok.Device != nil || w.session(tok.SessionID).DeviceID != "" {
			t.Fatalf("a non-tracking application got device %+v", tok.Device)
		}
	}
	verifier := strings.Repeat("v", 43)
	sum := sha256.Sum256([]byte(verifier))
	req := service.AuthorizeRequest{ClientID: plain.ClientID, RedirectURI: "https://app.example.com/cb",
		CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), CodeChallengeMethod: "S256"}
	az, err := w.Svc.AuthorizeWithPassword(ctx, req, u.Email, password, "", withDevice(known.Device.Token))
	must(t, err)
	if az.Device != nil {
		t.Fatalf("a non-tracking application's authorization got device %+v", az.Device)
	}
	tok, _, err := w.Svc.ExchangeCode(ctx, plain.Application, az.Code, req.RedirectURI, verifier, meta)
	must(t, err)
	if w.session(tok.SessionID).DeviceID != "" {
		t.Fatal("a non-tracking application's code opened a session on a device")
	}
	if n := len(w.devices(u)); n != 1 || len(w.Mail.Messages) != mailsBefore || w.events("user.device.new") != 1 {
		t.Fatalf("a non-tracking application made devices (%d) or sent email", n)
	}
	if d := w.devices(u)[0]; !d.LastSeenAt.Equal(d.CreatedAt) {
		t.Fatal("a non-tracking application touched a device")
	}

	// The setting can be turned on and off.
	on, err := w.Svc.UpdateApplication(ctx, w.tenant.ID, plain.ID, service.ApplicationInput{TrackDevices: ptr(true)}, meta)
	must(t, err)
	if !on.TrackDevices {
		t.Fatal("tracking was not turned on")
	}
	if tok, _, err := w.Svc.Login(ctx, on.Application, u.Email, password, withDevice(known.Device.Token)); err != nil || tok.Device == nil || tok.Device.ID != known.Device.ID {
		t.Fatalf("a tracking application must use the device: %+v, %v", tok, err)
	}
}

// A device remembered through a tracking application does not skip the MFA
// step on an application that does not track devices.
func TestTrustIsNotHonouredOnANonTrackingApp(t *testing.T) {
	w := newRememberWorld(t)
	tok := w.remember("")
	if !w.skips(tok.Device.Token) {
		t.Fatal("the device was not remembered")
	}
	plain, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("plain")}, meta)
	must(t, err)
	got, _, err := w.Svc.Login(ctx, plain.Application, w.user.Email, password, withDevice(tok.Device.Token))
	if got != nil {
		t.Fatal("a non-tracking application honoured a remembered device")
	}
	wantErr(t, err, domain.ErrMFARequired)
}
