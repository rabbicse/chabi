package service_test

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
	"github.com/rabbicse/chabi/src/internal/service"
)

// newRememberKeyWorld is a webauthnWorld whose tenant remembers devices for a
// week and whose user has the key "key-1".
func newRememberKeyWorld(t *testing.T) *webauthnWorld {
	t.Helper()
	w := newWebAuthnWorld(t)
	_, err := w.Svc.UpdateTenant(ctx, w.tenant.ID, service.TenantInput{MFARememberDays: ptr(7)}, meta)
	must(t, err)
	w.addKey("YubiKey", "key-1")
	return w
}

// trusted reports whether the device is remembered for a week from now.
func (w *webauthnWorld) trusted(id string) bool {
	w.t.Helper()
	d := w.device(w.tenant.ID, w.user.ID, id)
	return d.TrustedUntil != nil && d.TrustedUntil.Equal(w.Clock.Now().Add(7*24*time.Hour))
}

// An MFA step done with a security key counts for remember_device exactly as
// one done with a code: at login and in the authorization code flow.
func TestSecurityKeyStepRemembersTheDevice(t *testing.T) {
	t.Run("login", func(t *testing.T) {
		w := newRememberKeyWorld(t)
		token := w.challenge()
		st := w.startLogin(w.app, token)
		m := meta
		m.RememberDevice = true
		tok, _, err := w.Svc.LoginSecondStep(ctx, w.app, keyInput(token, st, assertion(st, "key-1", 0)), m)
		must(t, err)
		if tok.Device == nil || tok.Device.Token == "" {
			t.Fatal("the sign-in must return its new device")
		}
		if !w.trusted(tok.Device.ID) || w.events("user.device.remembered") != 1 {
			t.Fatal("a security key with remember_device must remember the device")
		}
		if !w.skips(tok.Device.Token) {
			t.Fatal("the device remembered with a key must skip the MFA step")
		}

		// Without remember_device, a key remembers nothing.
		token = w.challenge()
		st = w.startLogin(w.app, token)
		tok, _, err = w.finishLogin(token, st, assertion(st, "key-1", 0))
		must(t, err)
		if d := w.device(w.tenant.ID, w.user.ID, tok.Device.ID); d.TrustedUntil != nil || w.events("user.device.remembered") != 1 {
			t.Fatal("a key without remember_device remembered the device")
		}
	})

	t.Run("authorize", func(t *testing.T) {
		w := newRememberKeyWorld(t)
		app, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: ptr("spa"), Type: ptr(domain.AppPublic),
			RedirectURIs: &[]string{"https://app.example.com/cb"}, TrackDevices: ptr(true),
			WebAuthnRPID: ptr(rpID), WebAuthnOrigins: &[]string{rpOrigin}}, meta)
		must(t, err)
		sum := sha256.Sum256([]byte(strings.Repeat("v", 43)))
		req := service.AuthorizeRequest{ClientID: app.ClientID, RedirectURI: "https://app.example.com/cb",
			CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]), CodeChallengeMethod: "S256"}

		res, err := w.Svc.AuthorizeUser(ctx, req, service.SignInInput{Email: w.user.Email, Password: password}, "", meta)
		token := challengeFrom(t, res == nil, err)
		st := w.startLogin(app.Application, token)
		m := meta
		m.RememberDevice = true
		res, err = w.Svc.AuthorizeUser(ctx, req, keyInput(token, st, assertion(st, "key-1", 0)), "", m)
		must(t, err)
		if res.Device == nil || res.Device.Token == "" {
			t.Fatal("the authorization must return its new device")
		}
		if !w.trusted(res.Device.ID) {
			t.Fatal("a security key with remember_device must remember the device")
		}
		again, err := w.Svc.AuthorizeUser(ctx, req, service.SignInInput{Email: w.user.Email, Password: password}, "",
			withDevice(res.Device.Token))
		must(t, err)
		if again.Code == "" || again.Device == nil || again.Device.ID != res.Device.ID {
			t.Fatalf("got device %+v, want the remembered one", again.Device)
		}
	})
}

// A lock set by wrong security-key answers ends the trust of every remembered
// device, as a lock set by wrong codes does.
func TestSecurityKeyLockForgetsRememberedDevices(t *testing.T) {
	w := newRememberKeyWorld(t)
	tok := w.remember("")
	if !w.skips(tok.Device.Token) {
		t.Fatal("the device was not remembered")
	}
	token := w.challenge()
	for range 5 {
		st := w.startLogin(w.app, token)
		_, _, err := w.finishLogin(token, st, fidotest.Assertion("https://evil.example", st.PublicKey, []byte("key-1"), 0))
		wantErr(t, err, domain.ErrInvalidWebAuthnCredential)
	}
	if w.record().LockedUntil == nil {
		t.Fatal("MFA is not locked")
	}
	w.Clock.Advance(time.Hour)
	if d := w.device(w.tenant.ID, w.user.ID, tok.Device.ID); d.TrustedUntil != nil {
		t.Fatalf("the device is still trusted until %v", d.TrustedUntil)
	}
	if w.skips(tok.Device.Token) {
		t.Fatal("MFA was skipped after a security-key lock")
	}
}
