package service_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/rabbicse/chabi/src/internal/service"
)

func TestApplicationWebAuthnValidation(t *testing.T) {
	apk := "android:apk-key-hash:" + strings.Repeat("A", 43)
	var twentyOne []string
	for i := 0; i < 21; i++ {
		twentyOne = append(twentyOne, fmt.Sprintf("https://a%d.example.com", i))
	}
	good := []struct {
		rp      string
		origins []string
	}{
		{"example.com", []string{"https://example.com"}},
		{"example.com", []string{"https://login.example.com:8443", "https://example.com"}},
		{"localhost", []string{"http://localhost:3000", "https://localhost"}},
		{"example.com", []string{apk}},
		{"", nil},
	}
	bad := []struct {
		name, rp string
		origins  []string
		field    string
	}{
		{"uppercase rp", "Example.com", []string{"https://example.com"}, "webauthn_rp_id"},
		{"scheme in rp", "https://example.com", []string{"https://example.com"}, "webauthn_rp_id"},
		{"port in rp", "example.com:443", []string{"https://example.com"}, "webauthn_rp_id"},
		{"path in rp", "example.com/x", []string{"https://example.com"}, "webauthn_rp_id"},
		{"ipv4 rp", "192.168.0.1", []string{"https://192.168.0.1"}, "webauthn_rp_id"},
		{"ipv6 rp", "[::1]", []string{"https://example.com"}, "webauthn_rp_id"},
		{"one label", "com", []string{"https://com"}, "webauthn_rp_id"},
		{"underscore", "exa_mple.com", []string{"https://example.com"}, "webauthn_rp_id"},
		{"http origin", "example.com", []string{"http://example.com"}, "webauthn_origins"},
		{"localhost origin, other rp", "example.com", []string{"http://localhost:3000"}, "webauthn_origins"},
		{"foreign origin", "example.com", []string{"https://evil.com"}, "webauthn_origins"},
		{"suffix not subdomain", "example.com", []string{"https://notexample.com"}, "webauthn_origins"},
		{"path", "example.com", []string{"https://example.com/x"}, "webauthn_origins"},
		{"query", "example.com", []string{"https://example.com?x=1"}, "webauthn_origins"},
		{"userinfo", "example.com", []string{"https://u@example.com"}, "webauthn_origins"},
		{"short apk", "example.com", []string{"android:apk-key-hash:" + strings.Repeat("A", 42)}, "webauthn_origins"},
		{"plus in apk", "example.com", []string{"android:apk-key-hash:" + strings.Repeat("A", 42) + "+"}, "webauthn_origins"},
		{"21 origins", "example.com", twentyOne, "webauthn_origins"},
		{"rp without origins", "example.com", nil, "webauthn_origins"},
		{"origins without rp", "", []string{"https://example.com"}, "webauthn_rp_id"},
	}
	w := newWorld(t, nil)
	n := 0
	name := func() *string { n++; s := fmt.Sprintf("wa-%d", n); return &s }

	for _, c := range good {
		in := service.ApplicationInput{Name: name(), WebAuthnRPID: &c.rp, WebAuthnOrigins: &c.origins}
		a, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, in, meta)
		if err != nil {
			t.Errorf("create %q %v: %v", c.rp, c.origins, err)
			continue
		}
		if a.WebAuthnRPID != c.rp || len(a.WebAuthnOrigins) != len(c.origins) {
			t.Errorf("stored %q %v, want %q %v", a.WebAuthnRPID, a.WebAuthnOrigins, c.rp, c.origins)
		}
	}
	for _, c := range bad {
		in := service.ApplicationInput{Name: name(), WebAuthnRPID: &c.rp, WebAuthnOrigins: &c.origins}
		_, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, in, meta)
		t.Run(c.name, func(t *testing.T) { wantField(t, err, c.field) })
	}

	// Update: setting one field alone is refused; clearing both works.
	rp, origins := "example.com", []string{"https://example.com"}
	a, _, err := w.Svc.CreateApplication(ctx, w.tenant.ID, service.ApplicationInput{Name: name(), WebAuthnRPID: &rp, WebAuthnOrigins: &origins}, meta)
	must(t, err)
	_, err = w.Svc.UpdateApplication(ctx, w.tenant.ID, a.ID, service.ApplicationInput{WebAuthnOrigins: &[]string{"https://evil.com"}}, meta)
	wantField(t, err, "webauthn_origins")
	empty := ""
	_, err = w.Svc.UpdateApplication(ctx, w.tenant.ID, a.ID, service.ApplicationInput{WebAuthnRPID: &empty}, meta)
	wantField(t, err, "webauthn_rp_id")
	a, err = w.Svc.UpdateApplication(ctx, w.tenant.ID, a.ID, service.ApplicationInput{WebAuthnRPID: &empty, WebAuthnOrigins: &[]string{}}, meta)
	must(t, err)
	if a.WebAuthnRPID != "" || len(a.WebAuthnOrigins) != 0 {
		t.Errorf("not cleared: %q %v", a.WebAuthnRPID, a.WebAuthnOrigins)
	}
}

func TestWebAuthnEnabledNeedsAVerifier(t *testing.T) {
	w := newWorld(t, nil)
	if w.Svc.WebAuthnEnabled() {
		t.Error("enabled without a verifier")
	}
}
