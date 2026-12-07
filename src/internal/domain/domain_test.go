package domain_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
)

func TestErrorMatchesByCode(t *testing.T) {
	err := fmt.Errorf("wrap: %w", domain.E(domain.KindConflict, "conflict", "x"))
	if !errors.Is(err, domain.ErrConflict) {
		t.Fatal("a re-created error with the same code does not match")
	}
	if errors.Is(err, domain.ErrForbidden) {
		t.Fatal("an error matches a different code")
	}
}

func TestInvalidNamesTheField(t *testing.T) {
	e := domain.Invalid("email", "bad")
	if e.Kind != domain.KindInvalid || e.Code != "validation_failed" || e.Details["email"] != "bad" {
		t.Fatalf("unexpected validation error: %+v", e)
	}
}

func TestSessionActive(t *testing.T) {
	expires := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	s := &domain.Session{ExpiresAt: expires}
	if !s.Active(expires.Add(-time.Second)) {
		t.Fatal("session inactive before it expires")
	}
	if s.Active(expires) {
		t.Fatal("session still active at its expiry time")
	}
	revoked := expires.Add(-time.Hour)
	s.RevokedAt = &revoked
	if s.Active(expires.Add(-time.Second)) {
		t.Fatal("revoked session is active")
	}
}

// Session's JSON keeps every field it had and adds from_shared_sign_in, which
// is always present; the shared sign-in's ID is never shown.
func TestSessionJSON(t *testing.T) {
	at := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	s := domain.Session{ID: "s1", TenantID: "t", UserID: "u", ApplicationID: "a", IP: "1.2.3.4", UserAgent: "ua",
		CreatedAt: at, LastUsedAt: at, ExpiresAt: at, DeviceID: "d"}
	for _, tc := range []struct {
		ssoID string
		want  bool
	}{{"", false}, {"x1", true}} {
		s.SSOSessionID = tc.ssoID
		for _, v := range []any{s, &s} {
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatal(err)
			}
			for _, k := range []string{"id", "tenant_id", "user_id", "application_id", "ip", "user_agent", "created_at", "last_used_at", "expires_at", "device_id"} {
				if _, ok := m[k]; !ok {
					t.Errorf("field %q missing: %s", k, raw)
				}
			}
			if _, ok := m["revoked_at"]; ok {
				t.Errorf("revoked_at shown while unset: %s", raw)
			}
			if m["from_shared_sign_in"] != tc.want || len(m) != 11 || strings.Contains(string(raw), "x1") {
				t.Errorf("sso %q: bad JSON %s", tc.ssoID, raw)
			}
		}
	}
	s.DeviceID = ""
	raw, _ := json.Marshal(s)
	if strings.Contains(string(raw), "device_id") {
		t.Errorf("device_id should be omitted when empty: %s", raw)
	}
}
