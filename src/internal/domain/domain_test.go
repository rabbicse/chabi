package domain_test

import (
	"errors"
	"fmt"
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
