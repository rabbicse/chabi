package access_test

import (
	"context"
	"errors"
	"strconv"
	"testing"

	"github.com/rabbicse/chabi/src/internal/access"
	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

const unitAdminKey = "unit-admin-key-0123456789abcdef0123"

var ctx = context.Background()

func newGate(t *testing.T, adminKey string, l *ratelimit.Limiter) *access.Gate {
	t.Helper()
	env := testutil.NewEnv(t, memory.New(), nil)
	return access.New(env.Svc, adminKey, l)
}

func TestRootKey(t *testing.T) {
	g := newGate(t, unitAdminKey, nil)
	p, m, err := g.Principal(ctx, unitAdminKey, service.Meta{})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Root || m.ActorType != "root" || m.ActorID != "admin-key" {
		t.Fatalf("root key identified as %+v with actor %s/%s", p, m.ActorType, m.ActorID)
	}
	if _, _, err := g.Principal(ctx, "", service.Meta{}); !errors.Is(err, domain.ErrUnauthenticated) {
		t.Fatalf("empty token: got %v, want ErrUnauthenticated", err)
	}
	if _, _, err := g.Principal(ctx, unitAdminKey+"x", service.Meta{}); err == nil {
		t.Fatal("a wrong key was accepted")
	}
	if _, _, err := newGate(t, "", nil).Principal(ctx, unitAdminKey, service.Meta{}); err == nil {
		t.Fatal("the key was accepted although the gate has no admin key")
	}
	_, _, err = g.User(ctx, unitAdminKey, service.Meta{})
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != "forbidden" {
		t.Fatalf("User with the root key: got %v, want code forbidden", err)
	}
}

func TestTenantAdminNeedsATenant(t *testing.T) {
	g := newGate(t, unitAdminKey, nil)
	if _, err := g.TenantAdmin(ctx, unitAdminKey, "", service.Meta{}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("empty tenant: got %v, want ErrForbidden", err)
	}
	if _, err := g.TenantAdmin(ctx, unitAdminKey, "t1", service.Meta{}); err != nil {
		t.Fatalf("root key on a tenant: %v", err)
	}
}

func TestThrottle(t *testing.T) {
	g := newGate(t, unitAdminKey, ratelimit.New(60, 1))
	if err := g.Throttle("192.0.2.1"); err != nil {
		t.Fatalf("first call: %v", err)
	}
	err := g.Throttle("192.0.2.1")
	if !errors.Is(err, domain.ErrRateLimited) {
		t.Fatalf("second call: got %v, want ErrRateLimited", err)
	}
	var de *domain.Error
	if !errors.As(err, &de) {
		t.Fatalf("not a domain error: %v", err)
	}
	if n, convErr := strconv.Atoi(de.Details["retry_after_seconds"]); convErr != nil || n <= 0 {
		t.Fatalf("retry_after_seconds = %q, want a positive integer", de.Details["retry_after_seconds"])
	}
	if err := g.Throttle("192.0.2.2"); err != nil {
		t.Fatalf("another address was throttled: %v", err)
	}
	if domain.ErrRateLimited.Details != nil {
		t.Fatal("throttling mutated the shared ErrRateLimited")
	}
}

func TestSSOClientRefusesOrigin(t *testing.T) {
	g := newGate(t, unitAdminKey, nil)
	_, err := g.SSOClient(ctx, "any", "secret", "https://x.example")
	if !errors.Is(err, domain.ErrOriginNotAllowed) {
		t.Fatalf("got %v, want origin_not_allowed", err)
	}
	if _, err := g.SSOClient(ctx, "unknown", "secret", ""); !errors.Is(err, domain.ErrInvalidClient) {
		t.Fatalf("got %v, want invalid_client", err)
	}
}
