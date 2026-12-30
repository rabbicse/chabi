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
	"github.com/rabbicse/chabi/src/internal/store"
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

func TestWebhookAdminNeedsRootForTheServer(t *testing.T) {
	env := testutil.NewEnv(t, memory.New(), nil)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const password = "correct horse battery"
	// newTenant returns its ID and the access tokens of its administrator and
	// of a user without a role.
	newTenant := func(slug string) (id, admin, user string) {
		t.Helper()
		tn, err := env.Svc.CreateTenant(ctx, service.TenantInput{Slug: &slug, Name: &slug}, service.Meta{})
		must(err)
		app, _, err := env.Svc.CreateApplication(ctx, tn.ID, service.ApplicationInput{Name: ptr("web")}, service.Meta{})
		must(err)
		signIn := func(email string, isAdmin bool) string {
			t.Helper()
			u, err := env.Svc.Register(ctx, app, service.RegisterInput{Email: email, Password: password}, service.Meta{})
			must(err)
			if isAdmin {
				roles, _, err := env.Svc.ListRoles(ctx, tn.ID, service.PageRequest{Limit: 10})
				must(err)
				if len(roles) != 1 || roles[0].Name != domain.RoleAdmin {
					t.Fatalf("roles of a new tenant: %+v", roles)
				}
				must(env.Svc.AssignRole(ctx, tn.ID, u.ID, roles[0].ID, service.Meta{}))
			}
			tok, _, err := env.Svc.Login(ctx, app, email, password, service.Meta{})
			must(err)
			return tok.AccessToken
		}
		return tn.ID, signIn("admin@"+slug+".example", true), signIn("user@"+slug+".example", false)
	}
	a, adminA, userA := newTenant("a-corp")
	_, adminB, _ := newTenant("b-corp")
	g, noKey := access.New(env.Svc, unitAdminKey, nil), access.New(env.Svc, "", nil)

	for _, c := range []struct {
		name, token, tenantID string
		gate                  *access.Gate
		want                  error
		actor                 string
	}{
		{"server, root", unitAdminKey, "", g, nil, "root"},
		{"server, tenant administrator", adminA, "", g, domain.ErrForbidden, ""},
		{"server, user", userA, "", g, domain.ErrForbidden, ""},
		{"server, no token", "", "", g, domain.ErrUnauthenticated, ""},
		{"tenant, root", unitAdminKey, a, g, nil, "root"},
		{"tenant, its administrator", adminA, a, g, nil, "user"},
		{"tenant, another administrator", adminB, a, g, domain.ErrForbidden, ""},
		{"tenant, user", userA, a, g, domain.ErrForbidden, ""},
		{"tenant, no token", "", a, g, domain.ErrUnauthenticated, ""},
		{"no admin key: server, tenant administrator", adminA, "", noKey, domain.ErrForbidden, ""},
		{"no admin key: server, no token", "", "", noKey, domain.ErrUnauthenticated, ""},
	} {
		m, err := c.gate.WebhookAdmin(ctx, c.token, c.tenantID, service.Meta{})
		if !errors.Is(err, c.want) || c.want == nil && m.ActorType != c.actor {
			t.Errorf("%s: actor %q, error %v; want %q, %v", c.name, m.ActorType, err, c.actor, c.want)
		}
	}
	if _, err := noKey.WebhookAdmin(ctx, unitAdminKey, "", service.Meta{}); err == nil {
		t.Error("the key was accepted although the gate has no admin key")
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

// failingLookup is a store whose application lookup can be made to fail.
type failingLookup struct {
	store.Store
	down bool
}

func (f *failingLookup) GetApplicationByClientID(ctx context.Context, clientID string) (*domain.Application, error) {
	if f.down {
		return nil, errors.New("down")
	}
	return f.Store.GetApplicationByClientID(ctx, clientID)
}

func ptr[T any](v T) *T { return &v }

// The OAuth endpoints must not tell a caller why an application could not be
// identified: every such failure is the one invalid_client error.
func TestOAuthClientGivesOneAnswer(t *testing.T) {
	st := &failingLookup{Store: memory.New()}
	env := testutil.NewEnv(t, st, nil)
	g := access.New(env.Svc, unitAdminKey, nil)
	svc := env.Svc
	const origin = "https://app.example.com"

	newTenant := func(slug string) *domain.Tenant {
		t.Helper()
		tn, err := svc.CreateTenant(ctx, service.TenantInput{Slug: ptr(slug), Name: ptr(slug)}, service.Meta{})
		if err != nil {
			t.Fatal(err)
		}
		return tn
	}
	newApp := func(tenantID string, in service.ApplicationInput) (*domain.Application, string) {
		t.Helper()
		app, secret, err := svc.CreateApplication(ctx, tenantID, in, service.Meta{})
		if err != nil {
			t.Fatal(err)
		}
		return app, secret
	}
	public := func(name string) service.ApplicationInput {
		return service.ApplicationInput{Name: ptr(name), Type: ptr(domain.AppPublic),
			RedirectURIs: &[]string{origin + "/cb"}, AllowedOrigins: &[]string{origin}}
	}

	tn := newTenant("acme")
	conf, secret := newApp(tn.ID, service.ApplicationInput{Name: ptr("web")})
	spa, _ := newApp(tn.ID, public("spa"))

	disabled, disabledSecret := newApp(tn.ID, service.ApplicationInput{Name: ptr("old")})
	if _, err := svc.UpdateApplication(ctx, tn.ID, disabled.ID, service.ApplicationInput{Status: ptr(domain.StatusDisabled)}, service.Meta{}); err != nil {
		t.Fatal(err)
	}
	gone := newTenant("gone")
	orphan, orphanSecret := newApp(gone.ID, service.ApplicationInput{Name: ptr("web")})
	if _, err := svc.UpdateTenant(ctx, gone.ID, service.TenantInput{Status: ptr(domain.StatusSuspended)}, service.Meta{}); err != nil {
		t.Fatal(err)
	}

	refused := []struct {
		name                     string
		clientID, secret, origin string
		requireConfidential      bool
	}{
		{name: "empty client ID", secret: secret},
		{name: "unknown client ID", clientID: "no-such-client", secret: secret},
		{name: "wrong secret", clientID: conf.ClientID, secret: secret + "x"},
		{name: "no secret", clientID: conf.ClientID},
		{name: "disabled application", clientID: disabled.ClientID, secret: disabledSecret},
		{name: "suspended tenant", clientID: orphan.ClientID, secret: orphanSecret},
		{name: "public where confidential is required", clientID: spa.ClientID, requireConfidential: true},
		{name: "origin not allowed", clientID: spa.ClientID, origin: "https://evil.example"},
	}
	for _, c := range refused {
		t.Run(c.name, func(t *testing.T) {
			app, err := g.OAuthClient(ctx, c.clientID, c.secret, c.origin, c.requireConfidential)
			// The very same error value, so that not even the message differs.
			if err != error(domain.ErrInvalidClient) {
				t.Fatalf("got %v, want exactly domain.ErrInvalidClient", err)
			}
			if app != nil {
				t.Fatalf("an application was returned with the refusal: %+v", app)
			}
		})
	}

	t.Run("confidential with its secret", func(t *testing.T) {
		for _, requireConfidential := range []bool{false, true} {
			app, err := g.OAuthClient(ctx, conf.ClientID, secret, "", requireConfidential)
			if err != nil || app == nil || app.ID != conf.ID {
				t.Fatalf("requireConfidential=%v: got %+v, %v", requireConfidential, app, err)
			}
		}
	})
	t.Run("public with an allowed origin", func(t *testing.T) {
		for _, o := range []string{origin, ""} {
			app, err := g.OAuthClient(ctx, spa.ClientID, "", o, false)
			if err != nil || app == nil || app.ID != spa.ID {
				t.Fatalf("origin %q: got %+v, %v", o, app, err)
			}
		}
	})
	t.Run("a store failure is not invalid_client", func(t *testing.T) {
		st.down = true
		defer func() { st.down = false }()
		app, err := g.OAuthClient(ctx, conf.ClientID, secret, "", false)
		if err == nil || app != nil {
			t.Fatalf("got %+v, %v, want the store's error", app, err)
		}
		if errors.Is(err, domain.ErrInvalidClient) {
			t.Fatalf("a store failure was reported as invalid_client: %v", err)
		}
		var de *domain.Error
		if errors.As(err, &de) || err.Error() != "down" {
			t.Fatalf("got %v, want the store's own error", err)
		}
	})
}
