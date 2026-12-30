package service_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// appReadCounter counts the application reads by client ID.
type appReadCounter struct {
	store.Store
	reads atomic.Int32
}

func (c *appReadCounter) GetApplicationByClientID(ctx context.Context, id string) (*domain.Application, error) {
	c.reads.Add(1)
	return c.Store.GetApplicationByClientID(ctx, id)
}

// oldCopyLookup answers from a copy taken earlier, as a cache would.
type oldCopyLookup struct {
	app *domain.Application
	st  store.Store
}

func (l oldCopyLookup) GetTenant(ctx context.Context, id string) (*domain.Tenant, error) {
	return l.st.GetTenant(ctx, id)
}

func (l oldCopyLookup) GetApplicationByClientID(context.Context, string) (*domain.Application, error) {
	c := *l.app
	return &c, nil
}

func ssoClientSetup(t *testing.T, st store.Store, mod func(*service.Options)) (*testutil.Env, *domain.Tenant, *domain.Application, string) {
	t.Helper()
	env := testutil.NewEnv(t, st, mod)
	tn, err := env.Svc.CreateTenant(context.Background(), service.TenantInput{Slug: ptr("acme"), Name: ptr("Acme")}, service.Meta{})
	if err != nil {
		t.Fatal(err)
	}
	app, secret, err := env.Svc.CreateApplication(context.Background(), tn.ID, service.ApplicationInput{
		Name: ptr("Sign-in"), Type: ptr(domain.AppConfidential), RedirectURIs: ptr([]string{"https://app.example/cb"}),
	}, service.Meta{})
	if err != nil {
		t.Fatal(err)
	}
	return env, tn, app.Application, secret
}

func TestAuthenticateSSOClientRefusesOrigin(t *testing.T) {
	cs := &appReadCounter{Store: memory.New()}
	env, _, app, secret := ssoClientSetup(t, cs, nil)
	cs.reads.Store(0)
	_, err := env.Svc.AuthenticateSSOClient(context.Background(), app.ClientID, secret, "https://x.example")
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != "origin_not_allowed" {
		t.Fatalf("got %v, want origin_not_allowed", err)
	}
	if n := cs.reads.Load(); n != 0 {
		t.Fatalf("the client was looked up %d times before the origin was refused", n)
	}
	if _, err := env.Svc.AuthenticateSSOClient(context.Background(), app.ClientID, secret, ""); err != nil {
		t.Fatalf("valid credentials without an origin: %v", err)
	}
}

func TestAuthenticateSSOClientIgnoresCache(t *testing.T) {
	st := memory.New()
	var stale *domain.Application
	env, tn, app, oldSecret := ssoClientSetup(t, st, func(o *service.Options) {
		o.Lookup = &lateLookup{get: func() store.Lookup { return oldCopyLookup{app: stale, st: st} }}
	})
	stale = app
	_, newSecret, err := env.Svc.RotateApplicationSecret(context.Background(), tn.ID, app.ID, service.Meta{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = env.Svc.AuthenticateSSOClient(context.Background(), app.ClientID, oldSecret, "")
	if !errors.Is(err, domain.ErrInvalidClient) {
		t.Fatalf("old secret: got %v, want invalid_client", err)
	}
	if _, err := env.Svc.AuthenticateSSOClient(context.Background(), app.ClientID, newSecret, ""); err != nil {
		t.Fatalf("new secret: %v", err)
	}
	// The cached path still trusts the stale copy, so the test is meaningful.
	if _, err := env.Svc.AuthenticateClient(context.Background(), app.ClientID, oldSecret, "", true); err != nil {
		t.Fatalf("the stale lookup should accept the old secret: %v", err)
	}
}

// lateLookup lets the stale copy be set after the service is built.
type lateLookup struct{ get func() store.Lookup }

func (l *lateLookup) GetTenant(ctx context.Context, id string) (*domain.Tenant, error) {
	return l.get().GetTenant(ctx, id)
}

func (l *lateLookup) GetApplicationByClientID(ctx context.Context, id string) (*domain.Application, error) {
	return l.get().GetApplicationByClientID(ctx, id)
}

func TestAuthenticateSSOClient(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name  string
		setup func(env *testutil.Env, tn *domain.Tenant, app *domain.Application, secret string) (id, sec string)
	}{
		{"empty ID", func(_ *testutil.Env, _ *domain.Tenant, _ *domain.Application, s string) (string, string) {
			return "", s
		}},
		{"unknown ID", func(_ *testutil.Env, _ *domain.Tenant, _ *domain.Application, s string) (string, string) {
			return "nope", s
		}},
		{"wrong secret", func(_ *testutil.Env, _ *domain.Tenant, a *domain.Application, _ string) (string, string) {
			return a.ClientID, "chs_wrong"
		}},
		{"empty secret", func(_ *testutil.Env, _ *domain.Tenant, a *domain.Application, _ string) (string, string) {
			return a.ClientID, ""
		}},
		{"public application", func(env *testutil.Env, tn *domain.Tenant, _ *domain.Application, _ string) (string, string) {
			p, _, err := env.Svc.CreateApplication(ctx, tn.ID, service.ApplicationInput{
				Name: ptr("Public"), Type: ptr(domain.AppPublic), RedirectURIs: ptr([]string{"https://p.example/cb"}),
			}, service.Meta{})
			if err != nil {
				t.Fatal(err)
			}
			// Give it a secret hash that matches the secret sent, so that only
			// the type rule can refuse it.
			p.ClientSecretHash = security.HashToken("chs_public")
			if err := env.Store.UpdateApplication(ctx, p.Application, p.UpdatedAt); err != nil {
				t.Fatal(err)
			}
			return p.ClientID, "chs_public"
		}},
		{"disabled application", func(env *testutil.Env, tn *domain.Tenant, a *domain.Application, s string) (string, string) {
			if _, err := env.Svc.UpdateApplication(ctx, tn.ID, a.ID, service.ApplicationInput{Status: ptr(domain.StatusDisabled)}, service.Meta{}); err != nil {
				t.Fatal(err)
			}
			return a.ClientID, s
		}},
		{"disabled tenant", func(env *testutil.Env, tn *domain.Tenant, a *domain.Application, s string) (string, string) {
			if _, err := env.Svc.UpdateTenant(ctx, tn.ID, service.TenantInput{Status: ptr(domain.StatusSuspended)}, service.Meta{}); err != nil {
				t.Fatal(err)
			}
			return a.ClientID, s
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, tn, app, secret := ssoClientSetup(t, memory.New(), nil)
			id, sec := tc.setup(env, tn, app, secret)
			if _, err := env.Svc.AuthenticateSSOClient(ctx, id, sec, ""); !errors.Is(err, domain.ErrInvalidClient) {
				t.Fatalf("got %v, want invalid_client", err)
			}
		})
	}
}
