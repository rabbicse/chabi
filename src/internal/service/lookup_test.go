package service_test

import (
	"context"
	"errors"
	"testing"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
)

// staleLookup returns the records as they were when it took its copy.
type staleLookup struct {
	store.Store
	tenants map[string]domain.Tenant
	apps    map[string]domain.Application
}

func (l *staleLookup) GetTenant(_ context.Context, id string) (*domain.Tenant, error) {
	t, ok := l.tenants[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return &t, nil
}

func (l *staleLookup) GetApplicationByClientID(_ context.Context, id string) (*domain.Application, error) {
	a, ok := l.apps[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return &a, nil
}

func TestOnlySignInChecksUseTheLookup(t *testing.T) {
	st := memory.New()
	l := &staleLookup{tenants: map[string]domain.Tenant{}, apps: map[string]domain.Application{}}
	env := testutil.NewEnv(t, st, func(o *service.Options) { o.Lookup = l })
	ctx := t.Context()
	slug, name, typ := "acme", "API", domain.AppConfidential
	ten, err := env.Svc.CreateTenant(ctx, service.TenantInput{Slug: &slug, Name: &name}, service.Meta{})
	if err != nil {
		t.Fatal(err)
	}
	app, secret, err := env.Svc.CreateApplication(ctx, ten.ID, service.ApplicationInput{Name: &name, Type: &typ}, service.Meta{})
	if err != nil {
		t.Fatal(err)
	}

	// Nothing is in the lookup yet, so a sign-in check that used the main
	// database would succeed here.
	if _, err := env.Svc.AuthenticateClient(ctx, app.ClientID, secret, "", true); !errors.Is(err, domain.ErrInvalidClient) {
		t.Fatalf("client authentication did not use the lookup: %v", err)
	}
	stored, err := st.GetApplicationByClientID(ctx, app.ClientID)
	if err != nil {
		t.Fatal(err)
	}
	l.tenants[ten.ID], l.apps[app.ClientID] = *ten, *stored
	client, err := env.Svc.AuthenticateClient(ctx, app.ClientID, secret, "", true)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := env.Svc.ClientCredentials(ctx, client, service.Meta{})
	if err != nil {
		t.Fatal(err)
	}

	const email, password = "ada@example.com", "correct-horse-battery-staple"
	if _, err := env.Svc.Register(ctx, client, service.RegisterInput{Email: email, Password: password}, service.Meta{}); err != nil {
		t.Fatal(err)
	}
	user, _, err := env.Svc.Login(ctx, client, email, password, service.Meta{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.Svc.Authenticate(ctx, user.AccessToken); err != nil {
		t.Fatal(err)
	}

	// From here the lookup is out of date.
	suspended, disabled := domain.StatusSuspended, domain.StatusDisabled
	if _, err := env.Svc.UpdateTenant(ctx, ten.ID, service.TenantInput{Status: &suspended}, service.Meta{}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.Svc.Authenticate(ctx, user.AccessToken); !errors.Is(err, domain.ErrInvalidToken) {
		t.Errorf("a suspended tenant's user is still signed in, using an out-of-date copy: %v", err)
	}
	renamed := "Renamed"
	got, err := env.Svc.UpdateTenant(ctx, ten.ID, service.TenantInput{Name: &renamed}, service.Meta{})
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != domain.StatusSuspended {
		t.Error("renaming a suspended tenant turned it back on, using an out-of-date copy")
	}
	if got, err := env.Svc.GetTenant(ctx, ten.ID); err != nil || got.Status != domain.StatusSuspended {
		t.Errorf("the management API showed an out-of-date tenant: %+v, %v", got, err)
	}
	if _, err := env.Svc.UpdateApplication(ctx, ten.ID, app.ID, service.ApplicationInput{Status: &disabled}, service.Meta{}); err != nil {
		t.Fatal(err)
	}
	in, err := env.Svc.Introspect(ctx, client, tokens.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	if in.Active {
		t.Error("introspection used an out-of-date copy and called a disabled application's token active")
	}
}
