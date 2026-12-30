package service_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/social"
	"github.com/rabbicse/chabi/src/internal/social/socialtest"
)

// newSlowWorld is newGenericWorld with time to hold requests back.
func newSlowWorld(t *testing.T) *socialWorld {
	t.Helper()
	return newGenericWorldWith(t, func(f *socialtest.Fake, o *socialtest.OIDCFake) *social.Client {
		return f.ClientWith(o, time.Minute)
	})
}

// heldCreate is a create of a generic provider whose discovery document the
// fake holds back.
type heldCreate struct {
	fake   *socialtest.OIDCFake
	answer func()     // lets the fake answer
	done   chan error // the result of the create
}

// holdCreate starts creating the provider name for the tenant, and returns once
// the fake has the request for its document.
func (w *socialWorld) holdCreate(ctx context.Context, tenantID, name string) *heldCreate {
	w.t.Helper()
	gate := make(chan struct{})
	h := &heldCreate{fake: socialtest.NewOIDC(w.t), done: make(chan error, 1)}
	released := false
	h.answer = func() {
		if !released {
			released = true
			close(gate)
		}
	}
	w.t.Cleanup(h.answer) // before the fake closes, which waits for it
	h.fake.TamperDiscovery = func(map[string]any) { <-gate }
	in := w.oidcInput(name)
	issuedBy(h.fake)(&in)
	go func() {
		_, err := w.Svc.SetIdentityProvider(ctx, tenantID, name, in, meta)
		h.done <- err
	}()
	for deadline := time.Now().Add(5 * time.Second); h.fake.Hits("discovery") == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			w.t.Fatalf("%s: no request for the document", name)
		}
	}
	return h
}

// createRefused wants a create to be refused for the limit, without a request.
func (w *socialWorld) createRefused(tenantID, name string) {
	w.t.Helper()
	fake := socialtest.NewOIDC(w.t)
	in := w.oidcInput(name)
	issuedBy(fake)(&in)
	_, err := w.Svc.SetIdentityProvider(ctx, tenantID, name, in, meta)
	wantErr(w.t, err, domain.ErrRateLimited)
	var de *domain.Error
	if !errors.As(err, &de) || de.Details["retry_after_seconds"] != "10" {
		w.t.Fatalf("details of %#v, want the seconds to wait", err)
	}
	if n := fake.Hits("discovery"); n != 0 {
		w.t.Fatalf("a refused create made %d requests", n)
	}
	if domain.ErrRateLimited.Details != nil {
		w.t.Fatal("the shared error was changed")
	}
}

func (w *socialWorld) wantSlots(total, tenants int) {
	w.t.Helper()
	if n, m := w.Svc.DiscoverySlots(); n != total || m != tenants {
		w.t.Fatalf("%d slots of %d tenants in use, want %d of %d", n, m, total, tenants)
	}
}

func TestDiscoveriesAreLimitedPerTenant(t *testing.T) {
	w := newSlowWorld(t)
	w.configureOIDC("existing", nil)
	other, _, _ := w.newTenant("globex")
	one, two := w.holdCreate(ctx, w.tenant.ID, "one"), w.holdCreate(ctx, w.tenant.ID, "two")
	w.wantSlots(2, 1)
	w.createRefused(w.tenant.ID, "three")

	// Another tenant is not affected, nor is what makes no request.
	_, err := w.Svc.SetIdentityProvider(ctx, other.ID, "three", w.oidcInput("three"), meta)
	must(t, err)
	_, err = w.set("existing", service.IdentityProviderInput{DisplayName: ptr("Existing")})
	must(t, err)
	w.configure(w.tenant.ID, "google", false)
	w.configure(w.tenant.ID, "github", false)

	one.answer()
	must(t, <-one.done)
	w.wantSlots(1, 1)
	w.configureOIDC("three", nil)
	two.answer()
	must(t, <-two.done)
	w.wantSlots(0, 0)
}

func TestDiscoveriesAreLimitedInAll(t *testing.T) {
	w := newSlowWorld(t)
	var held []*heldCreate
	for i := range 8 {
		tn, _, _ := w.newTenant(fmt.Sprintf("tenant-%d", i))
		held = append(held, w.holdCreate(ctx, tn.ID, "one"), w.holdCreate(ctx, tn.ID, "two"))
	}
	w.wantSlots(16, 8)
	w.createRefused(w.tenant.ID, "acme-sso") // this tenant has none in progress
	held[0].answer()
	must(t, <-held[0].done)
	w.configureOIDC("acme-sso", nil)
	for _, h := range held[1:] {
		h.answer()
		must(t, <-h.done)
	}
	w.wantSlots(0, 0)
}

func TestDiscoverySlotsComeBack(t *testing.T) {
	t.Run("after a failure", func(t *testing.T) {
		w := newGenericWorld(t)
		for i := range 3 { // more than there are slots
			bad := socialtest.NewOIDC(t)
			bad.Fail["discovery"] = 500
			in := w.oidcInput("acme-sso")
			issuedBy(bad)(&in)
			_, err := w.set("acme-sso", in)
			discoveryFailed(t, err, "provider_status")
			if n := bad.Hits("discovery"); n != 1 {
				t.Fatalf("create %d made %d requests", i, n)
			}
			w.wantSlots(0, 0)
		}
	})
	t.Run("after a cancellation", func(t *testing.T) {
		w := newSlowWorld(t)
		cancelled, cancel := context.WithCancel(ctx)
		defer cancel()
		one, two := w.holdCreate(cancelled, w.tenant.ID, "one"), w.holdCreate(cancelled, w.tenant.ID, "two")
		cancel()
		// The requests go on, because their answer is for every caller, and so
		// they keep their slots.
		w.wantSlots(2, 1)
		w.createRefused(w.tenant.ID, "three")
		for _, h := range []*heldCreate{one, two} {
			h.answer()
			<-h.done // stored or not, as the store takes the context
		}
		w.wantSlots(0, 0)
		w.configureOIDC("three", nil)
	})
	t.Run("after a panic", func(t *testing.T) {
		var opt service.Options
		w := newGenericWorld(t, func(o *service.Options) { opt = *o })
		opt.Clock = w.Clock.Now
		// The log line of a failed discovery panics.
		svc, err := service.New(w.rec, w.Svc.Keys(), w.Mail, opt, slog.New(panicHandler{slog.NewTextHandler(io.Discard, nil)}))
		must(t, err)
		w.Svc = svc
		w.oidc.Fail["discovery"] = 500
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("setup: no panic")
				}
			}()
			_, _ = w.set("acme-sso", w.oidcInput("acme-sso"))
		}()
		w.wantSlots(0, 0)
	})
}

type panicHandler struct{ slog.Handler }

func (panicHandler) Handle(context.Context, slog.Record) error { panic("log") }
