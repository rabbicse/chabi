package service_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/internal/webhook"
)

// fakeSender stands in for the network: it records each request and answers
// from a script, then with 200. It applies the real URL rules.
type fakeSender struct {
	mu       sync.Mutex
	requests []webhook.Request
	script   []webhook.Result
	// block, when not nil, holds each send until a value arrives or it is
	// closed.
	block chan struct{}
}

func (f *fakeSender) CheckURL(raw string) error {
	return webhook.CheckURL(raw, false, webhook.Public)
}

func (f *fakeSender) Send(ctx context.Context, r webhook.Request) webhook.Result {
	f.mu.Lock()
	f.requests = append(f.requests, r)
	res := webhook.Result{Status: 200}
	if len(f.script) > 0 {
		res, f.script = f.script[0], f.script[1:]
	}
	block := f.block
	f.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
		}
	}
	return res
}

var webhookKey = []byte("0123456789abcdef0123456789abcdef")

func hookOptions(f *fakeSender) func(*service.Options) {
	return func(o *service.Options) {
		o.WebhookKey = webhookKey
		o.Webhooks = f
		o.WebhookJitter = func(d time.Duration) time.Duration { return d }
	}
}

// newHookWorld is a world with webhooks on.
func newHookWorld(t *testing.T) (*world, *fakeSender) {
	t.Helper()
	f := &fakeSender{}
	return newWorld(t, hookOptions(f)), f
}

func TestWebhooksNeedTheKey(t *testing.T) {
	if newWorld(t, nil).Svc.WebhooksEnabled() {
		t.Error("enabled without a key")
	}
	if w, _ := newHookWorld(t); !w.Svc.WebhooksEnabled() {
		t.Error("not enabled with a key")
	}
	_, err := service.New(memory.New(), testutil.KeyRing(t), nil,
		service.Options{Issuer: "https://id.test", Webhooks: &fakeSender{}}, testutil.Logger())
	if err == nil || err.Error() != "service: Webhooks needs WebhookKey" {
		t.Errorf("a sender without a key: %v", err)
	}
}

// The default jitter only lengthens a wait, by at most a tenth.
func TestWebhookJitter(t *testing.T) {
	w := newWorld(t, func(o *service.Options) { o.WebhookKey = webhookKey })
	seen := map[time.Duration]bool{}
	for range 100 {
		got := service.WebhookJitter(w.Svc, time.Hour)
		if got < time.Hour || got > time.Hour+6*time.Minute {
			t.Fatalf("jitter of 1h is %v", got)
		}
		seen[got] = true
	}
	if len(seen) < 2 {
		t.Error("the jitter never varies")
	}
	if got := service.WebhookJitter(w.Svc, 0); got != 0 {
		t.Errorf("jitter of 0 is %v", got)
	}
}
