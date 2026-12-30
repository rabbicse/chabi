package service_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/internal/webhook"
)

// fakeSender stands in for the network: it records each request and answers
// from a script, then with otherwise. It applies the real URL rules.
type fakeSender struct {
	mu        sync.Mutex
	requests  []webhook.Request
	script    []webhook.Result
	otherwise webhook.Result // the zero value means 200
	// block, when not nil, holds each send until a value arrives or it is
	// closed.
	block chan struct{}
	// onSend, when not nil, runs during each send.
	onSend func()
}

func (f *fakeSender) CheckURL(raw string) error {
	return webhook.CheckURL(raw, false, webhook.Public)
}

func (f *fakeSender) Send(ctx context.Context, r webhook.Request) webhook.Result {
	f.mu.Lock()
	f.requests = append(f.requests, r)
	res := f.otherwise
	if res == (webhook.Result{}) {
		res.Status = 200
	}
	if len(f.script) > 0 {
		res, f.script = f.script[0], f.script[1:]
	}
	block, onSend := f.block, f.onSend
	f.mu.Unlock()
	if onSend != nil {
		onSend()
	}
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return webhook.Result{Reason: webhook.ReasonConnect} // as the real one
		}
	}
	return res
}

// sent returns the requests so far.
func (f *fakeSender) sent() []webhook.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests)
}

// answer makes every later request get res.
func (f *fakeSender) answer(res webhook.Result) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.otherwise = res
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

	w := newWorld(t, nil)
	in := hookInput("https://hooks.example/")
	for name, call := range webhookCalls(w, w.tenant.ID, "some-id", in) {
		if err := call(); !errors.Is(err, domain.ErrWebhooksUnavailable) {
			t.Errorf("%s without a key: %v", name, err)
		}
	}
	for _, tenantID := range []string{w.tenant.ID, ""} {
		if _, n, err := w.Store.ListWebhookEndpoints(ctx, tenantID, store.Page{Limit: 1}); err != nil || n != 0 {
			t.Errorf("stored without a key: %d, %v", n, err)
		}
	}

	// Nothing is enqueued, and what an instance with the key enqueued is left.
	w.register("ada@example.com")
	w.login("ada@example.com")
	if left := w.outbox(); len(left) != 0 || len(w.trail(w.tenant.ID)) == 0 {
		t.Errorf("%d events enqueued without a key", len(left))
	}
	on, _ := newHookWorld(t)
	off, err := service.New(on.Store, testutil.KeyRing(t), nil,
		service.Options{Issuer: "https://id.test", Clock: on.Clock.Now}, testutil.Logger())
	must(t, err)
	before := len(on.outbox())
	if n, err := off.DispatchWebhooks(ctx); n != 0 || err != nil {
		t.Errorf("dispatch without a key: %d, %v", n, err)
	}
	if after := len(on.outbox()); before == 0 || after != before {
		t.Errorf("the outbox held %d events, then %d", before, after)
	}
	e, _ := on.pokeHook(on.tenant.ID)
	on.emit()
	on.Clock.Advance(time.Second)
	on.dispatchAll()
	if n, err := off.DeliverWebhooks(ctx); n != 0 || err != nil || on.only(e).State != domain.DeliveryPending {
		t.Errorf("deliver without a key: %d, %v", n, err)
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

const (
	hookURL = "https://hooks.example/path/s3cr3t?token=abc"
	// purposeWebhook is the vault purpose of a signing secret.
	purposeWebhook = "webhook-secret"
)

func hookInput(url string) service.WebhookInput {
	return service.WebhookInput{URL: &url, EventTypes: &[]string{"*"}}
}

// webhookCalls is each of the nine management use cases, by name.
func webhookCalls(w *world, tenantID, id string, in service.WebhookInput) map[string]func() error {
	return map[string]func() error{
		"create": func() error { _, _, err := w.Svc.CreateWebhook(ctx, tenantID, in, meta); return err },
		"get":    func() error { _, err := w.Svc.GetWebhook(ctx, tenantID, id); return err },
		"list": func() error {
			_, _, err := w.Svc.ListWebhooks(ctx, tenantID, service.PageRequest{Limit: 10})
			return err
		},
		"update": func() error { _, err := w.Svc.UpdateWebhook(ctx, tenantID, id, in, meta); return err },
		"delete": func() error { return w.Svc.DeleteWebhook(ctx, tenantID, id, meta) },
		"rotate": func() error { _, _, err := w.Svc.RotateWebhookSecret(ctx, tenantID, id, meta); return err },
		"test":   func() error { _, err := w.Svc.TestWebhook(ctx, tenantID, id, meta); return err },
		"deliveries": func() error {
			_, _, err := w.Svc.ListWebhookDeliveries(ctx, tenantID, id, "", service.PageRequest{Limit: 10})
			return err
		},
		"redeliver": func() error {
			_, err := w.Svc.RedeliverWebhook(ctx, tenantID, id, "some-delivery", meta)
			return err
		},
	}
}

func (w *world) hook(tenantID, url string) (*domain.WebhookEndpoint, string) {
	w.t.Helper()
	e, secret, err := w.Svc.CreateWebhook(ctx, tenantID, hookInput(url), meta)
	must(w.t, err)
	return e, secret
}

func (w *world) storedHook(tenantID, id string) *domain.WebhookEndpoint {
	w.t.Helper()
	e, err := w.Store.GetWebhookEndpoint(ctx, tenantID, id)
	must(w.t, err)
	return e
}

func TestWebhookLifecycle(t *testing.T) {
	w, _ := newHookWorld(t)
	for _, tenantID := range []string{w.tenant.ID, ""} {
		created, secret, err := w.Svc.CreateWebhook(ctx, tenantID, service.WebhookInput{
			URL: ptr("https://hooks.example/a"), Description: ptr("  siem  "),
			EventTypes: &[]string{"user.*", "session.revoked", "user.*"}}, meta)
		must(t, err)
		if !strings.HasPrefix(secret, "whsec_") || len(secret) < 49 {
			t.Fatalf("secret %q", secret)
		}
		if created.ID == "" || created.TenantID != tenantID || created.Status != domain.WebhookActive ||
			created.DisabledReason != "" || created.Description != "siem" ||
			!reflect.DeepEqual(created.EventTypes, []string{"user.*", "session.revoked"}) {
			t.Fatalf("created %+v", created)
		}
		got, err := w.Svc.GetWebhook(ctx, tenantID, created.ID)
		must(t, err)
		if service.ETag(got) != service.ETag(created) {
			t.Errorf("get %+v, created %+v", got, created)
		}
		list, info, err := w.Svc.ListWebhooks(ctx, tenantID, service.PageRequest{Limit: 10})
		must(t, err)
		if len(list) != 1 || info.Total != 1 || list[0].ID != created.ID || info.NextCursor != "" {
			t.Fatalf("list %v %+v", list, info)
		}

		m := meta
		m.IfMatch = service.WebhookETag(got)
		updated, err := w.Svc.UpdateWebhook(ctx, tenantID, created.ID, service.WebhookInput{
			URL: ptr("https://other.example/b"), Description: ptr("new"),
			EventTypes: &[]string{"*"}, Enabled: ptr(false)}, m)
		must(t, err)
		if updated.URL != "https://other.example/b" || updated.Description != "new" ||
			!reflect.DeepEqual(updated.EventTypes, []string{"*"}) || updated.Status != domain.WebhookDisabled ||
			updated.DisabledReason != domain.WebhookReasonAdmin || !updated.UpdatedAt.After(created.UpdatedAt) {
			t.Fatalf("updated %+v", updated)
		}
		if stored := w.storedHook(tenantID, created.ID); service.ETag(stored) != service.ETag(updated) {
			t.Errorf("stored %+v, updated %+v", stored, updated)
		}
		_, err = w.Svc.UpdateWebhook(ctx, tenantID, created.ID, service.WebhookInput{Description: ptr("stale")}, m)
		wantErr(t, err, service.ErrPreconditionFailed)

		rotated, second, err := w.Svc.RotateWebhookSecret(ctx, tenantID, created.ID, meta)
		must(t, err)
		until := w.Clock.Now().Add(24 * time.Hour)
		if second == secret || !strings.HasPrefix(second, "whsec_") || rotated.PreviousSecretUntil == nil ||
			!rotated.PreviousSecretUntil.Equal(until) || !rotated.UpdatedAt.After(updated.UpdatedAt) {
			t.Fatalf("rotated %+v", rotated)
		}

		must(t, w.Svc.DeleteWebhook(ctx, tenantID, created.ID, meta))
		_, err = w.Svc.GetWebhook(ctx, tenantID, created.ID)
		wantErr(t, err, domain.ErrNotFound)
	}

	e, _, err := w.Svc.CreateWebhook(ctx, w.tenant.ID, service.WebhookInput{
		URL: ptr("https://hooks.example/"), EventTypes: &[]string{"*"}, Enabled: ptr(false)}, meta)
	must(t, err)
	if e.Status != domain.WebhookDisabled || e.DisabledReason != domain.WebhookReasonAdmin {
		t.Errorf("created disabled: %+v", e)
	}
}

func TestWebhookListPages(t *testing.T) {
	w, _ := newHookWorld(t)
	for range 3 {
		w.hook(w.tenant.ID, "https://hooks.example/")
		w.Clock.Advance(time.Second)
	}
	first, info, err := w.Svc.ListWebhooks(ctx, w.tenant.ID, service.PageRequest{Limit: 2})
	must(t, err)
	if len(first) != 2 || info.Total != 3 || info.NextCursor == "" {
		t.Fatalf("first page %d %+v", len(first), info)
	}
	rest, last, err := w.Svc.ListWebhooks(ctx, w.tenant.ID, service.PageRequest{Limit: 2, Cursor: info.NextCursor})
	must(t, err)
	if len(rest) != 1 || last.NextCursor != "" || rest[0].ID == first[0].ID || rest[0].ID == first[1].ID {
		t.Fatalf("second page %d %+v", len(rest), last)
	}
	_, _, err = w.Svc.ListWebhooks(ctx, "", service.PageRequest{Limit: 2, Cursor: info.NextCursor})
	wantErr(t, err, domain.Invalid("cursor", ""))
}

// A secret that was rotated out is dropped by the first update after the
// overlap has ended, and kept by one before.
func TestWebhookUpdateDropsAnExpiredSecret(t *testing.T) {
	w, _ := newHookWorld(t)
	e, _ := w.hook(w.tenant.ID, "https://hooks.example/")
	_, _, err := w.Svc.RotateWebhookSecret(ctx, w.tenant.ID, e.ID, meta)
	must(t, err)
	update := func() *domain.WebhookEndpoint {
		t.Helper()
		_, err := w.Svc.UpdateWebhook(ctx, w.tenant.ID, e.ID, service.WebhookInput{Description: ptr("x")}, meta)
		must(t, err)
		return w.storedHook(w.tenant.ID, e.ID)
	}
	w.Clock.Advance(23 * time.Hour)
	if got := update(); got.PreviousSecret == "" || got.PreviousSecretUntil == nil {
		t.Fatal("dropped within the overlap")
	}
	w.Clock.Advance(time.Hour)
	if got := update(); got.PreviousSecret != "" || got.PreviousSecretUntil != nil || got.Secret == "" {
		t.Errorf("after the overlap: previous %q until %v", got.PreviousSecret, got.PreviousSecretUntil)
	}
}

// afterUpdate runs a hook right after an endpoint is written, as a delivery
// that finishes at that moment would.
type afterUpdate struct {
	store.Store
	hook func(*domain.WebhookEndpoint)
}

func (a *afterUpdate) UpdateWebhookEndpoint(ctx context.Context, e *domain.WebhookEndpoint, expect time.Time) error {
	if err := a.Store.UpdateWebhookEndpoint(ctx, e, expect); err != nil {
		return err
	}
	if a.hook != nil {
		a.hook(e)
	}
	return nil
}

// Enabling an endpoint that failures disabled clears them before it becomes
// active, so that the old count cannot disable it again at once.
func TestWebhookEnableClearsFailures(t *testing.T) {
	st := &afterUpdate{Store: memory.New()}
	env := testutil.NewEnv(t, st, hookOptions(&fakeSender{}))
	w := &world{Env: env, t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	e, _ := w.hook(w.tenant.ID, "https://hooks.example/")

	fail := func() bool {
		t.Helper()
		now := w.Clock.Now()
		disabled, err := st.RecordWebhookResult(ctx, w.tenant.ID, e.ID,
			store.WebhookResult{At: now, DisableIfFailingSince: now.Add(-24 * time.Hour), MinFailures: 5})
		must(t, err)
		return disabled
	}
	fail()
	w.Clock.Advance(25 * time.Hour)
	for range 4 {
		fail()
	}
	if got := w.storedHook(w.tenant.ID, e.ID); got.Status != domain.WebhookDisabled || got.DisabledReason != domain.WebhookReasonFailures {
		t.Fatalf("setup: %+v", got)
	}
	st.hook = func(*domain.WebhookEndpoint) {
		if fail() {
			t.Error("disabled again by the old count")
		}
	}
	got, err := w.Svc.UpdateWebhook(ctx, w.tenant.ID, e.ID, service.WebhookInput{Enabled: ptr(true)}, meta)
	must(t, err)
	if got.Status != domain.WebhookActive || got.DisabledReason != "" || got.ConsecutiveFailures != 0 || got.FailingSince != nil {
		t.Errorf("returned %+v", got)
	}
	if got := w.storedHook(w.tenant.ID, e.ID); got.Status != domain.WebhookActive || got.ConsecutiveFailures != 1 {
		t.Errorf("stored %+v", got)
	}

	// Enabling an endpoint that is already active keeps its failures.
	st.hook = nil
	_, err = w.Svc.UpdateWebhook(ctx, w.tenant.ID, e.ID, service.WebhookInput{Enabled: ptr(true)}, meta)
	must(t, err)
	if got := w.storedHook(w.tenant.ID, e.ID); got.ConsecutiveFailures != 1 {
		t.Errorf("an active endpoint lost its failures: %+v", got)
	}
}

func TestWebhookSecretIsSealed(t *testing.T) {
	w, _ := newHookWorld(t)
	a, secretA := w.hook(w.tenant.ID, "https://a.example/")
	b, _ := w.hook(w.tenant.ID, "https://b.example/")
	check := func(sealed, plain, id string) {
		t.Helper()
		for _, form := range []string{plain, strings.TrimPrefix(plain, "whsec_")} {
			for _, x := range []string{form, hex.EncodeToString([]byte(form)),
				base64.StdEncoding.EncodeToString([]byte(form)), base64.RawURLEncoding.EncodeToString([]byte(form))} {
				if sealed == "" || strings.Contains(sealed, x) {
					t.Fatalf("the stored secret %q shows the secret", sealed)
				}
			}
		}
		got, err := service.OpenWebhookSecret(w.Svc, purposeWebhook, id, sealed)
		if err != nil || string(got) != plain {
			t.Fatalf("open: %v", err)
		}
	}
	sealed := w.storedHook(w.tenant.ID, a.ID).Secret
	check(sealed, secretA, a.ID)
	// Copied into another endpoint's record, it cannot be opened.
	if _, err := service.OpenWebhookSecret(w.Svc, purposeWebhook, b.ID, sealed); err == nil {
		t.Error("another endpoint's secret opened")
	}
	_, next, err := w.Svc.RotateWebhookSecret(ctx, w.tenant.ID, a.ID, meta)
	must(t, err)
	got := w.storedHook(w.tenant.ID, a.ID)
	check(got.Secret, next, a.ID)
	check(got.PreviousSecret, secretA, a.ID)
}

func TestWebhookAuditHoldsNoSecret(t *testing.T) {
	logs, mu := &bytes.Buffer{}, &sync.Mutex{}
	w, f := newHookWorld(t)
	opt := service.Options{Issuer: "https://id.test", PBKDF2Iterations: 1000, SynchronousMail: true, Clock: w.Clock.Now}
	hookOptions(f)(&opt)
	svc, err := service.New(w.Store, testutil.KeyRing(t), w.Mail, opt,
		slog.New(slog.NewTextHandler(&lockedWriter{w: logs, mu: mu}, &slog.HandlerOptions{Level: slog.LevelDebug})))
	must(t, err)
	w.Svc = svc

	var secrets []string
	run := func(tenantID string) string {
		t.Helper()
		e, first := w.hook(tenantID, hookURL)
		secrets = append(secrets, first, w.storedHook(tenantID, e.ID).Secret)
		_, err := w.Svc.UpdateWebhook(ctx, tenantID, e.ID, service.WebhookInput{Description: ptr("x")}, meta)
		must(t, err)
		_, second, err := w.Svc.RotateWebhookSecret(ctx, tenantID, e.ID, meta)
		must(t, err)
		secrets = append(secrets, second, w.storedHook(tenantID, e.ID).Secret)
		must(t, w.Svc.DeleteWebhook(ctx, tenantID, e.ID, meta))
		return e.ID
	}
	clean := func(where, text string) {
		t.Helper()
		for _, s := range append([]string{"s3cr3t", "token=abc", "whsec_"}, secrets...) {
			if strings.Contains(text, s) {
				t.Errorf("%s holds %q: %s", where, s, text)
			}
		}
	}
	events := func(tenantID string) []*domain.AuditEvent {
		t.Helper()
		list, _, err := w.Store.ListAuditEvents(ctx, tenantID, store.AuditFilter{}, store.Page{Limit: 100})
		must(t, err)
		return list
	}

	id := run(w.tenant.ID)
	types := map[string]int{}
	for _, ev := range events(w.tenant.ID) {
		raw, err := json.Marshal(ev)
		must(t, err)
		clean("an audit event", string(raw))
		if !strings.HasPrefix(ev.Type, "webhook.") {
			continue
		}
		types[ev.Type]++
		if ev.TargetID != id || ev.Metadata["host"] != "hooks.example" {
			t.Errorf("%s: target %q, metadata %v", ev.Type, ev.TargetID, ev.Metadata)
		}
		if ev.Type == "webhook.updated" && ev.Metadata["status"] != domain.WebhookActive {
			t.Errorf("updated: metadata %v", ev.Metadata)
		}
	}
	want := map[string]int{"webhook.created": 1, "webhook.updated": 1, "webhook.secret_rotated": 1, "webhook.deleted": 1}
	if !reflect.DeepEqual(types, want) {
		t.Errorf("events %v", types)
	}

	before := len(events(w.tenant.ID))
	mu.Lock()
	clean("the log of the tenant run", logs.String())
	logs.Reset()
	mu.Unlock()
	global := run("")
	if n := len(events(w.tenant.ID)); n != before {
		t.Errorf("a server-wide change wrote %d tenant events", n-before)
	}
	if n := len(events("")); n != 0 {
		t.Errorf("a server-wide change wrote %d events without a tenant", n)
	}
	mu.Lock()
	text := logs.String()
	mu.Unlock()
	clean("the log", text)
	if n := strings.Count(text, `msg="server-wide webhook changed"`); n != 4 {
		t.Errorf("%d log lines: %s", n, text)
	}
	for _, x := range []string{"action=webhook.created", "action=webhook.updated", "action=webhook.secret_rotated",
		"action=webhook.deleted", "webhook_id=" + global, "host=hooks.example", "status=active"} {
		if !strings.Contains(text, x) {
			t.Errorf("the log lacks %q: %s", x, text)
		}
	}
}

func TestWebhookURLRules(t *testing.T) {
	w, _ := newHookWorld(t)
	kept, _ := w.hook(w.tenant.ID, "https://hooks.example/")
	refused := []string{
		"", "http://a.example/", "ftp://a.example/", "//a.example/x", "https:a.example", "https://",
		"https://:443/", "https://%ff.example/", "https://\uff11\uff12\uff17.0.0.1/", "https://b\u00fccher.example/",
		"https://user:pw@a.example/", "https://user@a.example/", "https://@a.example/",
		"https://a.example/#x", "https://a.example/#", "https://127.0.0.1/", "https://[::1]/",
		"https://[::ffff:127.0.0.1]/", "https://[fe80::1%25eth0]/", "https://10.1.2.3:8443/x",
		"https://169.254.169.254/latest", "https://hooks.example/" + strings.Repeat("a", 2048),
		"https://a.example:99999/", "https://a.example:0/", "https://a.example/\n", "https://a.exa\x00mple/",
	}
	for _, url := range refused {
		_, _, err := w.Svc.CreateWebhook(ctx, w.tenant.ID, hookInput(url), meta)
		wantInvalid(t, "create "+url, err, "url")
		_, err = w.Svc.UpdateWebhook(ctx, w.tenant.ID, kept.ID, service.WebhookInput{URL: &url}, meta)
		wantInvalid(t, "update "+url, err, "url")
	}
	_, _, err := w.Svc.CreateWebhook(ctx, w.tenant.ID, service.WebhookInput{EventTypes: &[]string{"*"}}, meta)
	wantInvalid(t, "create without url", err, "url")
	list, info, err := w.Svc.ListWebhooks(ctx, w.tenant.ID, service.PageRequest{Limit: 100})
	must(t, err)
	if info.Total != 1 || list[0].URL != "https://hooks.example/" {
		t.Errorf("stored %d endpoints", info.Total)
	}
}

func wantInvalid(t *testing.T, what string, err error, field string) {
	t.Helper()
	var de *domain.Error
	if !errors.As(err, &de) || de.Code != "validation_failed" || de.Details[field] == "" {
		t.Errorf("%s: %v", what, err)
	}
}

func TestWebhookFilters(t *testing.T) {
	w, _ := newHookWorld(t)
	kept, _ := w.hook(w.tenant.ID, "https://hooks.example/")
	many := func(n int) []string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf("t%d", i)
		}
		return out
	}
	for _, f := range [][]string{{"*"}, {"user.*"}, {"user.login.failed", "token.reuse_detected"}, many(50),
		{strings.Repeat("a", 100)}} {
		if err := service.ValidWebhookFilters(f); err != nil {
			t.Errorf("%q: %v", f, err)
		}
	}
	for _, f := range [][]string{{}, nil, many(51), {"User.*"}, {"user.*.failed"}, {"*.failed"}, {"user."},
		{""}, {"a b"}, {"user\n"}, {"**"}, {"*", "bad!"}, {strings.Repeat("a", 101)}} {
		_, _, err := w.Svc.CreateWebhook(ctx, w.tenant.ID, service.WebhookInput{URL: ptr("https://a.example/"), EventTypes: &f}, meta)
		wantInvalid(t, fmt.Sprintf("create %q", f), err, "event_types")
		_, err = w.Svc.UpdateWebhook(ctx, w.tenant.ID, kept.ID, service.WebhookInput{EventTypes: &f}, meta)
		wantInvalid(t, fmt.Sprintf("update %q", f), err, "event_types")
	}
	var de *domain.Error
	if err := service.ValidWebhookFilters([]string{strings.Repeat("a", 101)}); !errors.As(err, &de) ||
		!strings.Contains(de.Details["event_types"], "100 characters") {
		t.Errorf("a long filter: %v", err)
	}
	_, _, err := w.Svc.CreateWebhook(ctx, w.tenant.ID, service.WebhookInput{URL: ptr("https://a.example/")}, meta)
	wantInvalid(t, "create without event types", err, "event_types")
	for _, d := range []string{strings.Repeat("a", 201), "a\x00b", "a\nb"} {
		_, err := w.Svc.UpdateWebhook(ctx, w.tenant.ID, kept.ID, service.WebhookInput{Description: &d}, meta)
		wantInvalid(t, fmt.Sprintf("description %q", d), err, "description")
	}

	for _, c := range []struct {
		filter, typ string
		want        bool
	}{
		{"user.*", "user.login.failed", true}, {"user.*", "user.created", true},
		{"user.*", "user", false}, {"user.*", "users.created", false}, {"user.*", "user.", false},
		{"*", "anything.at.all", true},
		{"user.created", "user.created", true}, {"user.created", "user.created.again", false},
		{"user", "user.created", false},
	} {
		if got := service.WebhookMatches([]string{"nothing", c.filter}, c.typ); got != c.want {
			t.Errorf("%q matches %q: %v", c.filter, c.typ, got)
		}
	}
}

func TestWebhookLimit(t *testing.T) {
	w, _ := newHookWorld(t)
	other, _, _ := w.newTenant("globex")
	var last *domain.WebhookEndpoint
	for range 10 {
		last, _ = w.hook(w.tenant.ID, "https://hooks.example/")
	}
	_, _, err := w.Svc.CreateWebhook(ctx, w.tenant.ID, hookInput("https://hooks.example/"), meta)
	wantErr(t, err, domain.ErrWebhookLimitReached)
	w.hook(other.ID, "https://hooks.example/")
	for range 10 {
		w.hook("", "https://hooks.example/")
	}
	_, _, err = w.Svc.CreateWebhook(ctx, "", hookInput("https://hooks.example/"), meta)
	wantErr(t, err, domain.ErrWebhookLimitReached)
	must(t, w.Svc.DeleteWebhook(ctx, w.tenant.ID, last.ID, meta))
	w.hook(w.tenant.ID, "https://hooks.example/")
}

func TestWebhooksAreTenantScoped(t *testing.T) {
	t.Run("endpoints", func(t *testing.T) {
		w, _ := newHookWorld(t)
		b, _, _ := w.newTenant("globex")
		mine, _ := w.hook(w.tenant.ID, "https://a.example/")
		global, _ := w.hook("", "https://s.example/")
		in := hookInput("https://evil.example/")
		refused := func(what, tenantID, id string, names ...string) {
			t.Helper()
			calls := webhookCalls(w, tenantID, id, in)
			for _, name := range names {
				wantNotFound := calls[name]()
				if !errors.Is(wantNotFound, domain.ErrNotFound) {
					t.Errorf("%s: %s: %v", what, name, wantNotFound)
				}
			}
		}
		byID := []string{"get", "update", "delete", "rotate"}
		refused("another tenant", b.ID, mine.ID, byID...)
		refused("server-wide scope", "", mine.ID, byID...)
		refused("a server-wide endpoint under a tenant", w.tenant.ID, global.ID, byID...)
		refused("unknown tenant", "no-such-tenant", mine.ID, append(byID, "list", "create")...)

		for tenantID, want := range map[string][]string{b.ID: {}, w.tenant.ID: {mine.ID}, "": {global.ID}} {
			list, info, err := w.Svc.ListWebhooks(ctx, tenantID, service.PageRequest{Limit: 10})
			must(t, err)
			ids := []string{}
			for _, e := range list {
				ids = append(ids, e.ID)
			}
			if !reflect.DeepEqual(ids, want) || info.Total != len(want) {
				t.Errorf("list %q: %v, want %v", tenantID, ids, want)
			}
		}
		for _, e := range []*domain.WebhookEndpoint{mine, global} {
			if got := w.storedHook(e.TenantID, e.ID); service.ETag(got) != service.ETag(e) {
				t.Errorf("changed: %+v", got)
			}
		}
	})

	// setup makes an endpoint that has one delivered event of the first tenant.
	setup := func(t *testing.T, tenantOf func(*world) string) (*world, *domain.WebhookEndpoint, *domain.WebhookDelivery) {
		w, _ := newHookWorld(t)
		e, _ := w.pokeHook(tenantOf(w))
		w.emit()
		w.pass()
		d := w.only(e)
		if d.State != domain.DeliveryDelivered {
			t.Fatalf("setup: %+v", d)
		}
		return w, e, d
	}
	refused := func(t *testing.T, w *world, what, tenantID, endpointID, deliveryID string) {
		t.Helper()
		if list, info, err := w.Svc.ListWebhookDeliveries(ctx, tenantID, endpointID, "", service.PageRequest{Limit: 10}); !errors.Is(err, domain.ErrNotFound) || len(list) != 0 || info.Total != 0 {
			t.Errorf("%s: list: %d, %v", what, len(list), err)
		}
		if _, err := w.Svc.TestWebhook(ctx, tenantID, endpointID, meta); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("%s: test: %v", what, err)
		}
		if _, err := w.Svc.RedeliverWebhook(ctx, tenantID, endpointID, deliveryID, meta); !errors.Is(err, domain.ErrNotFound) {
			t.Errorf("%s: redeliver: %v", what, err)
		}
	}
	t.Run("deliveries", func(t *testing.T) {
		w, e, d := setup(t, func(w *world) string { return w.tenant.ID })
		b, _, _ := w.newTenant("globex")
		refused(t, w, "another tenant", b.ID, e.ID, d.ID)
		refused(t, w, "server-wide scope", "", e.ID, d.ID)
		refused(t, w, "unknown tenant", "no-such-tenant", e.ID, d.ID)
		// The caller's own endpoint does not open another one's delivery.
		for _, tenantID := range []string{w.tenant.ID, b.ID, ""} {
			own, _ := w.pokeHook(tenantID)
			_, err := w.Svc.RedeliverWebhook(ctx, tenantID, own.ID, d.ID, meta)
			wantErr(t, err, domain.ErrNotFound)
		}
		if got := w.only(e); !reflect.DeepEqual(got, d) {
			t.Errorf("changed: %+v", got)
		}
	})
	t.Run("server_wide_deliveries", func(t *testing.T) {
		w, e, d := setup(t, func(*world) string { return "" })
		if !strings.Contains(d.Payload, w.tenant.ID) {
			t.Fatal("setup: not an event of the tenant")
		}
		refused(t, w, "the tenant of the event", w.tenant.ID, e.ID, d.ID)
		own, _ := w.pokeHook(w.tenant.ID)
		_, err := w.Svc.RedeliverWebhook(ctx, w.tenant.ID, own.ID, d.ID, meta)
		wantErr(t, err, domain.ErrNotFound)
		if got := w.only(e); !reflect.DeepEqual(got, d) {
			t.Errorf("changed: %+v", got)
		}
		list, _, err := w.Svc.ListWebhookDeliveries(ctx, "", e.ID, "", service.PageRequest{Limit: 10})
		must(t, err)
		if len(list) != 1 || list[0].ID != d.ID {
			t.Errorf("the root administrator sees %d deliveries", len(list))
		}
	})
}

func TestWebhookTestEvent(t *testing.T) {
	w, f := newHookWorld(t)
	for _, tenantID := range []string{w.tenant.ID, ""} {
		e, secret := w.pokeHook(tenantID) // its filter does not pass webhook.test
		bystander, _ := w.hook(tenantID, "https://hooks.example/")
		w.pass()
		m := meta
		m.ActorType, m.ActorID = "user", "admin-1"
		sent := len(f.sent())
		d, err := w.Svc.TestWebhook(ctx, tenantID, e.ID, m)
		must(t, err)
		if left := w.outbox(); len(left) != 0 {
			t.Errorf("%d events in the outbox", len(left))
		}
		now := w.Clock.Now()
		if d.State != domain.DeliveryPending || d.EventType != "webhook.test" || d.ID == "" || d.EventID == "" || d.ID == d.EventID ||
			!d.NextAttemptAt.Equal(now) || !d.ExpiresAt.Equal(now.Add(7*24*time.Hour)) || !reflect.DeepEqual(d, w.only(e)) {
			t.Fatalf("delivery %+v, stored %+v", d, w.only(e))
		}
		want, err := json.Marshal(service.AuditLine{ID: d.EventID, Type: "webhook.test", CreatedAt: now.Format("2006-01-02T15:04:05.000Z"),
			TenantID: tenantID, ActorType: "user", ActorID: "admin-1", TargetID: e.ID, Metadata: map[string]string{}})
		must(t, err)
		if d.Payload != string(want) {
			t.Errorf("payload\n got %s\nwant %s", d.Payload, want)
		}
		if n := w.pass(); n != 1 {
			t.Fatalf("%d attempts, want 1", n)
		}
		r := f.sent()[sent]
		if !webhook.Verify([]byte(secret), r.Header["Chabi-Signature"], r.Body, w.Clock.Now(), time.Minute) ||
			r.Header["Chabi-Event-Type"] != "webhook.test" || !strings.Contains(string(r.Body), `"type":"webhook.test"`) {
			t.Errorf("request %+v", r)
		}
		for _, d := range w.deliveriesOf(bystander) {
			if d.EventType == "webhook.test" {
				t.Error("another endpoint got the test event")
			}
		}
		_, err = w.Svc.UpdateWebhook(ctx, tenantID, e.ID, service.WebhookInput{Enabled: ptr(false)}, meta)
		must(t, err)
		_, err = w.Svc.TestWebhook(ctx, tenantID, e.ID, meta)
		wantErr(t, err, domain.ErrWebhookDisabled)
		w.only(e)
		must(t, w.Svc.DeleteWebhook(ctx, tenantID, bystander.ID, meta))
		w.pass()
	}
}

func TestWebhookDeliveryList(t *testing.T) {
	w, f := newHookWorld(t)
	e, _ := w.pokeHook(w.tenant.ID)
	other, _ := w.pokeHook(w.tenant.ID)
	var newest []string
	for i := range 5 {
		w.Clock.Advance(time.Second)
		ev := w.emit()
		f.answer(webhook.Result{})
		if i%2 == 1 {
			f.answer(unavailable)
		}
		w.pass()
		newest = append([]string{ev.ID}, newest...)
	}
	list := func(state string, req service.PageRequest) ([]string, service.PageInfo) {
		t.Helper()
		items, info, err := w.Svc.ListWebhookDeliveries(ctx, w.tenant.ID, e.ID, state, req)
		must(t, err)
		ids := []string{}
		for _, d := range items {
			if d.EndpointID != e.ID || d.Payload == "" || state != "" && d.State != state {
				t.Errorf("state %q lists %+v", state, d)
			}
			ids = append(ids, d.EventID)
		}
		return ids, info
	}
	if got, info := list("", service.PageRequest{Limit: 10}); !slices.Equal(got, newest) || info.Total != 5 || info.NextCursor != "" {
		t.Errorf("all: %v %+v, want %v", got, info, newest)
	}
	var walked []string
	cursor := ""
	for range 5 {
		got, info := list("", service.PageRequest{Limit: 2, Cursor: cursor})
		walked = append(walked, got...)
		if info.Total != 5 {
			t.Errorf("total %d", info.Total)
		}
		if cursor = info.NextCursor; cursor == "" {
			break
		}
	}
	if !slices.Equal(walked, newest) {
		t.Errorf("walked %v, want %v", walked, newest)
	}
	if got, info := list("pending", service.PageRequest{Limit: 10}); !slices.Equal(got, []string{newest[1], newest[3]}) || info.Total != 2 {
		t.Errorf("pending: %v %+v", got, info)
	}
	if got, _ := list("failed", service.PageRequest{Limit: 10}); len(got) != 0 {
		t.Errorf("failed: %v", got)
	}
	got, info := list("delivered", service.PageRequest{Limit: 1})
	if !slices.Equal(got, newest[:1]) || info.Total != 3 || info.NextCursor == "" {
		t.Errorf("delivered: %v %+v", got, info)
	}
	for _, x := range []struct{ endpointID, state string }{{e.ID, "pending"}, {e.ID, ""}, {other.ID, "delivered"}} {
		_, _, err := w.Svc.ListWebhookDeliveries(ctx, w.tenant.ID, x.endpointID, x.state, service.PageRequest{Limit: 1, Cursor: info.NextCursor})
		wantInvalid(t, "a cursor of another list", err, "cursor")
	}
	_, _, err := w.Svc.ListWebhookDeliveries(ctx, w.tenant.ID, e.ID, "banana", service.PageRequest{Limit: 1})
	wantInvalid(t, "state banana", err, "state")
}

func TestRedeliver(t *testing.T) {
	w, f := newHookWorld(t)
	e, _ := w.pokeHook(w.tenant.ID)
	w.emit()
	f.answer(unavailable)
	w.dispatchAll()
	d := w.only(e)
	redeliver := func() (*domain.WebhookDelivery, error) {
		return w.Svc.RedeliverWebhook(ctx, w.tenant.ID, e.ID, d.ID, meta)
	}
	_, err := redeliver()
	wantErr(t, err, domain.ErrConflict)
	for w.only(e).State == domain.DeliveryPending {
		w.deliverAll()
		w.Clock.Advance(6 * time.Hour)
	}
	// More than a day of failures disabled the endpoint.
	_, err = redeliver()
	wantErr(t, err, domain.ErrWebhookDisabled)
	if got := w.only(e); got.State != domain.DeliveryFailed {
		t.Fatalf("a disabled endpoint: %+v", got)
	}
	_, err = w.Svc.UpdateWebhook(ctx, w.tenant.ID, e.ID, service.WebhookInput{Enabled: ptr(true)}, meta)
	must(t, err)

	f.answer(webhook.Result{})
	for _, from := range []string{domain.DeliveryFailed, domain.DeliveryDelivered} {
		if got := w.only(e); got.State != from {
			t.Fatalf("state %s, want %s", got.State, from)
		}
		now := w.Clock.Now()
		got, err := redeliver()
		must(t, err)
		if got.ID != d.ID || got.EventID != d.EventID || got.State != domain.DeliveryPending || got.Attempts != 0 ||
			!got.NextAttemptAt.Equal(now) || got.FinishedAt != nil || !got.ExpiresAt.Equal(now.Add(7*24*time.Hour)) {
			t.Errorf("from %s: %+v", from, got)
		}
		_, err = redeliver()
		wantErr(t, err, domain.ErrConflict)
		sent := len(f.sent())
		if n := w.pass(); n != 1 {
			t.Fatalf("from %s: %d attempts", from, n)
		}
		if r := f.sent()[sent]; r.Header["Chabi-Delivery-Id"] != d.ID || r.Header["Chabi-Event-Id"] != d.EventID ||
			r.Header["Chabi-Delivery-Attempt"] != "1" || !strings.Contains(string(r.Body), d.Payload) {
			t.Errorf("from %s: sent %+v", from, r.Header)
		}
	}
	_, err = w.Svc.RedeliverWebhook(ctx, w.tenant.ID, e.ID, "no-such-delivery", meta)
	wantErr(t, err, domain.ErrNotFound)
}

// A tenant cannot learn from its deliveries whether a name exists on the
// operator's network: a name that does not resolve and one that resolves to an
// address that may not be called read the same. The log keeps them apart.
func TestWebhookAddressReasonIsMerged(t *testing.T) {
	logs, mu := &bytes.Buffer{}, &sync.Mutex{}
	w, f := newHookWorld(t)
	opt := service.Options{Issuer: "https://id.test", PBKDF2Iterations: 1000, SynchronousMail: true, Clock: w.Clock.Now}
	hookOptions(f)(&opt)
	svc, err := service.New(w.Store, testutil.KeyRing(t), w.Mail, opt,
		slog.New(slog.NewTextHandler(&lockedWriter{w: logs, mu: mu}, nil)))
	must(t, err)
	w.Svc = svc
	for _, x := range []struct{ tenantID, reason, want string }{
		{w.tenant.ID, webhook.ReasonDNS, webhook.ReasonDNS},
		{w.tenant.ID, webhook.ReasonBlockedAddress, webhook.ReasonDNS},
		{"", webhook.ReasonDNS, webhook.ReasonDNS},
		{"", webhook.ReasonBlockedAddress, webhook.ReasonBlockedAddress},
	} {
		e, _ := w.pokeHook(x.tenantID)
		w.emit()
		f.answer(webhook.Result{Reason: x.reason})
		for w.pass(); ; w.pass() {
			list, _, err := w.Svc.ListWebhookDeliveries(ctx, x.tenantID, e.ID, "", service.PageRequest{Limit: 10})
			must(t, err)
			if len(list) != 1 || list[0].LastError != x.want {
				t.Fatalf("%+v: %d deliveries, %+v", x, len(list), list[0])
			}
			if list[0].State != domain.DeliveryPending {
				break
			}
			must(t, w.Store.ClearWebhookFailures(ctx, x.tenantID, e.ID)) // stay active
			w.Clock.Advance(6 * time.Hour)
		}
		again, err := w.Svc.RedeliverWebhook(ctx, x.tenantID, e.ID, w.only(e).ID, meta)
		must(t, err)
		if again.State != domain.DeliveryPending || again.LastError != x.want {
			t.Errorf("%+v: send again answers %+v", x, again)
		}
		must(t, w.Svc.DeleteWebhook(ctx, x.tenantID, e.ID, meta))
	}
	mu.Lock()
	defer mu.Unlock()
	for _, x := range []string{"reason=blocked_address", "reason=dns", "tenant_id=" + w.tenant.ID} {
		if !strings.Contains(logs.String(), x) {
			t.Errorf("the log lacks %q", x)
		}
	}
	for _, x := range []string{"s3cr3t", "token=abc", "whsec_", "v1="} {
		if strings.Contains(logs.String(), x) {
			t.Errorf("the log holds %q", x)
		}
	}
}

// recordFailure records a failed delivery as the worker would.
func (w *world) recordFailure(st store.Store, tenantID, id string) (disabled bool) {
	w.t.Helper()
	now := w.Clock.Now()
	disabled, err := st.RecordWebhookResult(ctx, tenantID, id,
		store.WebhookResult{At: now, DisableIfFailingSince: now.Add(-24 * time.Hour), MinFailures: 5})
	must(w.t, err)
	return disabled
}

// The entity tag covers what an administrator set, not what deliveries count,
// so a delivery between a read and an update does not refuse the update.
func TestWebhookETag(t *testing.T) {
	w, _ := newHookWorld(t)
	e, _ := w.hook(w.tenant.ID, "https://hooks.example/")
	got, err := w.Svc.GetWebhook(ctx, w.tenant.ID, e.ID)
	must(t, err)
	m := meta
	m.IfMatch = service.WebhookETag(got)
	if m.IfMatch != service.WebhookETag(e) {
		t.Error("the tag of a new endpoint differs from the tag of its read")
	}

	w.Clock.Advance(time.Second)
	w.recordFailure(w.Store, w.tenant.ID, e.ID)
	if tag := service.WebhookETag(w.storedHook(w.tenant.ID, e.ID)); tag != m.IfMatch {
		t.Error("a failed delivery changed the tag")
	}
	_, err = w.Store.RecordWebhookResult(ctx, w.tenant.ID, e.ID, store.WebhookResult{Success: true, At: w.Clock.Now()})
	must(t, err)
	w.recordFailure(w.Store, w.tenant.ID, e.ID)
	_, err = w.Svc.UpdateWebhook(ctx, w.tenant.ID, e.ID, service.WebhookInput{Description: ptr("mine")}, m)
	must(t, err)

	// That edit changed the tag.
	_, err = w.Svc.UpdateWebhook(ctx, w.tenant.ID, e.ID, service.WebhookInput{Description: ptr("stale")}, m)
	wantErr(t, err, service.ErrPreconditionFailed)
	if got := w.storedHook(w.tenant.ID, e.ID); got.Description != "mine" {
		t.Errorf("description %q", got.Description)
	}

	// Every configuration field is in the tag.
	base := w.storedHook(w.tenant.ID, e.ID)
	later := base.UpdatedAt.Add(time.Hour)
	for name, change := range map[string]func(*domain.WebhookEndpoint){
		"id":                    func(e *domain.WebhookEndpoint) { e.ID = "x" },
		"tenant":                func(e *domain.WebhookEndpoint) { e.TenantID = "x" },
		"url":                   func(e *domain.WebhookEndpoint) { e.URL = "x" },
		"description":           func(e *domain.WebhookEndpoint) { e.Description = "x" },
		"event types":           func(e *domain.WebhookEndpoint) { e.EventTypes = []string{"x"} },
		"status":                func(e *domain.WebhookEndpoint) { e.Status = domain.WebhookDisabled },
		"disabled reason":       func(e *domain.WebhookEndpoint) { e.DisabledReason = "x" },
		"previous secret until": func(e *domain.WebhookEndpoint) { e.PreviousSecretUntil = &later },
		"created":               func(e *domain.WebhookEndpoint) { e.CreatedAt = later },
		"updated":               func(e *domain.WebhookEndpoint) { e.UpdatedAt = later },
	} {
		changed := *base
		change(&changed)
		if service.WebhookETag(&changed) == service.WebhookETag(base) {
			t.Errorf("%s is not in the tag", name)
		}
	}
}

// A secret sealed under another key cannot sign anything, so rotation does not
// keep it.
func TestWebhookRotationDropsAnUnreadableSecret(t *testing.T) {
	w, f := newHookWorld(t)
	e, _ := w.hook(w.tenant.ID, "https://hooks.example/")
	env := testutil.NewEnv(t, w.Store, func(o *service.Options) {
		hookOptions(f)(o)
		o.WebhookKey = []byte("another key, 32 bytes long......")
		o.Clock = w.Clock.Now
	})
	got, secret, err := env.Svc.RotateWebhookSecret(ctx, w.tenant.ID, e.ID, meta)
	must(t, err)
	stored := w.storedHook(w.tenant.ID, e.ID)
	for _, x := range []*domain.WebhookEndpoint{got, stored} {
		if x.PreviousSecret != "" || x.PreviousSecretUntil != nil {
			t.Errorf("kept a secret that cannot be opened: %q until %v", x.PreviousSecret, x.PreviousSecretUntil)
		}
	}
	if plain, err := service.OpenWebhookSecret(env.Svc, purposeWebhook, e.ID, stored.Secret); err != nil || string(plain) != secret {
		t.Errorf("the new secret: %v", err)
	}
}

// secretsOf opens the current and the previous secret of a stored endpoint.
func (w *world) secretsOf(id string) (current, previous string) {
	w.t.Helper()
	e := w.storedHook(w.tenant.ID, id)
	open := func(sealed string) string {
		w.t.Helper()
		plain, err := service.OpenWebhookSecret(w.Svc, purposeWebhook, id, sealed)
		must(w.t, err)
		return string(plain)
	}
	return open(e.Secret), open(e.PreviousSecret)
}

// There is one previous slot: a second rotation within the overlap drops the
// oldest secret and restarts the overlap.
func TestWebhookSecondRotation(t *testing.T) {
	w, _ := newHookWorld(t)
	e, _ := w.hook(w.tenant.ID, "https://hooks.example/")
	_, first, err := w.Svc.RotateWebhookSecret(ctx, w.tenant.ID, e.ID, meta)
	must(t, err)
	w.Clock.Advance(time.Hour)
	got, second, err := w.Svc.RotateWebhookSecret(ctx, w.tenant.ID, e.ID, meta)
	must(t, err)
	if current, previous := w.secretsOf(e.ID); current != second || previous != first {
		t.Error("want the second secret, then the first")
	}
	if got.PreviousSecretUntil == nil || !got.PreviousSecretUntil.Equal(w.Clock.Now().Add(24*time.Hour)) {
		t.Errorf("overlap until %v", got.PreviousSecretUntil)
	}
}

// readTogether holds the first two reads of an endpoint until both are made,
// so that two writes start from the same record.
type readTogether struct {
	store.Store
	armed atomic.Bool
	reads atomic.Int32
	both  sync.WaitGroup
}

func (r *readTogether) GetWebhookEndpoint(ctx context.Context, tenantID, id string) (*domain.WebhookEndpoint, error) {
	e, err := r.Store.GetWebhookEndpoint(ctx, tenantID, id)
	if r.armed.Load() && r.reads.Add(1) <= 2 {
		r.both.Done()
		r.both.Wait()
	}
	return e, err
}

// Of two rotations at once neither secret is lost: the one that writes second
// reads again, and keeps the other's as the previous secret.
func TestWebhookConcurrentRotations(t *testing.T) {
	st := &readTogether{Store: memory.New()}
	env := testutil.NewEnv(t, st, hookOptions(&fakeSender{}))
	w := &world{Env: env, t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	e, _ := w.hook(w.tenant.ID, "https://hooks.example/")

	st.both.Add(2)
	st.armed.Store(true)
	var secrets [2]string
	var errs [2]error
	var done sync.WaitGroup
	for i := range secrets {
		done.Add(1)
		go func() {
			defer done.Done()
			_, secrets[i], errs[i] = w.Svc.RotateWebhookSecret(ctx, w.tenant.ID, e.ID, meta)
		}()
	}
	done.Wait()
	st.armed.Store(false)
	must(t, errs[0])
	must(t, errs[1])
	current, previous := w.secretsOf(e.ID)
	got, want := []string{current, previous}, []string{secrets[0], secrets[1]}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Error("a rotation was overwritten")
	}
}

// Failures at the old address must not count against a new one.
func TestWebhookURLChangeClearsFailures(t *testing.T) {
	st := &afterUpdate{Store: memory.New()}
	env := testutil.NewEnv(t, st, hookOptions(&fakeSender{}))
	w := &world{Env: env, t: t}
	w.tenant, w.app, w.secret = w.newTenant("acme")
	e, _ := w.hook(w.tenant.ID, "https://hooks.example/")
	// Four failures over more than a day: one more would disable it.
	w.recordFailure(st, w.tenant.ID, e.ID)
	w.Clock.Advance(25 * time.Hour)
	for range 3 {
		w.recordFailure(st, w.tenant.ID, e.ID)
	}

	got, err := w.Svc.UpdateWebhook(ctx, w.tenant.ID, e.ID,
		service.WebhookInput{URL: ptr("https://hooks.example/"), Description: ptr("same address")}, meta)
	must(t, err)
	if stored := w.storedHook(w.tenant.ID, e.ID); got.ConsecutiveFailures != 4 || got.FailingSince == nil ||
		stored.ConsecutiveFailures != 4 || stored.FailingSince == nil {
		t.Fatalf("an unchanged URL cleared the failures: %+v", stored)
	}

	st.hook = func(*domain.WebhookEndpoint) {
		if w.recordFailure(st.Store, w.tenant.ID, e.ID) {
			t.Error("disabled by the failures of the old URL")
		}
	}
	got, err = w.Svc.UpdateWebhook(ctx, w.tenant.ID, e.ID, service.WebhookInput{URL: ptr("https://new.example/")}, meta)
	must(t, err)
	if got.ConsecutiveFailures != 0 || got.FailingSince != nil {
		t.Errorf("returned %+v", got)
	}
	if stored := w.storedHook(w.tenant.ID, e.ID); stored.Status != domain.WebhookActive || stored.ConsecutiveFailures != 1 {
		t.Errorf("stored %+v", stored)
	}
}

// The log line of a server-wide endpoint carries the metadata that the audit
// event of a tenant's would.
func TestWebhookServerWideLogHasMetadata(t *testing.T) {
	logs := &bytes.Buffer{}
	svc, err := service.New(memory.New(), testutil.KeyRing(t), nil,
		service.Options{Issuer: "https://id.test", WebhookKey: webhookKey},
		slog.New(slog.NewTextHandler(logs, nil)))
	must(t, err)
	logs.Reset()
	service.AuditWebhook(svc, ctx, &domain.WebhookEndpoint{ID: "w1", URL: hookURL}, "webhook.disabled",
		service.Meta{ActorType: "system"}, map[string]string{"reason": domain.WebhookReasonFailures})
	text := logs.String()
	for _, x := range []string{"action=webhook.disabled", "reason=failures", "host=hooks.example"} {
		if !strings.Contains(text, x) {
			t.Errorf("the log lacks %q: %s", x, text)
		}
	}
	if strings.Contains(text, "s3cr3t") || strings.Contains(text, "token=abc") {
		t.Errorf("the log holds the URL: %s", text)
	}
}
