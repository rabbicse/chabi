package service_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/internal/webhook"
)

// testEvent is the type of the events that emit makes. The endpoints of these
// tests want only it, so they get nothing from the setup.
const testEvent = "user.poked"

var unavailable = webhook.Result{Status: 503, Reason: webhook.ReasonStatus}

// emit puts one event in the tenant's trail and in the outbox.
func (w *world) emit() *domain.AuditEvent {
	w.t.Helper()
	now := w.Clock.Now()
	e := &domain.AuditEvent{ID: security.NewID(), TenantID: w.tenant.ID, Type: testEvent, ActorType: "user", CreatedAt: now}
	payload, err := json.Marshal(service.NewAuditLine(e))
	must(w.t, err)
	must(w.t, w.Store.AppendAuditEventWithOutbox(ctx, e, &domain.WebhookEvent{ID: e.ID, TenantID: e.TenantID, Type: e.Type,
		Payload: string(payload), CreatedAt: now, ExpiresAt: now.Add(7 * 24 * time.Hour)}))
	return e
}

// pokeHook is an active endpoint that wants only the events of emit.
func (w *world) pokeHook(tenantID string) (*domain.WebhookEndpoint, string) {
	w.t.Helper()
	e, secret, err := w.Svc.CreateWebhook(ctx, tenantID, service.WebhookInput{URL: ptr(hookURL), EventTypes: &[]string{testEvent}}, meta)
	must(w.t, err)
	return e, secret
}

// deliverAll sends until nothing is due, and returns how many attempts were
// recorded.
func (w *world) deliverAll() int {
	w.t.Helper()
	total := 0
	for {
		n, err := w.Svc.DeliverWebhooks(ctx)
		must(w.t, err)
		if n == 0 {
			return total
		}
		total += n
	}
}

func (w *world) pass() int {
	w.t.Helper()
	w.dispatchAll()
	return w.deliverAll()
}

// only returns the single delivery of e.
func (w *world) only(e *domain.WebhookEndpoint) *domain.WebhookDelivery {
	w.t.Helper()
	list := w.deliveriesOf(e)
	if len(list) != 1 {
		w.t.Fatalf("%d deliveries, want 1", len(list))
	}
	return list[0]
}

// waitSent waits until f has n requests.
func waitSent(t *testing.T, f *fakeSender, n int) {
	t.Helper()
	for range 5000 {
		if len(f.sent()) >= n {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("%d requests after 5 seconds, want %d", len(f.sent()), n)
}

func TestDeliveryIsSigned(t *testing.T) {
	w, f := newHookWorld(t)
	e, secret := w.pokeHook(w.tenant.ID)
	w.Clock.Advance(3 * time.Hour) // not the wall clock
	ev := w.emit()
	if n := w.pass(); n != 1 {
		t.Fatalf("%d attempts, want 1", n)
	}
	r, d := f.sent()[0], w.only(e)
	signature := r.Header["Chabi-Signature"]
	want := map[string]string{
		"Content-Type": "application/json", "User-Agent": "Chabi-Webhooks", "Chabi-Event-Id": ev.ID,
		"Chabi-Event-Type": testEvent, "Chabi-Delivery-Id": d.ID, "Chabi-Delivery-Attempt": "1", "Chabi-Signature": signature,
	}
	if !reflect.DeepEqual(r.Header, want) || r.URL != hookURL {
		t.Errorf("sent to %s: %v", r.URL, r.Header)
	}
	if !webhook.Verify([]byte(secret), signature, r.Body, w.Clock.Now(), 5*time.Minute) {
		t.Error("the signature does not verify with the secret that create returned")
	}
	if !strings.HasPrefix(signature, "t="+strconv.FormatInt(w.Clock.Now().Unix(), 10)+",") || strings.Count(signature, "v1=") != 1 {
		t.Errorf("signature %q", signature)
	}
	if want := `{"version":1,"delivery_id":"` + d.ID + `","event":` + d.Payload + `}`; string(r.Body) != want {
		t.Errorf("body\n got %s\nwant %s", r.Body, want)
	}
	now := w.Clock.Now()
	if d.State != domain.DeliveryDelivered || d.Attempts != 1 || d.LastStatus != 200 || d.LastError != "" ||
		d.FinishedAt == nil || !d.FinishedAt.Equal(now) || !d.ExpiresAt.Equal(now.Add(7*24*time.Hour)) {
		t.Errorf("delivery %+v", d)
	}
	if got := w.storedHook(w.tenant.ID, e.ID); got.LastSuccessAt == nil || !got.LastSuccessAt.Equal(now) {
		t.Errorf("endpoint %+v", got)
	}
}

func TestRotationSignsWithBothSecrets(t *testing.T) {
	w, f := newHookWorld(t)
	e, first := w.pokeHook(w.tenant.ID)
	_, second, err := w.Svc.RotateWebhookSecret(ctx, w.tenant.ID, e.ID, meta)
	must(t, err)
	check := func(when string, secrets ...string) {
		t.Helper()
		w.emit()
		if n := w.pass(); n != 1 {
			t.Fatalf("%s: %d attempts", when, n)
		}
		sent := f.sent()
		r := sent[len(sent)-1]
		var keys [][]byte
		for _, s := range secrets {
			keys = append(keys, []byte(s))
		}
		if got := r.Header["Chabi-Signature"]; got != webhook.Signature(keys, w.Clock.Now(), r.Body) {
			t.Errorf("%s: signature %s", when, got)
		}
	}
	check("after the rotation", second, first)
	w.Clock.Advance(24*time.Hour - time.Millisecond)
	check("at the end of the overlap", second, first)
	w.Clock.Advance(time.Millisecond)
	check("after the overlap", second)

	// A previous secret that does not open is left out.
	_, third, err := w.Svc.RotateWebhookSecret(ctx, w.tenant.ID, e.ID, meta)
	must(t, err)
	stored := w.storedHook(w.tenant.ID, e.ID)
	stored.PreviousSecret = "damaged"
	must(t, w.Store.UpdateWebhookEndpoint(ctx, stored, time.Time{}))
	check("with a damaged previous secret", third)
}

func TestDeliveryIsRetriedUntilTheCap(t *testing.T) {
	// Each wait is made a tenth longer, so the schedule goes through the jitter.
	setup := func(t *testing.T) (*world, *fakeSender, *domain.WebhookEndpoint) {
		f := &fakeSender{}
		w := newWorld(t, func(o *service.Options) {
			hookOptions(f)(o)
			o.WebhookJitter = func(d time.Duration) time.Duration { return d + d/10 }
		})
		e, _ := w.pokeHook(w.tenant.ID)
		w.emit()
		return w, f, e
	}
	t.Run("cap", func(t *testing.T) {
		w, f, e := setup(t)
		f.answer(unavailable)
		w.pass()
		waits := []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 2 * time.Hour,
			4 * time.Hour, 4 * time.Hour, 6 * time.Hour, 6 * time.Hour}
		for i, wait := range waits {
			wait += wait / 10
			d := w.only(e)
			if d.State != domain.DeliveryPending || d.Attempts != i+1 || !d.NextAttemptAt.Equal(w.Clock.Now().Add(wait)) ||
				d.LastStatus != 503 || d.LastError != "status" || d.FinishedAt != nil || len(f.sent()) != i+1 {
				t.Fatalf("after attempt %d (%d sent): %+v", i+1, len(f.sent()), d)
			}
			w.Clock.Advance(wait - time.Millisecond)
			if n := w.pass(); n != 0 {
				t.Fatalf("attempt %d came early", i+2)
			}
			w.Clock.Advance(time.Millisecond)
			if n := w.pass(); n != 1 {
				t.Fatalf("attempt %d was not made in time", i+2)
			}
			if got := f.sent()[i+1].Header["Chabi-Delivery-Attempt"]; got != strconv.Itoa(i+2) {
				t.Errorf("attempt %d says it is %s", i+2, got)
			}
		}
		now, d := w.Clock.Now(), w.only(e)
		if d.State != domain.DeliveryFailed || d.Attempts != 10 || d.LastStatus != 503 || d.LastError != "status" ||
			d.FinishedAt == nil || !d.FinishedAt.Equal(now) || !d.ExpiresAt.Equal(now.Add(30*24*time.Hour)) {
			t.Fatalf("after the last attempt: %+v", d)
		}
		w.Clock.Advance(48 * time.Hour)
		if n := w.pass(); n != 0 || len(f.sent()) != 10 {
			t.Errorf("sent again after the cap: %d requests", len(f.sent()))
		}
	})
	t.Run("third time lucky", func(t *testing.T) {
		w, f, e := setup(t)
		f.script = []webhook.Result{unavailable, {Reason: webhook.ReasonTimeout}}
		w.pass()
		for range 2 {
			w.Clock.Advance(6 * time.Minute)
			w.pass()
		}
		if d := w.only(e); d.State != domain.DeliveryDelivered || d.Attempts != 3 || d.LastStatus != 200 || d.LastError != "" {
			t.Errorf("delivery %+v", d)
		}
		if got := w.storedHook(w.tenant.ID, e.ID); got.ConsecutiveFailures != 0 || got.FailingSince != nil || got.LastFailureAt == nil {
			t.Errorf("endpoint %+v", got)
		}
	})
}

func TestExpiredLeaseIsTakenOver(t *testing.T) {
	w, f := newHookWorld(t)
	e, _ := w.pokeHook(w.tenant.ID)
	w.emit()
	w.dispatchAll()
	f.block, f.otherwise = make(chan struct{}), unavailable
	type result struct {
		n   int
		err error
	}
	done := make(chan result, 1)
	go func() {
		n, err := w.Svc.DeliverWebhooks(ctx)
		done <- result{n, err}
	}()
	waitSent(t, f, 1)

	other, sender := w.second()
	if n, err := other.DeliverWebhooks(ctx); n != 0 || err != nil {
		t.Errorf("sent under another worker's lease: %d, %v", n, err)
	}
	w.Clock.Advance(time.Minute + time.Millisecond)
	if n, err := other.DeliverWebhooks(ctx); n != 1 || err != nil || len(sender.sent()) != 1 {
		t.Fatalf("take-over: %d, %v, %d requests", n, err, len(sender.sent()))
	}
	want, endpoint := w.only(e), w.storedHook(w.tenant.ID, e.ID)
	if want.State != domain.DeliveryDelivered || want.Attempts != 1 {
		t.Fatalf("delivery %+v", want)
	}
	close(f.block)
	if r := <-done; r.n != 0 || r.err != nil {
		t.Errorf("the worker that lost its lease: %d, %v", r.n, r.err)
	}
	if got := w.only(e); !reflect.DeepEqual(got, want) {
		t.Errorf("overwritten: %+v, want %+v", got, want)
	}
	if got := w.storedHook(w.tenant.ID, e.ID); !reflect.DeepEqual(got, endpoint) {
		t.Errorf("the lost attempt counted against the endpoint: %+v", got)
	}
}

func TestTwoWorkersSendOnce(t *testing.T) {
	w, f := newHookWorld(t)
	e, _ := w.pokeHook(w.tenant.ID)
	const n = 40
	for range n {
		w.emit()
	}
	other, sender := w.second()
	var workers sync.WaitGroup
	for _, svc := range []*service.Service{w.Svc, other} {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for {
				a, err := svc.DispatchWebhooks(ctx)
				b, err2 := svc.DeliverWebhooks(ctx)
				if err != nil || err2 != nil {
					t.Error(err, err2)
					return
				}
				if a == 0 && b == 0 {
					return
				}
			}
		}()
	}
	workers.Wait()
	ids := map[string]bool{}
	sent := append(f.sent(), sender.sent()...)
	for _, r := range sent {
		ids[r.Header["Chabi-Delivery-Id"]] = true
	}
	if len(sent) != n || len(ids) != n {
		t.Errorf("%d requests for %d deliveries, want %d", len(sent), len(ids), n)
	}
	for _, d := range w.deliveriesOf(e) {
		if d.State != domain.DeliveryDelivered || d.Attempts != 1 {
			t.Errorf("delivery %+v", d)
		}
	}
}

func TestEndpointIsDisabledAfterADayOfFailures(t *testing.T) {
	// failFor lets an event an hour fail for d, and wants the endpoint active
	// all along.
	failFor := func(t *testing.T, w *world, e *domain.WebhookEndpoint, hours int) {
		t.Helper()
		for h := range hours {
			w.Clock.Advance(time.Hour)
			w.emit()
			w.pass()
			if got := w.storedHook(w.tenant.ID, e.ID); got.Status != domain.WebhookActive {
				t.Fatalf("disabled after %d hours", h+1)
			}
		}
	}
	setup := func(t *testing.T) (*world, *fakeSender, *domain.WebhookEndpoint) {
		w, f := newHookWorld(t)
		e, _ := w.pokeHook(w.tenant.ID)
		f.answer(unavailable)
		w.emit()
		w.pass()
		return w, f, e
	}
	disabled := func(t *testing.T, w *world, e *domain.WebhookEndpoint) {
		t.Helper()
		got := w.storedHook(w.tenant.ID, e.ID)
		if got.Status != domain.WebhookDisabled || got.DisabledReason != domain.WebhookReasonFailures {
			t.Fatalf("endpoint %+v", got)
		}
	}

	t.Run("a day", func(t *testing.T) {
		w, f, e := setup(t)
		failFor(t, w, e, 23)
		w.Clock.Advance(time.Hour - time.Millisecond)
		w.emit()
		w.pass()
		if got := w.storedHook(w.tenant.ID, e.ID); got.Status != domain.WebhookActive {
			t.Fatal("disabled before the day was over")
		}
		w.Clock.Advance(time.Millisecond)
		w.emit()
		w.pass()
		disabled(t, w, e)
		events := w.auditEvents(w.tenant.ID, "webhook.disabled")
		if len(events) != 1 {
			t.Fatalf("%d webhook.disabled events, want 1", len(events))
		}
		if ev := events[0]; ev.ActorType != "system" || ev.ActorID != "webhooks" || ev.TargetID != e.ID ||
			!reflect.DeepEqual(ev.Metadata, map[string]string{"reason": "failures", "host": "hooks.example"}) {
			t.Errorf("event %+v", ev)
		}

		// New events make no delivery, and the pending ones end unsent.
		count, sent := len(w.deliveriesOf(e)), len(f.sent())
		w.emit()
		w.Clock.Advance(7 * time.Hour)
		w.pass()
		list := w.deliveriesOf(e)
		if len(list) != count || len(f.sent()) != sent {
			t.Errorf("%d deliveries and %d requests, want %d and %d", len(list), len(f.sent()), count, sent)
		}
		ended := 0
		for _, d := range list {
			if d.State == domain.DeliveryPending {
				t.Errorf("still pending: %+v", d)
			}
			if d.LastError != "endpoint_not_active" {
				continue
			}
			ended++
			// Some ended in the very pass that disabled the endpoint.
			if d.State != domain.DeliveryFailed || d.FinishedAt == nil || !d.ExpiresAt.Equal(d.FinishedAt.Add(30*24*time.Hour)) {
				t.Errorf("delivery %+v", d)
			}
		}
		if ended == 0 {
			t.Error("no pending delivery ended")
		}
		got, err := w.Svc.UpdateWebhook(ctx, w.tenant.ID, e.ID, service.WebhookInput{Enabled: ptr(true)}, meta)
		must(t, err)
		if got.Status != domain.WebhookActive || got.ConsecutiveFailures != 0 || got.FailingSince != nil {
			t.Errorf("enabled again: %+v", got)
		}
	})
	t.Run("a burst", func(t *testing.T) {
		w, f, e := setup(t)
		for range 499 {
			w.emit()
		}
		w.pass()
		w.Clock.Advance(5 * time.Minute)
		w.pass()
		got := w.storedHook(w.tenant.ID, e.ID)
		if got.Status != domain.WebhookActive || got.ConsecutiveFailures != len(f.sent()) || len(f.sent()) != 1000 {
			t.Errorf("after %d failures: %+v", len(f.sent()), got)
		}
	})
	t.Run("few failures", func(t *testing.T) {
		w, _, e := setup(t)
		w.Clock.Advance(25 * time.Hour)
		w.pass()
		if got := w.storedHook(w.tenant.ID, e.ID); got.Status != domain.WebhookActive || got.ConsecutiveFailures != 2 {
			t.Errorf("two failures in more than a day: %+v", got)
		}
	})
	t.Run("a success between", func(t *testing.T) {
		w, f, e := setup(t)
		failFor(t, w, e, 20)
		f.answer(webhook.Result{})
		w.emit()
		w.pass()
		f.answer(unavailable)
		failFor(t, w, e, 24) // the first of these starts a new day
		w.Clock.Advance(time.Hour)
		w.emit()
		w.pass()
		disabled(t, w, e)
	})
}

// A record keeps a status and one of the fixed reasons, whatever a sender says.
func TestDeliveryRecordsHoldNoResponseData(t *testing.T) {
	typ := reflect.TypeFor[webhook.Result]()
	if typ.NumField() != 2 || typ.Field(0).Name != "Status" || typ.Field(0).Type.Kind() != reflect.Int ||
		typ.Field(1).Name != "Reason" || typ.Field(1).Type.Kind() != reflect.String {
		t.Fatalf("webhook.Result has other fields: %v", typ)
	}
	reasons := []string{"blocked_address", "dns", "connect", "tls", "timeout", "redirect", "status"}
	const leak = `Get "https://hooks.example/path/s3cr3t": <html>internal page</html>`
	w, f := newHookWorld(t)
	e, _ := w.pokeHook(w.tenant.ID)
	results := []webhook.Result{{Status: 204}, {Status: 200, Reason: leak}}
	for _, r := range reasons {
		results = append(results, webhook.Result{Status: 418, Reason: r})
	}
	seen := map[string]bool{}
	for _, res := range results {
		ev := w.emit()
		f.answer(res)
		w.pass()
		d, err := w.Store.GetWebhookDelivery(ctx, w.tenant.ID, e.ID, deliveryID(ev.ID, e.ID))
		must(t, err)
		if d.LastStatus != res.Status || (d.LastError == "") != (res.Reason == "") {
			t.Errorf("%+v recorded as %d %q", res, d.LastStatus, d.LastError)
		}
		if d.LastError != "" && !slices.Contains(reasons, d.LastError) {
			t.Errorf("free text recorded: %q", d.LastError)
		}
		if slices.Contains(reasons, res.Reason) && d.LastError != res.Reason {
			t.Errorf("reason %q recorded as %q", res.Reason, d.LastError)
		}
		raw, err := json.Marshal(d)
		must(t, err)
		if strings.Contains(string(raw), "html") || strings.Contains(string(raw), "s3cr3t") {
			t.Errorf("the record holds response data: %s", raw)
		}
		seen[d.LastError] = true
	}
	if len(seen) != len(reasons)+1 {
		t.Errorf("reasons recorded: %v", seen)
	}
}

func TestDeliveriesAreNotAudited(t *testing.T) {
	t.Run("attempts", func(t *testing.T) {
		w, f := newHookWorld(t)
		w.hook(w.tenant.ID, "https://hooks.example/")
		w.pass()
		for range 20 {
			w.emit()
		}
		before := len(w.trail(w.tenant.ID))
		if n := w.pass(); n != 20 {
			t.Fatalf("%d attempts, want 20", n)
		}
		for range 20 {
			w.emit()
		}
		f.answer(unavailable)
		if n := w.pass(); n != 20 {
			t.Fatalf("%d attempts, want 20", n)
		}
		if got := len(w.trail(w.tenant.ID)); got != before+20 {
			t.Errorf("%d events in the trail, want %d", got, before+20)
		}
		for _, ev := range w.trail(w.tenant.ID) {
			if strings.HasPrefix(ev.Type, "webhook.") && ev.Type != "webhook.created" {
				t.Errorf("audited %s", ev.Type)
			}
		}
		if left := w.outbox(); len(left) != 0 {
			t.Errorf("%d events in the outbox", len(left))
		}
	})
	t.Run("test and redelivery", func(t *testing.T) {
		w, _ := newHookWorld(t)
		other, _, _ := w.newTenant("globex")
		for _, tenantID := range []string{w.tenant.ID, ""} {
			e, _ := w.pokeHook(tenantID)
			w.pass()
			mine, theirs := len(w.trail(w.tenant.ID)), len(w.trail(other.ID))
			d, err := w.Svc.TestWebhook(ctx, tenantID, e.ID, meta)
			must(t, err)
			w.pass()
			_, err = w.Svc.RedeliverWebhook(ctx, tenantID, e.ID, d.ID, meta)
			must(t, err)
			if len(w.trail(w.tenant.ID)) != mine || len(w.trail(other.ID)) != theirs || len(w.trail("")) != 0 {
				t.Errorf("tenant %q: audited", tenantID)
			}
			if left := w.outbox(); len(left) != 0 {
				t.Errorf("tenant %q: %d events in the outbox", tenantID, len(left))
			}
		}
	})
}

func TestShutdownDoesNotUseAnAttempt(t *testing.T) {
	w, f := newHookWorld(t)
	e, _ := w.pokeHook(w.tenant.ID)
	w.emit()
	w.dispatchAll()
	f.block = make(chan struct{})
	running, stop := context.WithCancel(ctx)
	done := make(chan int, 1)
	go func() {
		n, _ := w.Svc.DeliverWebhooks(running)
		done <- n
	}()
	waitSent(t, f, 1)
	stop()
	if n := <-done; n != 0 {
		t.Errorf("a send that was cut short counted as %d", n)
	}
	if d := w.only(e); d.State != domain.DeliveryPending || d.Attempts != 0 || d.LastError != "" {
		t.Errorf("delivery %+v", d)
	}
	if got := w.storedHook(w.tenant.ID, e.ID); got.ConsecutiveFailures != 0 || got.LastFailureAt != nil {
		t.Errorf("the shutdown counted against the endpoint: %+v", got)
	}
	close(f.block)
	w.Clock.Advance(time.Minute + time.Millisecond)
	if n := w.pass(); n != 1 {
		t.Fatalf("%d attempts after the lease, want 1", n)
	}
	if d := w.only(e); d.State != domain.DeliveryDelivered || d.Attempts != 1 {
		t.Errorf("delivery %+v", d)
	}
}

// deliverStore runs hooks inside a delivery.
type deliverStore struct {
	store.Store
	// onGet runs before each read of an endpoint, and its error is the answer.
	onGet func() error
	// onFinish runs before the result of an attempt is written.
	onFinish func()
	// onClaim runs before each claim, and its error is the answer.
	onClaim func() error
}

func (s *deliverStore) ClaimWebhookDeliveries(ctx context.Context, now, leaseUntil time.Time, token string, limit int, skipTenants []string) ([]*domain.WebhookDelivery, error) {
	if s.onClaim != nil {
		if err := s.onClaim(); err != nil {
			return nil, err
		}
	}
	return s.Store.ClaimWebhookDeliveries(ctx, now, leaseUntil, token, limit, skipTenants)
}

func (s *deliverStore) GetWebhookEndpoint(ctx context.Context, tenantID, id string) (*domain.WebhookEndpoint, error) {
	if s.onGet != nil {
		if err := s.onGet(); err != nil {
			return nil, err
		}
	}
	return s.Store.GetWebhookEndpoint(ctx, tenantID, id)
}

func (s *deliverStore) FinishWebhookAttempt(ctx context.Context, d *domain.WebhookDelivery, token string) error {
	if s.onFinish != nil {
		s.onFinish()
	}
	if ctx.Err() != nil { // as a database would
		return ctx.Err()
	}
	return s.Store.FinishWebhookAttempt(ctx, d, token)
}

// Once the receiver has answered, a shutdown does not lose the result: that
// would send the event twice.
func TestAnswerIsRecordedDuringShutdown(t *testing.T) {
	st := &deliverStore{Store: memory.New()}
	w, _ := newHookWorldOn(t, st)
	e, _ := w.pokeHook(w.tenant.ID)
	w.emit()
	w.dispatchAll()
	running, stop := context.WithCancel(ctx)
	st.onFinish = stop
	if n, err := w.Svc.DeliverWebhooks(running); n != 1 || err != nil {
		t.Errorf("deliver: %d, %v", n, err)
	}
	if d := w.only(e); d.State != domain.DeliveryDelivered {
		t.Errorf("delivery %+v", d)
	}
}

// Whoever answered 200 has the event, even if the shutdown began during the
// send.
func TestSuccessDuringShutdownIsRecorded(t *testing.T) {
	w, f := newHookWorld(t)
	e, _ := w.pokeHook(w.tenant.ID)
	w.emit()
	w.dispatchAll()
	running, stop := context.WithCancel(ctx)
	f.onSend = stop
	if n, err := w.Svc.DeliverWebhooks(running); n != 1 || err != nil {
		t.Errorf("deliver: %d, %v", n, err)
	}
	if d := w.only(e); d.State != domain.DeliveryDelivered || d.Attempts != 1 || d.LastStatus != 200 {
		t.Errorf("delivery %+v", d)
	}
	if got := w.storedHook(w.tenant.ID, e.ID); got.LastSuccessAt == nil {
		t.Errorf("endpoint %+v", got)
	}
}

// A secret that does not open is the server's trouble, not the receiver's: the
// delivery is tried again up to the cap, and nothing counts against the
// endpoint.
func TestUnreadableSecretFailsTheDelivery(t *testing.T) {
	for name, damage := range map[string]func(w *world) string{
		"another endpoint's": func(w *world) string {
			another, _ := w.pokeHook(w.tenant.ID)
			sealed := w.storedHook(w.tenant.ID, another.ID).Secret
			must(w.t, w.Svc.DeleteWebhook(ctx, w.tenant.ID, another.ID, meta))
			return sealed
		},
		"empty":   func(*world) string { return "" },
		"damaged": func(*world) string { return "xxxx" },
	} {
		t.Run(name, func(t *testing.T) {
			w, f := newHookWorld(t)
			e, _ := w.pokeHook(w.tenant.ID)
			// The previous one still opens, but does not stand in for it.
			until := w.Clock.Now().Add(1000 * time.Hour)
			e.PreviousSecret, e.PreviousSecretUntil = e.Secret, &until
			e.Secret = damage(w)
			must(t, w.Store.UpdateWebhookEndpoint(ctx, e, time.Time{}))
			before := w.storedHook(w.tenant.ID, e.ID)
			w.emit()
			if n := w.pass(); n != 1 {
				t.Fatalf("%d attempts, want 1", n)
			}
			d := w.only(e)
			if d.State != domain.DeliveryPending || d.Attempts != 1 || d.LastError != "secret_unreadable" || d.LastStatus != 0 ||
				!d.NextAttemptAt.Equal(w.Clock.Now().Add(time.Minute)) || d.FinishedAt != nil {
				t.Fatalf("after one attempt: %+v", d)
			}
			for d.State == domain.DeliveryPending {
				attempts := d.Attempts
				w.Clock.Advance(d.NextAttemptAt.Sub(w.Clock.Now()))
				w.pass()
				if d = w.only(e); d.Attempts != attempts+1 {
					t.Fatalf("attempt %d: %+v", attempts+1, d)
				}
			}
			if d.State != domain.DeliveryFailed || d.Attempts != 10 || d.LastError != "secret_unreadable" || d.FinishedAt == nil ||
				!d.ExpiresAt.Equal(w.Clock.Now().Add(30*24*time.Hour)) {
				t.Errorf("after the cap: %+v", d)
			}
			if len(f.sent()) != 0 {
				t.Errorf("%d requests", len(f.sent()))
			}
			if got := w.storedHook(w.tenant.ID, e.ID); !reflect.DeepEqual(got, before) {
				t.Errorf("it counted against the endpoint: %+v", got)
			}
		})
	}
}

// A server with the wrong key costs an event an attempt, not its delivery, and
// says in the log what to check.
func TestWrongKeyDelaysADelivery(t *testing.T) {
	w, f := newHookWorld(t)
	e, secret := w.pokeHook(w.tenant.ID)
	server, _ := w.pokeHook("")
	w.emit()
	w.emit()
	w.dispatchAll()

	logs, mu := &bytes.Buffer{}, &sync.Mutex{}
	wrongSender := &fakeSender{}
	opt := service.Options{Issuer: "https://id.test", PBKDF2Iterations: 1000, Clock: w.Clock.Now}
	hookOptions(wrongSender)(&opt)
	opt.WebhookKey = []byte("another key, 32 bytes long......")
	wrong, err := service.New(w.Store, testutil.KeyRing(t), w.Mail, opt,
		slog.New(slog.NewTextHandler(&lockedWriter{w: logs, mu: mu}, nil)))
	must(t, err)
	if n, err := wrong.DeliverWebhooks(ctx); n != 4 || err != nil || len(wrongSender.sent()) != 0 {
		t.Fatalf("with the wrong key: %d, %v, %d requests", n, err, len(wrongSender.sent()))
	}
	mu.Lock()
	text := logs.String()
	mu.Unlock()
	errorLines := 0
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "level=ERROR") {
			errorLines++
			if !strings.Contains(line, "CHABI_WEBHOOK_KEY") ||
				!strings.Contains(line, "webhook_id="+e.ID) && !strings.Contains(line, "webhook_id="+server.ID) {
				t.Errorf("logged %s", line)
			}
		}
	}
	if errorLines != 1 {
		t.Errorf("%d errors logged for one pass", errorLines)
	}
	for _, x := range []string{"hooks.example", "s3cr3t", "whsec_", w.storedHook(w.tenant.ID, e.ID).Secret} {
		if strings.Contains(text, x) {
			t.Errorf("the log holds %q", x)
		}
	}

	w.Clock.Advance(time.Minute)
	if n := w.deliverAll(); n != 4 {
		t.Fatalf("with the right key: %d attempts, want 4", n)
	}
	for _, hook := range []*domain.WebhookEndpoint{e, server} {
		for _, d := range w.deliveriesOf(hook) {
			if d.State != domain.DeliveryDelivered || d.Attempts != 2 || d.LastError != "" {
				t.Errorf("delivery %+v", d)
			}
		}
	}
	verified := 0
	for _, r := range f.sent() {
		if webhook.Verify([]byte(secret), r.Header["Chabi-Signature"], r.Body, w.Clock.Now(), time.Minute) {
			verified++
		}
	}
	if verified != 2 {
		t.Errorf("%d requests verify with the endpoint's secret, want 2", verified)
	}
}

// A delivery whose endpoint is gone ends; one whose endpoint cannot be read at
// the moment is tried again.
func TestDeliveryWithoutItsEndpoint(t *testing.T) {
	st := &deliverStore{Store: memory.New()}
	w, f := newHookWorldOn(t, st)
	e, _ := w.pokeHook(w.tenant.ID)
	w.emit()
	w.dispatchAll()
	st.onGet = func() error { return errors.New("down") }
	if n, err := w.Svc.DeliverWebhooks(ctx); n != 0 || err == nil {
		t.Errorf("endpoint unreadable: %d, %v", n, err)
	}
	if d := w.only(e); d.State != domain.DeliveryPending || d.Attempts != 0 {
		t.Errorf("endpoint unreadable: %+v", d)
	}
	st.onGet = func() error { return domain.ErrNotFound }
	w.Clock.Advance(time.Minute + time.Millisecond)
	if n, err := w.Svc.DeliverWebhooks(ctx); n != 1 || err != nil {
		t.Errorf("endpoint gone: %d, %v", n, err)
	}
	if d := w.only(e); d.State != domain.DeliveryFailed || d.LastError != "endpoint_not_active" || d.FinishedAt == nil {
		t.Errorf("endpoint gone: %+v", d)
	}
	if len(f.sent()) != 0 {
		t.Errorf("%d requests", len(f.sent()))
	}
}

// A delivery that waited until its lease could run out during the send is left
// to the next claim, as another worker might send it too.
func TestDeliveryIsNotSentNearTheEndOfItsLease(t *testing.T) {
	st := &deliverStore{Store: memory.New()}
	w, f := newHookWorldOn(t, st)
	e, _ := w.pokeHook(w.tenant.ID)
	w.emit()
	w.dispatchAll()
	st.onGet = func() error {
		w.Clock.Advance(50 * time.Second)
		return nil
	}
	if n, err := w.Svc.DeliverWebhooks(ctx); n != 0 || err != nil || len(f.sent()) != 0 {
		t.Errorf("deliver: %d, %v, %d requests", n, err, len(f.sent()))
	}
	st.onGet = nil
	w.Clock.Advance(time.Minute)
	if n := w.pass(); n != 1 || w.only(e).Attempts != 1 {
		t.Errorf("not sent by the next claim: %d", n)
	}
}

// A tenant whose receiver never answers in time does not hold up the others,
// however long its backlog is.
func TestSlowTenantDoesNotHoldUpOthers(t *testing.T) {
	setup := func(t *testing.T) (*world, *fakeSender, *domain.WebhookEndpoint) {
		w, f := newHookWorld(t)
		slow, _ := w.pokeHook(w.tenant.ID)
		for range 200 {
			w.emit()
		}
		w.dispatchAll()
		w.Clock.Advance(time.Second)
		f.answer(webhook.Result{Reason: webhook.ReasonTimeout})
		return w, f, slow
	}
	onePass := func(t *testing.T, w *world) {
		t.Helper()
		if n, err := w.Svc.DeliverWebhooks(ctx); n != 20 || err != nil {
			t.Errorf("a pass recorded %d, %v, want 20", n, err)
		}
	}
	// attempted counts the deliveries of e that were tried.
	attempted := func(w *world, e *domain.WebhookEndpoint) (n int) {
		for _, d := range w.deliveriesOf(e) {
			n += d.Attempts
		}
		return n
	}

	t.Run("alone", func(t *testing.T) {
		w, f, slow := setup(t)
		onePass(t, w)
		if attempted(w, slow) != 20 || len(f.sent()) != 20 {
			t.Errorf("%d attempts, %d requests, want 20", attempted(w, slow), len(f.sent()))
		}
	})
	t.Run("another tenant", func(t *testing.T) {
		w, _, slow := setup(t)
		other, _, _ := w.newTenant("globex")
		hook, _ := w.pokeHook(other.ID)
		w.tenant = other
		w.emit()
		w.dispatchAll()
		onePass(t, w)
		if attempted(w, hook) != 1 || attempted(w, slow) != 19 {
			t.Errorf("%d attempts for the other tenant and %d for the slow one, want 1 and 19", attempted(w, hook), attempted(w, slow))
		}
	})
	t.Run("server-wide and many tenants", func(t *testing.T) {
		w, _, slow := setup(t)
		var hooks []*domain.WebhookEndpoint
		server, _ := w.pokeHook("")
		for _, slug := range []string{"b1", "b2", "b3"} {
			tn, _, _ := w.newTenant(slug)
			hook, _ := w.pokeHook(tn.ID)
			hooks = append(hooks, hook)
			w.tenant = tn
			for range 7 {
				w.emit()
			}
		}
		w.dispatchAll()
		onePass(t, w)
		// Four shares, each with a tenant that the ones before did not have.
		busy := 0
		for _, e := range append(hooks, slow, server) {
			if attempted(w, e) > 0 {
				busy++
			}
		}
		if busy < 4 {
			t.Errorf("%d tenants in the pass, want at least 4", busy)
		}
	})
}

// TestFailedClaimKeepsTheOnesBefore: when a later claim of a pass fails, what
// was claimed before is still sent, and the error is reported.
func TestFailedClaimKeepsTheOnesBefore(t *testing.T) {
	st := &deliverStore{Store: memory.New()}
	f := &fakeSender{}
	w := newWorldOn(t, st, hookOptions(f))
	w.pokeHook(w.tenant.ID)
	for range 9 {
		w.emit()
	}
	w.dispatchAll()
	broken := errors.New("store unavailable")
	claims := 0
	st.onClaim = func() error {
		if claims++; claims > 1 {
			return broken
		}
		return nil
	}
	if n, err := w.Svc.DeliverWebhooks(ctx); n != 5 || !errors.Is(err, broken) {
		t.Errorf("a pass recorded %d, %v, want 5 and the error", n, err)
	}
	if n := len(f.sent()); n != 5 {
		t.Errorf("%d requests, want 5", n)
	}
	st.onClaim = nil
	if n, err := w.Svc.DeliverWebhooks(ctx); n != 4 || err != nil {
		t.Errorf("the next pass recorded %d, %v, want 4", n, err)
	}
}

func TestDeliveriesAreSentEightAtATime(t *testing.T) {
	w, f := newHookWorld(t)
	w.pokeHook(w.tenant.ID)
	for range 25 {
		w.emit()
	}
	w.dispatchAll()
	f.block = make(chan struct{})
	done := make(chan int, 1)
	go func() {
		n, _ := w.Svc.DeliverWebhooks(ctx)
		done <- n
	}()
	waitSent(t, f, 8)
	time.Sleep(20 * time.Millisecond)
	if n := len(f.sent()); n != 8 {
		t.Errorf("%d requests at a time", n)
	}
	close(f.block)
	if n := <-done; n != 20 {
		t.Errorf("a pass sent %d, want 20", n)
	}
}
