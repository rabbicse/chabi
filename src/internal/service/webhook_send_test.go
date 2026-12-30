package service_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/internal/webhook"
)

// gateSender holds the sends to the URLs in held until something arrives on
// release, or their context ends. It counts the sends of each URL.
type gateSender struct {
	mu       sync.Mutex
	held     map[string]bool
	release  chan struct{}
	inFlight map[string]int
	most     map[string]int // the largest inFlight has been
	begun    map[string]int
	ids      map[string]int // sends by delivery ID
}

func newGateSender(held ...string) *gateSender {
	g := &gateSender{held: map[string]bool{}, release: make(chan struct{}), inFlight: map[string]int{},
		most: map[string]int{}, begun: map[string]int{}, ids: map[string]int{}}
	for _, u := range held {
		g.held[u] = true
	}
	return g
}

func (g *gateSender) CheckURL(raw string) error { return webhook.CheckURL(raw, false, webhook.Public) }

func (g *gateSender) Send(ctx context.Context, r webhook.Request) webhook.Result {
	g.mu.Lock()
	held := g.held[r.URL]
	g.inFlight[r.URL]++
	g.begun[r.URL]++
	g.ids[r.Header["Chabi-Delivery-Id"]]++
	g.most[r.URL] = max(g.most[r.URL], g.inFlight[r.URL])
	g.mu.Unlock()
	defer func() {
		g.mu.Lock()
		g.inFlight[r.URL]--
		g.mu.Unlock()
	}()
	if held {
		select {
		case <-g.release:
		case <-ctx.Done():
			return webhook.Result{Reason: webhook.ReasonConnect}
		}
	}
	return webhook.Result{Status: 200}
}

func (g *gateSender) count(m map[string]int, url string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return m[url]
}

// sendWorld is a world whose deliveries go through a gateSender, by a worker
// whose ticks the test gives.
type sendWorld struct {
	*world
	g    *gateSender
	st   *deliverStore
	tick chan time.Time
	stop context.CancelFunc
	done chan struct{} // closed when the worker has ended

	mu   sync.Mutex
	errs []error
}

func newSendWorld(t *testing.T, held ...string) *sendWorld {
	t.Helper()
	g, st := newGateSender(held...), &deliverStore{Store: memory.New()}
	w := newWorldOn(t, st, func(o *service.Options) {
		hookOptions(nil)(o)
		o.Webhooks = g
	})
	return &sendWorld{world: w, g: g, st: st, tick: make(chan time.Time), done: make(chan struct{})}
}

// run starts the worker. It is stopped when the test ends at the latest.
func (w *sendWorld) run() {
	running, stop := context.WithCancel(ctx)
	w.stop = stop
	go func() {
		defer close(w.done)
		w.Svc.SendWebhooks(running, w.tick, func(err error) {
			w.mu.Lock()
			defer w.mu.Unlock()
			w.errs = append(w.errs, err)
		})
	}()
	w.t.Cleanup(func() {
		stop()
		<-w.done
	})
}

func (w *sendWorld) failures() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.errs)
}

// ticks gives n ticks. The worker takes a tick only when it has done what the
// one before asked for, so after n+1 of them n are done.
func (w *sendWorld) ticks(n int) {
	for range n {
		w.tick <- time.Time{}
	}
}

// queue makes an endpoint at url for the tenant, with n deliveries due.
func (w *sendWorld) queue(tenantID, url string, n int) *domain.WebhookEndpoint {
	w.t.Helper()
	e, _, err := w.Svc.CreateWebhook(ctx, tenantID, service.WebhookInput{URL: &url, EventTypes: &[]string{testEvent}}, meta)
	must(w.t, err)
	w.add(e, n)
	return e
}

func (w *sendWorld) add(e *domain.WebhookEndpoint, n int) {
	w.t.Helper()
	for range n {
		_, err := w.Svc.TestWebhook(ctx, e.TenantID, e.ID, meta)
		must(w.t, err)
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 5000 {
		if ok() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("still waiting for %s after 5 seconds", what)
}

const (
	hangURL  = "https://hang.example/"
	quickURL = "https://quick.example/"
)

// An endpoint that does not answer costs its own tenant only: the others'
// deliveries go out behind it, all of them after one tick, and the fan-out goes
// on.
func TestHangingEndpointCostsItsOwnTenantOnly(t *testing.T) {
	w := newSendWorld(t, hangURL)
	w.queue(w.tenant.ID, hangURL, 60)
	other, _, _ := w.newTenant("globex")
	quick := w.queue(other.ID, quickURL, 50)
	w.dispatchAll() // what the setup left
	w.run()
	w.ticks(1)
	waitFor(t, "the other tenant's 50 deliveries", func() bool { return w.g.count(w.g.begun, quickURL) == 50 })
	waitFor(t, "the hanging sends", func() bool { return w.g.count(w.g.begun, hangURL) == 5 })

	w.tenant = other
	w.emit()
	if n := w.dispatchAll(); n != 1 {
		t.Errorf("%d events fanned out next to a hanging endpoint, want 1", n)
	}
	w.ticks(1)
	waitFor(t, "the new event", func() bool { return w.g.count(w.g.begun, quickURL) == 51 })
	waitFor(t, "the results", func() bool {
		for _, d := range w.deliveriesOf(quick) {
			if d.State != domain.DeliveryDelivered {
				return false
			}
		}
		return true
	})
	if n := w.g.count(w.g.begun, hangURL); n != 5 {
		t.Errorf("%d sends to the hanging endpoint, want 5", n)
	}
}

// The five slots of a tenant count what is in flight, whatever pass claimed it.
func TestTenantSlotsCountWhatIsInFlight(t *testing.T) {
	for name, tenant := range map[string]func(w *sendWorld) string{
		"tenant":      func(w *sendWorld) string { return w.tenant.ID },
		"server-wide": func(*sendWorld) string { return "" },
	} {
		t.Run(name, func(t *testing.T) {
			w := newSendWorld(t, hangURL)
			e := w.queue(tenant(w), hangURL, 3)
			w.run()
			w.ticks(2)
			waitFor(t, "3 sends", func() bool { return w.g.count(w.g.begun, hangURL) == 3 })
			w.add(e, 20)
			w.ticks(3)
			waitFor(t, "5 sends", func() bool { return w.g.count(w.g.begun, hangURL) == 5 })
			// One ends: its slot is filled again, without a tick.
			w.g.release <- struct{}{}
			waitFor(t, "the next send", func() bool { return w.g.count(w.g.begun, hangURL) == 6 })
			w.ticks(3)
			if n := w.g.count(w.g.most, hangURL); n != 5 {
				t.Errorf("%d sends of one tenant at a time, want 5", n)
			}
		})
	}
}

// Twenty sends are in flight at most, and while they are, nothing is claimed: a
// lease must not run while its delivery waits for a slot.
func TestNothingIsClaimedWithoutAFreeSlot(t *testing.T) {
	w := newSendWorld(t, hangURL)
	for _, slug := range []string{"b1", "b2", "b3", "b4", "b5"} {
		tn, _, _ := w.newTenant(slug)
		w.queue(tn.ID, hangURL, 7)
	}
	var claims atomic.Int32
	w.st.onClaim = func() error { claims.Add(1); return nil }
	w.run()
	w.ticks(2) // the first is done
	before := claims.Load()
	waitFor(t, "20 sends", func() bool { return w.g.count(w.g.begun, hangURL) == 20 })
	w.ticks(3)
	if n := claims.Load() - before; n != 0 {
		t.Errorf("%d claims with every slot taken", n)
	}
	leased := 0
	for _, d := range w.allDue() {
		if d.LeaseToken != "" {
			leased++
		}
	}
	if leased != 20 {
		t.Errorf("%d deliveries hold a lease, want the 20 in flight", leased)
	}
	w.g.release <- struct{}{}
	waitFor(t, "the freed slot", func() bool { return w.g.count(w.g.begun, hangURL) == 21 })
	if n := w.g.count(w.g.most, hangURL); n != 20 {
		t.Errorf("%d sends at a time, want 20", n)
	}
}

// A slot that becomes free goes to the tenant with the fewest sends in flight,
// not to the one whose delivery is the oldest: a tenant that comes last does not
// wait behind those whose receivers hang.
func TestFreeSlotGoesToTheTenantWithTheFewest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const lateURL = "https://late.example/"
		w := newSendWorld(t, hangURL, lateURL)
		for _, slug := range []string{"b1", "b2", "b3", "b4"} {
			tn, _, _ := w.newTenant(slug)
			w.queue(tn.ID, hangURL, 7)
		}
		w.run()
		w.ticks(1)
		synctest.Wait() // for the worker and its sends to stand still
		if n := w.g.count(w.g.begun, hangURL); n != 20 {
			t.Fatalf("%d sends, want every slot taken", n)
		}
		w.Clock.Advance(time.Second)
		late, _, _ := w.newTenant("late")
		w.queue(late.ID, lateURL, 3)
		// The second time, the late tenant has a send in flight, and the others
		// have three or more.
		for i := range 2 {
			w.g.release <- struct{}{}
			synctest.Wait()
			if hang, late := w.g.count(w.g.begun, hangURL), w.g.count(w.g.begun, lateURL); hang != 20 || late != i+1 {
				t.Fatalf("after %d slots became free: %d sends of the full tenants and %d of the late one, want 20 and %d",
					i+1, hang, late, i+1)
			}
		}
	})
}

// allDue returns every delivery of every tenant's endpoints.
func (w *sendWorld) allDue() (all []*domain.WebhookDelivery) {
	w.t.Helper()
	tenants, _, err := w.Store.ListTenants(ctx, store.Page{Limit: 100})
	must(w.t, err)
	for _, tn := range tenants {
		hooks, _, err := w.Store.ListWebhookEndpoints(ctx, tn.ID, store.Page{Limit: 100})
		must(w.t, err)
		for _, e := range hooks {
			all = append(all, w.deliveriesOf(e)...)
		}
	}
	return all
}

// Two workers that refill their slots all the time still send each delivery
// once.
func TestTwoSendersSendOnce(t *testing.T) {
	w := newSendWorld(t)
	const each = 60
	var hooks []*domain.WebhookEndpoint
	for _, slug := range []string{"b1", "b2", "b3"} {
		tn, _, _ := w.newTenant(slug)
		hooks = append(hooks, w.queue(tn.ID, quickURL, each))
	}
	env := testutil.NewEnv(t, w.st, func(o *service.Options) {
		hookOptions(nil)(o)
		o.Webhooks, o.Clock = w.g, w.Clock.Now
	})
	running, stop := context.WithCancel(ctx)
	tick, done := make(chan time.Time), make(chan struct{})
	go func() {
		defer close(done)
		env.Svc.SendWebhooks(running, tick, func(err error) { t.Error(err) })
	}()
	defer func() { stop(); <-done }()
	w.run()
	w.ticks(1)
	tick <- time.Time{}
	waitFor(t, "every delivery", func() bool {
		w.g.mu.Lock()
		defer w.g.mu.Unlock()
		return len(w.g.ids) == 3*each
	})
	stop()
	w.stop()
	<-done
	<-w.done
	for _, e := range hooks {
		for _, d := range w.deliveriesOf(e) {
			if d.State != domain.DeliveryDelivered || d.Attempts != 1 {
				t.Errorf("delivery %+v", d)
			}
		}
	}
	w.g.mu.Lock()
	defer w.g.mu.Unlock()
	if len(w.g.ids) != 3*each {
		t.Errorf("%d deliveries sent, want %d", len(w.g.ids), 3*each)
	}
	for id, n := range w.g.ids {
		if n != 1 {
			t.Errorf("delivery %s was sent %d times", id, n)
		}
	}
}

// A stop cuts the sends short without using an attempt, lets a result that is
// there be written, claims nothing more, and returns only after all of that.
func TestSenderStopsWithSendsInFlight(t *testing.T) {
	synctest.Test(t, testSenderStopsWithSendsInFlight)
}

func testSenderStopsWithSendsInFlight(t *testing.T) {
	w := newSendWorld(t, hangURL)
	hanging := w.queue(w.tenant.ID, hangURL, 8)
	other, _, _ := w.newTenant("globex")
	quick := w.queue(other.ID, quickURL, 1)
	writing, written := make(chan struct{}), make(chan struct{})
	finish := sync.OnceFunc(func() { close(written) })
	defer finish()
	w.st.onFinish = func() {
		close(writing)
		<-written
	}
	var claims atomic.Int32
	w.st.onClaim = func() error { claims.Add(1); return nil }
	w.run()
	w.ticks(2)
	<-writing
	waitFor(t, "the hanging sends", func() bool { return w.g.count(w.g.begun, hangURL) == 5 })
	synctest.Wait() // for the look of the last tick to end
	before := claims.Load()
	w.stop()
	waitFor(t, "the sends to be cut short", func() bool { return w.g.count(w.g.inFlight, hangURL) == 0 })
	select {
	case <-w.done:
		t.Error("ended while a result was being written")
	default:
	}
	finish()
	<-w.done
	if n := claims.Load() - before; n != 0 {
		t.Errorf("%d claims after the stop", n)
	}
	if d := w.only(quick); d.State != domain.DeliveryDelivered {
		t.Errorf("the result was not recorded: %+v", d)
	}
	for _, d := range w.deliveriesOf(hanging) {
		if d.State != domain.DeliveryPending || d.Attempts != 0 {
			t.Errorf("a send that was cut short: %+v", d)
		}
	}
	if w.failures() != 0 {
		t.Errorf("errors: %v", w.errs)
	}
}

// A stop in the middle of a look for work ends it: no further claim, and
// nothing of the claim it was in is sent.
func TestSenderStopsDuringAClaim(t *testing.T) {
	w := newSendWorld(t)
	w.queue(w.tenant.ID, quickURL, 5)
	other, _, _ := w.newTenant("globex")
	w.queue(other.ID, quickURL, 5)
	var claims atomic.Int32
	w.st.onClaim = func() error {
		claims.Add(1)
		w.stop()
		return nil
	}
	w.run()
	w.ticks(1)
	<-w.done
	if n, sent := claims.Load(), w.g.count(w.g.begun, quickURL); n != 1 || sent != 0 {
		t.Errorf("%d claims and %d sends, want 1 and 0", n, sent)
	}
}

// inBubble runs a test in a synctest bubble, where synctest.Wait returns once
// the worker and its sends can do nothing more.
func inBubble(f func(t *testing.T)) func(t *testing.T) {
	return func(t *testing.T) { synctest.Test(t, f) }
}

// After an error the worker looks again at the next tick, not when the next
// slot becomes free.
func TestSenderWaitsForATickAfterAnError(t *testing.T) {
	broken := errors.New("the database is away")
	t.Run("a claim", inBubble(func(t *testing.T) {
		w := newSendWorld(t, hangURL)
		w.queue(w.tenant.ID, hangURL, 9)
		var claims atomic.Int32
		w.st.onClaim = func() error {
			if claims.Add(1) == 2 { // the first gave five
				return broken
			}
			return nil
		}
		w.run()
		w.ticks(1)
		waitFor(t, "the error", func() bool { return w.failures() == 1 })
		waitFor(t, "5 sends", func() bool { return w.g.count(w.g.begun, hangURL) == 5 })
		for range 5 {
			w.g.release <- struct{}{}
		}
		waitFor(t, "5 results", func() bool { return w.delivered() == 5 })
		synctest.Wait() // a wrong claim would have come
		if n := claims.Load(); n != 2 {
			t.Errorf("%d claims before the next tick, want 2", n)
		}
		w.ticks(1)
		waitFor(t, "the other four", func() bool { return w.g.count(w.g.begun, hangURL) == 9 })
	}))
	t.Run("a send", inBubble(func(t *testing.T) {
		w := newSendWorld(t)
		w.queue(w.tenant.ID, quickURL, 1)
		var claims atomic.Int32
		w.st.onClaim = func() error { claims.Add(1); return nil }
		w.st.onGet = func() error { return broken }
		w.run()
		w.ticks(1)
		waitFor(t, "the error", func() bool { return w.failures() == 1 })
		synctest.Wait()
		if n := claims.Load(); n != 1 { // the first found the one delivery
			t.Errorf("%d claims before the next tick, want 1", n)
		}
	}))
}

func (w *sendWorld) delivered() (n int) {
	for _, d := range w.allDue() {
		if d.State == domain.DeliveryDelivered {
			n++
		}
	}
	return n
}

// deadlineStore notes how long the calls that a worker waits for may take.
type deadlineStore struct {
	store.Store
	mu   sync.Mutex
	left map[string]time.Duration
}

func (s *deadlineStore) note(ctx context.Context, call string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if at, ok := ctx.Deadline(); ok {
		s.left[call] = time.Until(at)
	}
}

func (s *deadlineStore) ClaimWebhookEvents(ctx context.Context, now, until time.Time, token string, limit int) ([]*domain.WebhookEvent, error) {
	s.note(ctx, "claim events")
	return s.Store.ClaimWebhookEvents(ctx, now, until, token, limit)
}

func (s *deadlineStore) ClaimWebhookDeliveries(ctx context.Context, now, until time.Time, token string, limit int, skip []string) ([]*domain.WebhookDelivery, error) {
	s.note(ctx, "claim deliveries")
	return s.Store.ClaimWebhookDeliveries(ctx, now, until, token, limit, skip)
}

func (s *deadlineStore) GetWebhookEndpoint(ctx context.Context, tenantID, id string) (*domain.WebhookEndpoint, error) {
	s.note(ctx, "read endpoint")
	return s.Store.GetWebhookEndpoint(ctx, tenantID, id)
}

// A database that does not answer holds a worker for 20 seconds, not forever:
// a claim and the read before a send then still end within the lease.
func TestWebhookReadsHaveADeadline(t *testing.T) {
	st := &deadlineStore{Store: memory.New(), left: map[string]time.Duration{}}
	w, _ := newHookWorldOn(t, st)
	w.pokeHook(w.tenant.ID)
	w.emit()
	st.left = map[string]time.Duration{}
	if n := w.pass(); n != 1 {
		t.Fatalf("%d attempts, want 1", n)
	}
	for _, call := range []string{"claim events", "claim deliveries", "read endpoint"} {
		if d := st.left[call]; d <= 0 || d > 20*time.Second {
			t.Errorf("%s: %v left, want up to 20s", call, d)
		}
	}
}

// What expires unsent is counted in the log, and nothing but counted.
func TestPurgeWarnsOfUnsentWebhooks(t *testing.T) {
	w, _ := newHookWorld(t)
	e, _ := w.pokeHook(w.tenant.ID)
	logs := &bytes.Buffer{}
	opt := service.Options{Issuer: "https://id.test", PBKDF2Iterations: 1000, Clock: w.Clock.Now}
	hookOptions(&fakeSender{})(&opt)
	svc, err := service.New(w.Store, testutil.KeyRing(t), w.Mail, opt, slog.New(slog.NewTextHandler(logs, nil)))
	must(t, err)
	purge := func() string {
		t.Helper()
		logs.Reset()
		_, err := svc.PurgeExpired(ctx)
		must(t, err)
		return logs.String()
	}

	w.emit()
	w.pass() // delivered: not unsent
	w.emit()
	w.emit()
	w.dispatchAll()
	w.emit() // stays in the outbox
	if text := purge(); text != "" {
		t.Errorf("nothing has expired, but logged %s", text)
	}
	w.Clock.Advance(8*24*time.Hour + time.Second)
	text := purge()
	if strings.Count(text, "\n") != 1 || !strings.Contains(text, "level=WARN") || !strings.Contains(text, "count=3") {
		t.Errorf("logged %q, want one warning with count=3", text)
	}
	for _, x := range []string{e.ID, w.tenant.ID, "hooks.example", testEvent} {
		if strings.Contains(text, x) {
			t.Errorf("the warning holds %q", x)
		}
	}
	if text := purge(); text != "" {
		t.Errorf("warned again: %s", text)
	}
}
