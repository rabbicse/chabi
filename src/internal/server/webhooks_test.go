package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/cache"
	"github.com/rabbicse/chabi/src/internal/cache/cachetest"
	"github.com/rabbicse/chabi/src/internal/config"
	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/fido/fidotest"
	"github.com/rabbicse/chabi/src/internal/pake"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/internal/webhook"
	"github.com/rabbicse/chabi/src/internal/webhook/webhooktest"
)

const hookAdminKey = "webhook-admin-key-0123456789abcdef0123"

var testKey = base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

// logLines collects a JSON log.
type logLines struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *logLines) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// with returns the lines that have this message.
func (l *logLines) with(message string) []map[string]any {
	var out []map[string]any
	for _, line := range strings.Split(l.String(), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["msg"] == message {
			out = append(out, m)
		}
	}
	return out
}

// eventually waits until ok, for up to a minute: with CHABI_KEYS_ENCRYPTION_KEY a first start
// takes about 5 seconds under the race detector, and several times that on a loaded machine.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 12000 {
		if ok() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("still waiting for %s", what)
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func ptr[T any](v T) *T { return &v }

// running is a server that Run started.
type running struct {
	t      *testing.T
	base   string
	svc    *service.Service
	log    *logLines
	cancel context.CancelFunc
	done   chan error
}

// run starts a server on the memory store with webhooks on, unless env says
// something else.
func run(t *testing.T, env map[string]string, exts ...Extension) *running {
	t.Helper()
	vars := map[string]string{
		"CHABI_HTTP_ADDR": "127.0.0.1:0", "CHABI_DB_DRIVER": "memory", "CHABI_KEYS_DIR": t.TempDir(),
		"CHABI_RSA_BITS": "2048", "CHABI_PBKDF2_ITERATIONS": "100000", "CHABI_ADMIN_KEY": hookAdminKey,
		"CHABI_SHUTDOWN_TIMEOUT": "5s", "CHABI_WEBHOOK_KEY": testKey,
	}
	for k, v := range env {
		vars[k] = v
	}
	for k, v := range vars {
		t.Setenv(k, v)
	}
	cfg, err := config.Load()
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{t: t, log: &logLines{}, cancel: cancel, done: make(chan error, 1)}
	built := make(chan *service.Service, 1)
	probe := Extension{Name: "probe", HTTP: func(d Deps) (map[string]http.Handler, error) {
		built <- d.Service
		return nil, nil
	}}
	go func() {
		r.done <- Run(ctx, cfg, "test", slog.New(slog.NewJSONHandler(r.log, nil)), append(exts, probe)...)
	}()
	t.Cleanup(cancel)
	eventually(t, "the server", func() bool {
		select {
		case err := <-r.done:
			t.Fatalf("the server ended: %v", err)
		default:
		}
		for _, line := range r.log.with("chabi is listening") {
			r.base = "http://" + line["addr"].(string)
		}
		return r.base != ""
	})
	r.svc = <-built
	return r
}

// stop shuts the server down and returns what Run did.
func (r *running) stop() error {
	r.t.Helper()
	http.DefaultClient.CloseIdleConnections()
	r.cancel()
	return r.ended()
}

func (r *running) ended() error {
	r.t.Helper()
	select {
	case err := <-r.done:
		return err
	case <-time.After(20 * time.Second):
		r.t.Fatal("the server did not stop")
		return nil
	}
}

// post calls the HTTP API and returns the data of the answer.
func (r *running) post(path, user, password string, body any) map[string]any {
	r.t.Helper()
	raw, err := json.Marshal(body)
	must(r.t, err)
	req, err := http.NewRequest(http.MethodPost, r.base+path, bytes.NewReader(raw))
	must(r.t, err)
	req.Header.Set("Content-Type", "application/json")
	if user != "" {
		req.SetBasicAuth(user, password)
	} else {
		req.Header.Set("Authorization", "Bearer "+password)
	}
	res, err := http.DefaultClient.Do(req)
	must(r.t, err)
	defer res.Body.Close()
	var out struct {
		Data map[string]any `json:"data"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil || res.StatusCode/100 != 2 {
		r.t.Fatalf("POST %s: status %d, %v", path, res.StatusCode, err)
	}
	return out.Data
}

// deliveries returns those of one endpoint.
func deliveries(t *testing.T, svc *service.Service, e *domain.WebhookEndpoint) []*domain.WebhookDelivery {
	t.Helper()
	list, _, err := svc.ListWebhookDeliveries(context.Background(), e.TenantID, e.ID, "", service.PageRequest{Limit: 100})
	must(t, err)
	return list
}

func receiverExtension(r *webhooktest.Receiver) Extension {
	return Extension{Name: "receiver", Webhooks: r.Sender()}
}

// permissive has every setting of the server at the value most likely to let a
// request through to a private address.
func permissive(t *testing.T) map[string]string {
	return map[string]string{
		"CHABI_ACCESS_TOKEN_ALG": "RS256", "CHABI_ACCESS_TOKEN_TTL": "24h", "CHABI_ADMIN_KEY": hookAdminKey,
		"CHABI_AUTO_MIGRATE": "true", "CHABI_CACHE_MODE": "off", "CHABI_CACHE_TTL": "5m",
		"CHABI_CORS_ALLOWED_ORIGINS": "https://127.0.0.1", "CHABI_DB_CONN_MAX_LIFETIME": "1h", "CHABI_DB_DRIVER": "memory",
		"CHABI_DB_DSN": "127.0.0.1", "CHABI_DB_MAX_IDLE_CONNS": "100", "CHABI_DB_MAX_OPEN_CONNS": "100",
		"CHABI_DB_PGBOUNCER": "true", "CHABI_EMAIL_VERIFICATION_URL": "https://127.0.0.1/{token}",
		"CHABI_GRAPHQL_ENABLED": "true", "CHABI_GRAPHQL_INTROSPECTION": "true", "CHABI_GRPC_ADDR": "127.0.0.1:0",
		"CHABI_GRPC_REFLECTION": "true", "CHABI_HTTP_ADDR": "127.0.0.1:0", "CHABI_HTTP_IDLE_TIMEOUT": "1h",
		"CHABI_HTTP_READ_TIMEOUT": "1h", "CHABI_HTTP_WRITE_TIMEOUT": "1h", "CHABI_ID_TOKEN_ALG": "RS256",
		"CHABI_ISSUER": "https://127.0.0.1", "CHABI_KEYS_DIR": t.TempDir(), "CHABI_KEYS_ENCRYPTION_KEY": testKey,
		"CHABI_LEGACY_TUTORIAL_API": "true", "CHABI_LEGACY_TUTORIAL_CLIENT_ID": "127.0.0.1",
		"CHABI_LEGACY_TUTORIAL_SUNSET": "2099-01-01", "CHABI_LOCKOUT_DURATION": "1s", "CHABI_LOG_FORMAT": "json",
		"CHABI_LOG_LEVEL": "debug", "CHABI_MAILER": "smtp", "CHABI_MAX_FAILED_LOGINS": "1000000",
		"CHABI_MEMORY_CACHE_TTL": "0s", // the memory store allows only off
		"CHABI_METRICS_ENABLED":  "true", "CHABI_MFA_KEY": testKey, "CHABI_OPAQUE_KEY": testKey, "CHABI_PASSKEYS": "true",
		"CHABI_PASSWORD_MIN_LENGTH": "8", "CHABI_PASSWORD_RESET_URL": "https://127.0.0.1/{token}", "CHABI_INVITATION_URL": "https://127.0.0.1/{token}",
		"CHABI_PBKDF2_ITERATIONS": "100000", "CHABI_RATE_LIMIT_BURST": "1000000", "CHABI_RATE_LIMIT_PER_MINUTE": "1000000",
		"CHABI_RATE_LIMIT_SHARED": "true", "CHABI_REDIS_SECRET": testKey, "CHABI_REDIS_URL": "redis://127.0.0.1:6379/0",
		"CHABI_REFRESH_TOKEN_TTL": "720h", "CHABI_REQUIRE_EMAIL_VERIFICATION": "false", "CHABI_RSA_BITS": "2048",
		"CHABI_SHUTDOWN_TIMEOUT": "5s", "CHABI_SMTP_FROM": "root@127.0.0.1", "CHABI_SMTP_HOST": "127.0.0.1",
		"CHABI_SMTP_PASSWORD": "x", "CHABI_SMTP_PORT": "25", "CHABI_SMTP_USERNAME": "x", "CHABI_SOCIAL_KEY": testKey,
		"CHABI_SOCIAL_OIDC":  "true",
		"CHABI_SSO_IDLE_TTL": "1h", "CHABI_SSO_TTL": "8h", "CHABI_TRUST_PROXY_HEADERS": "true",
		"CHABI_WEBHOOK_KEY": testKey, "CHABI_WEBHOOK_WORKER": "true",
	}
}

func TestOnlyAnExtensionReplacesTheSender(t *testing.T) {
	t.Run("extensions", func(t *testing.T) {
		plain := Extension{Name: "grpc"}
		one := Extension{Name: "first", Webhooks: webhook.Default()}
		two := Extension{Name: "second", Webhooks: webhook.Default()}
		if s, err := webhookSender([]Extension{plain, one}); err != nil || s != one.Webhooks {
			t.Errorf("one provider: %v, %v", s, err)
		}
		if s, err := webhookSender([]Extension{plain}); s != nil || err != nil {
			t.Errorf("none: %v, %v", s, err)
		}
		_, err := webhookSender([]Extension{one, two})
		if err == nil || !strings.Contains(err.Error(), `"first"`) || !strings.Contains(err.Error(), `"second"`) {
			t.Errorf("two providers: %v", err)
		}
	})
	t.Run("the table has every setting", func(t *testing.T) {
		inCode := map[string]bool{}
		for _, dir := range []string{".", "../config", "../service", "../webhook", "../netguard"} {
			files, err := filepath.Glob(filepath.Join(dir, "*.go"))
			if err != nil || len(files) == 0 {
				t.Fatalf("%s: %d files, %v", dir, len(files), err)
			}
			for _, file := range files {
				if strings.HasSuffix(file, "_test.go") {
					continue
				}
				src, err := os.ReadFile(file)
				must(t, err)
				for _, m := range regexp.MustCompile(`"(CHABI_[A-Z0-9_]+)"`).FindAllSubmatch(src, -1) {
					inCode[string(m[1])] = true
				}
			}
		}
		table := permissive(t)
		for name := range inCode {
			if _, ok := table[name]; !ok {
				t.Errorf("%s is read but not in the table", name)
			}
		}
		for name := range table {
			if !inCode[name] {
				t.Errorf("%s is in the table but not read", name)
			}
		}
	})
	t.Run("no setting reaches loopback", func(t *testing.T) {
		receiver := webhooktest.New(t)
		// Everything that the settings need, but no webhook sender.
		r := run(t, permissive(t), Extension{Name: "parts",
			Cache:    func(string) (cache.Backend, error) { return cachetest.NewMemory(), nil },
			OPAQUE:   func([]byte) (pake.Server, error) { return fakePake{}, nil },
			WebAuthn: fidotest.Verifier{}})
		ctx := context.Background()
		for _, target := range []string{receiver.URL() + "/", "http://hooks.example/"} {
			_, _, err := r.svc.CreateWebhook(ctx, "", service.WebhookInput{URL: &target, EventTypes: &[]string{"no.such"}}, service.Meta{})
			var de *domain.Error
			if !errors.As(err, &de) || de.Code != "validation_failed" {
				t.Errorf("registering %s: %v", target, err)
			}
		}
		// The sender refuses it too, should such a URL be in the database.
		e, _, err := r.svc.CreateWebhook(ctx, "", service.WebhookInput{URL: ptr("https://hooks.example/"), EventTypes: &[]string{"no.such"}}, service.Meta{})
		must(t, err)
		e.URL = receiver.URL() + "/"
		must(t, r.svc.Store().UpdateWebhookEndpoint(ctx, e, time.Time{}))
		_, err = r.svc.TestWebhook(ctx, "", e.ID, service.Meta{})
		must(t, err)
		eventually(t, "the attempt", func() bool { return deliveries(t, r.svc, e)[0].Attempts > 0 })
		if d := deliveries(t, r.svc, e)[0]; d.LastError != webhook.ReasonBlockedAddress {
			t.Errorf("the attempt ended with %q, want blocked_address", d.LastError)
		}
		if n := receiver.Connections(); n != 0 {
			t.Errorf("the receiver saw %d connections", n)
		}
		must(t, r.stop())
	})
	t.Run("webhooks stay off without a key", func(t *testing.T) {
		r := run(t, map[string]string{"CHABI_WEBHOOK_KEY": ""}, receiverExtension(webhooktest.New(t)))
		if r.svc.WebhooksEnabled() {
			t.Error("webhooks are on")
		}
		must(t, r.stop())
	})
}

func TestWebhookLoopDelivers(t *testing.T) {
	receiver := webhooktest.New(t)
	r := run(t, nil, receiverExtension(receiver))
	tenant := r.post("/api/v1/tenants", "", hookAdminKey, map[string]any{"slug": "acme", "name": "Acme"})["id"].(string)
	app := r.post("/api/v1/tenants/"+tenant+"/applications", "", hookAdminKey, map[string]any{"name": "web"})
	target := receiver.URL() + "/hook-path"
	_, secret, err := r.svc.CreateWebhook(context.Background(), tenant,
		service.WebhookInput{URL: &target, EventTypes: &[]string{"user.login.succeeded"}}, service.Meta{})
	must(t, err)
	client, clientSecret := app["client_id"].(string), app["client_secret"].(string)
	creds := map[string]any{"email": "ada@example.com", "password": "correct horse battery"}
	r.post("/api/v1/auth/register", client, clientSecret, creds)
	r.post("/api/v1/auth/login", client, clientSecret, creds)

	eventually(t, "the delivery", func() bool { return len(receiver.Requests()) > 0 })
	got := receiver.Requests()[0]
	if got.Header.Get("Chabi-Event-Type") != "user.login.succeeded" ||
		!webhook.Verify([]byte(secret), got.Header.Get("Chabi-Signature"), got.Body, time.Now(), 5*time.Minute) {
		t.Errorf("event %q with signature %q", got.Header.Get("Chabi-Event-Type"), got.Header.Get("Chabi-Signature"))
	}
	if err := r.stop(); err != nil {
		t.Errorf("Run ended with %v", err)
	}
	if n := len(receiver.Requests()); n != 1 {
		t.Errorf("%d requests for one event", n)
	}
	u, err := url.Parse(target)
	must(t, err)
	for _, s := range []string{target, u.Host, "hook-path", secret, testKey} {
		if strings.Contains(r.log.String(), s) {
			t.Errorf("the log contains %q", s)
		}
	}
	if lines := r.log.with("webhooks"); len(lines) != 1 || lines[0]["enabled"] != true || lines[0]["delivered_by_this_instance"] != true {
		t.Errorf("logged at the start: %v", lines)
	}
}

func TestWebhookWorkerCanBeSwitchedOff(t *testing.T) {
	receiver := webhooktest.New(t)
	r := run(t, map[string]string{"CHABI_WEBHOOK_WORKER": "false"}, receiverExtension(receiver))
	ctx := context.Background()
	tenant := r.post("/api/v1/tenants", "", hookAdminKey, map[string]any{"slug": "acme", "name": "Acme"})["id"].(string)
	e, _, err := r.svc.CreateWebhook(ctx, tenant, service.WebhookInput{URL: ptr(receiver.URL()), EventTypes: &[]string{"webhook.created"}}, service.Meta{})
	must(t, err)
	// The events are queued all the same.
	if n, err := r.svc.DispatchWebhooks(ctx); n == 0 || err != nil {
		t.Fatalf("dispatch: %d, %v", n, err)
	}
	time.Sleep(3 * webhookInterval)
	if list := deliveries(t, r.svc, e); len(list) != 1 || list[0].State != domain.DeliveryPending || list[0].Attempts != 0 {
		t.Errorf("deliveries %+v", list)
	}
	if n := len(receiver.Requests()); n != 0 {
		t.Errorf("%d requests", n)
	}
	if lines := r.log.with("webhooks"); len(lines) != 1 || lines[0]["enabled"] != true || lines[0]["delivered_by_this_instance"] != false {
		t.Errorf("logged at the start: %v", lines)
	}
	must(t, r.stop())
}

// hookStore watches what the loop does with its store.
type hookStore struct {
	*fakeDatabase
	// onClaim runs before each claim of events, and its error is the answer.
	onClaim func() error
	// onClaimDeliveries is the same for each claim of deliveries.
	onClaimDeliveries func() error
	// onFinish runs before the result of an attempt is written.
	onFinish func()

	claims     atomic.Int32 // of events and of deliveries
	finishing  atomic.Int32
	closedBusy atomic.Bool // closed while a result was being written
}

func newHookStore() *hookStore { return &hookStore{fakeDatabase: &fakeDatabase{Store: memory.New()}} }

func (s *hookStore) ClaimWebhookEvents(ctx context.Context, now, leaseUntil time.Time, token string, limit int) ([]*domain.WebhookEvent, error) {
	s.claims.Add(1)
	if s.onClaim != nil {
		if err := s.onClaim(); err != nil {
			return nil, err
		}
	}
	return s.fakeDatabase.ClaimWebhookEvents(ctx, now, leaseUntil, token, limit)
}

func (s *hookStore) ClaimWebhookDeliveries(ctx context.Context, now, leaseUntil time.Time, token string, limit int, skipTenants []string) ([]*domain.WebhookDelivery, error) {
	s.claims.Add(1)
	if s.onClaimDeliveries != nil {
		if err := s.onClaimDeliveries(); err != nil {
			return nil, err
		}
	}
	return s.fakeDatabase.ClaimWebhookDeliveries(ctx, now, leaseUntil, token, limit, skipTenants)
}

func (s *hookStore) FinishWebhookAttempt(ctx context.Context, d *domain.WebhookDelivery, token string) error {
	s.finishing.Add(1)
	defer s.finishing.Add(-1)
	if s.onFinish != nil {
		s.onFinish()
	}
	return s.fakeDatabase.FinishWebhookAttempt(ctx, d, token)
}

func (s *hookStore) Close() error {
	if s.finishing.Load() > 0 {
		s.closedBusy.Store(true)
	}
	return s.fakeDatabase.Close()
}

// hookEnv is a service over st with an endpoint at receiver that has n due
// deliveries.
func hookEnv(t *testing.T, st store.Store, receiver *webhooktest.Receiver, n int) (*service.Service, *domain.WebhookEndpoint) {
	t.Helper()
	env := testutil.NewEnv(t, st, func(o *service.Options) {
		o.WebhookKey, o.Webhooks = []byte("0123456789abcdef0123456789abcdef"), receiver.Sender()
	})
	ctx := context.Background()
	e, _, err := env.Svc.CreateWebhook(ctx, "", service.WebhookInput{URL: ptr(receiver.URL()), EventTypes: &[]string{"no.such"}}, service.Meta{})
	must(t, err)
	for range n {
		_, err := env.Svc.TestWebhook(ctx, "", e.ID, service.Meta{})
		must(t, err)
	}
	return env.Svc, e
}

func TestWebhookLoopSurvivesErrors(t *testing.T) {
	receiver, st := webhooktest.New(t), newHookStore()
	env := testutil.NewEnv(t, st, func(o *service.Options) {
		o.WebhookKey, o.Webhooks = []byte("0123456789abcdef0123456789abcdef"), receiver.Sender()
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tn, err := env.Svc.CreateTenant(ctx, service.TenantInput{Slug: ptr("acme"), Name: ptr("Acme")}, service.Meta{})
	must(t, err)
	_, _, err = env.Svc.CreateWebhook(ctx, tn.ID, service.WebhookInput{URL: ptr(receiver.URL()), EventTypes: &[]string{"webhook.created"}}, service.Meta{})
	must(t, err)
	var failures atomic.Int32
	st.onClaim = func() error {
		if failures.Add(1) <= 3 {
			return errors.New("the database is away")
		}
		return nil
	}
	log := &logLines{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		webhookLoop(ctx, env.Svc, slog.New(slog.NewJSONHandler(log, nil)), 10*time.Millisecond)
	}()
	eventually(t, "the delivery", func() bool { return len(receiver.Requests()) > 0 })
	cancel()
	<-done
	lines := log.with("webhook pass failed")
	if len(lines) < 3 {
		t.Fatalf("%d errors logged, want 3: %v", len(lines), lines)
	}
	for _, l := range lines[:3] {
		if l["level"] != "ERROR" || l["step"] != "dispatch" || l["error"] != "the database is away" {
			t.Errorf("logged %v", l)
		}
	}
}

// silentSender stands for receivers that accept and never answer.
type silentSender struct {
	*webhook.HTTPSender
	sending, ended atomic.Int32
}

func (s *silentSender) Send(ctx context.Context, _ webhook.Request) webhook.Result {
	s.sending.Add(1)
	defer s.ended.Add(1)
	<-ctx.Done()
	return webhook.Result{Reason: webhook.ReasonTimeout}
}

// While every send hangs, events are still fanned out; and at the stop the loop
// leaves no send behind.
func TestWebhookLoopFansOutWhileSendsHang(t *testing.T) {
	receiver, st := webhooktest.New(t), newHookStore()
	silent := &silentSender{HTTPSender: receiver.Sender()}
	env := testutil.NewEnv(t, st, func(o *service.Options) {
		o.WebhookKey, o.Webhooks = []byte("0123456789abcdef0123456789abcdef"), silent
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e, _, err := env.Svc.CreateWebhook(ctx, "", service.WebhookInput{URL: ptr(receiver.URL()), EventTypes: &[]string{"tenant.created"}}, service.Meta{})
	must(t, err)
	for range 9 {
		_, err := env.Svc.TestWebhook(ctx, "", e.ID, service.Meta{})
		must(t, err)
	}
	log, done := &logLines{}, make(chan struct{})
	go func() {
		defer close(done)
		webhookLoop(ctx, env.Svc, slog.New(slog.NewJSONHandler(log, nil)), 10*time.Millisecond)
	}()
	eventually(t, "the hanging sends", func() bool { return silent.sending.Load() == 5 })
	_, err = env.Svc.CreateTenant(ctx, service.TenantInput{Slug: ptr("acme"), Name: ptr("Acme")}, service.Meta{})
	must(t, err)
	eventually(t, "the fan-out", func() bool { return len(deliveries(t, env.Svc, e)) == 10 })
	if silent.sending.Load() != 5 || silent.ended.Load() != 0 {
		t.Errorf("%d sends begun and %d ended, want 5 and 0", silent.sending.Load(), silent.ended.Load())
	}
	cancel()
	<-done
	if silent.ended.Load() != 5 {
		t.Errorf("the loop ended before its sends: %d of 5", silent.ended.Load())
	}
	if lines := log.with("webhook pass failed"); len(lines) != 0 {
		t.Errorf("logged %v", lines)
	}
}

func TestWebhookLoopWaitsAfterAnError(t *testing.T) {
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	ctx := context.Background()
	t.Run("a pass", func(t *testing.T) {
		st := newHookStore()
		svc, e := hookEnv(t, st, webhooktest.New(t), 0)
		event := func() {
			ev := &domain.AuditEvent{ID: security.NewID(), TenantID: "t1", Type: "no.such", CreatedAt: time.Now()}
			must(t, st.AppendAuditEventWithOutbox(ctx, ev, &domain.WebhookEvent{ID: ev.ID, TenantID: ev.TenantID, Type: ev.Type,
				Payload: "{}", CreatedAt: ev.CreatedAt, ExpiresAt: ev.CreatedAt.Add(time.Hour)}))
		}
		event()
		st.onClaim = func() error { return errors.New("the database is away") }
		if webhookDispatch(ctx, svc, discard) {
			t.Error("a pass with an error asks for another at once")
		}
		st.onClaim = nil
		if !webhookDispatch(ctx, svc, discard) || len(deliveries(t, svc, e)) != 1 {
			t.Errorf("a pass that found work does not ask for another; %d deliveries", len(deliveries(t, svc, e)))
		}
		if webhookDispatch(ctx, svc, discard) {
			t.Error("a pass that found nothing asks for another at once")
		}
	})
	t.Run("a loop that always fails", func(t *testing.T) {
		st := newHookStore()
		svc, _ := hookEnv(t, st, webhooktest.New(t), 0)
		running, cancel := context.WithCancel(ctx)
		defer cancel()
		const every, enough = 20 * time.Millisecond, 5
		passes := 0
		st.onClaim = func() error {
			if passes++; passes == enough {
				cancel()
			}
			return errors.New("the database is away")
		}
		start := time.Now()
		webhookLoop(running, svc, discard, every)
		if took := time.Since(start); passes != enough || took < (enough-1)*every {
			t.Errorf("%d passes in %v, want one for each %v", passes, took, every)
		}
	})
}

// At a shutdown a pass that was cut short is not an error. What failed next to
// it still is, and so is a cancellation at any other time.
func TestWebhookPassLogsTheShutdownAtInfo(t *testing.T) {
	disk := errors.New("the disk is full")
	for _, c := range []struct {
		name     string
		shutdown bool
		err      error
		want     string
	}{
		{"cut short", true, fmt.Errorf("claim: %w", context.Canceled), "INFO"},
		{"every one cut short", true, errors.Join(context.Canceled, errors.Join(context.Canceled)), "INFO"},
		{"one of them real", true, errors.Join(context.Canceled, disk), "ERROR"},
		{"one of them real, deeper", true, fmt.Errorf("claim: %w", errors.Join(context.Canceled, errors.Join(disk))), "ERROR"},
		{"real", true, disk, "ERROR"},
		{"no shutdown", false, context.Canceled, "ERROR"},
	} {
		t.Run(c.name, func(t *testing.T) {
			st, log := newHookStore(), &logLines{}
			svc, _ := hookEnv(t, st, webhooktest.New(t), 0)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			st.onClaim = func() error {
				if c.shutdown {
					cancel()
				}
				return c.err
			}
			webhookDispatch(ctx, svc, slog.New(slog.NewJSONHandler(log, nil)))
			if lines := log.with("webhook pass failed"); len(lines) != 1 || lines[0]["level"] != c.want {
				t.Errorf("logged %v, want one line at %s", lines, c.want)
			}

			// The sending side says the same.
			st, log = newHookStore(), &logLines{}
			svc, _ = hookEnv(t, st, webhooktest.New(t), 0)
			running, stop := context.WithCancel(context.Background())
			defer stop()
			st.onClaimDeliveries = func() error {
				if c.shutdown {
					stop()
				}
				return c.err
			}
			done := make(chan struct{})
			go func() {
				defer close(done)
				webhookLoop(running, svc, slog.New(slog.NewJSONHandler(log, nil)), time.Millisecond)
			}()
			eventually(t, "the line", func() bool { return len(log.with("webhook pass failed")) > 0 })
			stop()
			<-done
			if l := log.with("webhook pass failed")[0]; l["level"] != c.want || l["step"] != "deliver" {
				t.Errorf("logged %v, want a line of deliver at %s", l, c.want)
			}
		})
	}
}

// When a transport of an extension fails, the whole server stops in order and
// says why.
func TestFailedTransportStopsTheServer(t *testing.T) {
	fail, stopped := make(chan struct{}), make(chan struct{})
	r := run(t, nil,
		Extension{Name: "broken", Serve: func(context.Context, Deps) error { <-fail; return errors.New("the port is gone") }},
		Extension{Name: "healthy", Serve: func(ctx context.Context, _ Deps) error {
			<-ctx.Done()
			time.Sleep(200 * time.Millisecond) // finishes its last calls
			close(stopped)
			return nil
		}})
	close(fail)
	if err := r.ended(); err == nil || err.Error() != "broken: the port is gone" {
		t.Errorf("Run ended with %v", err)
	}
	select {
	case <-stopped:
	default:
		t.Error("Run did not wait for the other transport")
	}
	if len(r.log.with("a transport failed; shutting down")) != 1 || len(r.log.with("stopped")) != 1 {
		t.Errorf("the log: %s", r.log)
	}
}

// A result that is being written when the server stops is written before the
// store is closed, and no new pass begins.
func TestShutdownWaitsForTheWebhookPass(t *testing.T) {
	for _, c := range []struct {
		name string
		// hang keeps an HTTP request open for longer than the shutdown may
		// take, so that Run gives up and returns an error.
		hang bool
	}{{"graceful", false}, {"shutdown timed out", true}} {
		t.Run(c.name, func(t *testing.T) {
			receiver, st := webhooktest.New(t), newHookStore()
			writing, release := make(chan struct{}, 1), make(chan struct{})
			free := sync.OnceFunc(func() { close(release) })
			defer free()
			st.onFinish = func() {
				writing <- struct{}{}
				<-release
			}
			hanging, letGo := make(chan struct{}, 1), make(chan struct{})
			defer close(letGo)
			ext := receiverExtension(receiver)
			ext.Name = "mongodb"
			ext.Database = func(context.Context, *config.Config) (Database, error) { return st, nil }
			ext.HTTP = func(Deps) (map[string]http.Handler, error) {
				return map[string]http.Handler{"GET /hang": http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					hanging <- struct{}{}
					<-letGo
				})}, nil
			}
			r := run(t, map[string]string{"CHABI_DB_DRIVER": "mongodb", "CHABI_DB_DSN": "mongodb://127.0.0.1/test",
				"CHABI_SHUTDOWN_TIMEOUT": map[bool]string{true: "50ms", false: "5s"}[c.hang]}, ext)
			ctx := context.Background()
			e, _, err := r.svc.CreateWebhook(ctx, "", service.WebhookInput{URL: ptr(receiver.URL()), EventTypes: &[]string{"no.such"}}, service.Meta{})
			must(t, err)
			_, err = r.svc.TestWebhook(ctx, "", e.ID, service.Meta{})
			must(t, err)
			<-writing
			if c.hang {
				go func() {
					if res, err := http.Get(r.base + "/hang"); err == nil {
						res.Body.Close()
					}
				}()
				<-hanging
			}

			r.cancel()
			time.Sleep(50 * time.Millisecond) // a claim that had begun ends
			claims := st.claims.Load()
			select {
			case err := <-r.done:
				t.Fatalf("Run returned during the pass: %v", err)
			case <-time.After(webhookInterval + 200*time.Millisecond): // past the next tick
			}
			free()
			if err := r.ended(); (err != nil) != c.hang {
				t.Errorf("Run ended with %v", err)
			}
			if st.closedBusy.Load() || !st.closed {
				t.Errorf("the store: closed %v, during a write %v", st.closed, st.closedBusy.Load())
			}
			if n := st.claims.Load() - claims; n != 0 {
				t.Errorf("%d claims after the shutdown began", n)
			}
			if d := deliveries(t, r.svc, e); len(d) != 1 || d[0].State != domain.DeliveryDelivered {
				t.Errorf("deliveries %+v", d)
			}
		})
	}
}
