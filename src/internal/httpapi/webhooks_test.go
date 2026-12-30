package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/httpapi"
	"github.com/rabbicse/chabi/src/internal/ratelimit"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/internal/store/memory"
	"github.com/rabbicse/chabi/src/internal/testutil"
	"github.com/rabbicse/chabi/src/internal/webhook"
)

const (
	hookURL     = "https://siem.example.com/chabi"
	serverHooks = "/api/v1/webhooks"
)

func tenantHooks(tenantID string) string { return "/api/v1/tenants/" + tenantID + "/webhooks" }

// hookSender stands in for the network. It applies the real URL rules and
// answers result (200 when zero) to every request.
type hookSender struct {
	mu     sync.Mutex
	sent   []webhook.Request
	result webhook.Result
}

func (s *hookSender) CheckURL(raw string) error {
	return webhook.CheckURL(raw, false, webhook.Public)
}

func (s *hookSender) Send(_ context.Context, r webhook.Request) webhook.Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sent = append(s.sent, r)
	if s.result == (webhook.Result{}) {
		return webhook.Result{Status: 200}
	}
	return s.result
}

func (s *hookSender) answer(r webhook.Result) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.result = r
}

type hookHarness struct {
	*harness
	sender *hookSender
}

// newHookHarness is a server with webhooks on. Deliveries are made only by
// work.
func newHookHarness(t *testing.T, mod func(*httpapi.Config)) *hookHarness {
	t.Helper()
	sender := &hookSender{}
	env := testutil.NewEnv(t, memory.New(), func(o *service.Options) {
		o.WebhookKey, o.Webhooks = []byte("0123456789abcdef0123456789abcdef"), sender
	})
	cfg := httpapi.Config{AdminKey: adminKey, Version: "test"}
	if mod != nil {
		mod(&cfg)
	}
	srv := httptest.NewServer(httpapi.New(env.Svc, cfg, testutil.Logger()))
	t.Cleanup(srv.Close)
	return &hookHarness{&harness{t: t, env: env, srv: srv}, sender}
}

// work makes one dispatch pass, and delivery passes until nothing is due: one
// pass sends at most five deliveries of a tenant.
func (h *hookHarness) work() {
	h.t.Helper()
	if _, err := h.env.Svc.DispatchWebhooks(context.Background()); err != nil {
		h.t.Fatal(err)
	}
	for {
		n, err := h.env.Svc.DeliverWebhooks(context.Background())
		if err != nil {
			h.t.Fatal(err)
		}
		if n == 0 {
			return
		}
	}
}

type hookView struct {
	ID         string   `json:"id"`
	TenantID   *string  `json:"tenant_id"`
	URL        string   `json:"url"`
	EventTypes []string `json:"event_types"`
	Status     string   `json:"status"`
}

type deliveryView struct {
	ID            string         `json:"id"`
	EndpointID    string         `json:"endpoint_id"`
	EventID       string         `json:"event_id"`
	EventType     string         `json:"event_type"`
	Event         map[string]any `json:"event"`
	State         string         `json:"state"`
	Attempts      int            `json:"attempts"`
	NextAttemptAt *time.Time     `json:"next_attempt_at"`
	LastStatus    int            `json:"last_status"`
	LastError     string         `json:"last_error"`
	FinishedAt    *time.Time     `json:"finished_at"`
}

// data decodes the data of a response.
func data[T any](t *testing.T, r response) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(r.Body.Data, &v); err != nil {
		t.Fatalf("%v: %s", err, r.Raw)
	}
	return v
}

// create registers an endpoint under base and returns it with its secret.
func (h *hookHarness) create(base, auth string, types ...string) (hookView, string) {
	h.t.Helper()
	r := h.expect(h.do("POST", base, auth, M{"url": hookURL, "event_types": types}), 201, "")
	v := data[struct {
		Webhook hookView
		Secret  string
	}](h.t, r)
	return v.Webhook, v.Secret
}

// hookCall is one of the nine operations under a prefix.
type hookCall struct {
	method, path string
	body         any
}

func hookCalls(base, id, deliveryID string) map[string]hookCall {
	return map[string]hookCall{
		"create":     {"POST", base, M{"url": hookURL, "event_types": []string{"*"}}},
		"list":       {"GET", base, nil},
		"get":        {"GET", base + "/" + id, nil},
		"update":     {"PATCH", base + "/" + id, M{"description": "changed"}},
		"delete":     {"DELETE", base + "/" + id, nil},
		"rotate":     {"POST", base + "/" + id + "/rotate-secret", nil},
		"test":       {"POST", base + "/" + id + "/test", nil},
		"deliveries": {"GET", base + "/" + id + "/deliveries", nil},
		"redeliver":  {"POST", base + "/" + id + "/deliveries/" + deliveryID + "/redeliver", nil},
	}
}

func TestWebhooksOverREST(t *testing.T) {
	for _, scope := range []string{"tenant", "server"} {
		t.Run(scope, func(t *testing.T) {
			h := newHookHarness(t, nil)
			tid, client := h.tenant("acme")
			base, auth, wantTenant := serverHooks, adminKey, ""
			if scope == "tenant" {
				uid, access, _ := h.user(client, "admin@example.com")
				h.makeAdmin(tid, uid)
				base, auth, wantTenant = tenantHooks(tid), access, tid
			}
			h.work() // what the setup did is behind us

			r := h.expect(h.do("POST", base, auth, M{"url": hookURL, "description": "SIEM", "event_types": []string{"user.login.*"}}), 201, "")
			made := data[struct {
				Webhook hookView
				Secret  string
			}](t, r)
			hook := made.Webhook
			if !strings.HasPrefix(made.Secret, "whsec_") || hook.URL != hookURL || hook.Status != "active" ||
				hook.TenantID == nil || *hook.TenantID != wantTenant || !slices.Equal(hook.EventTypes, []string{"user.login.*"}) {
				t.Fatalf("created: %s", r.Raw)
			}
			path := base + "/" + hook.ID
			created := etag(t, r)

			list := h.expect(h.do("GET", base, auth, nil), 200, "")
			if got := data[[]hookView](t, list); len(got) != 1 || got[0].ID != hook.ID || list.Body.Meta.Pagination.Total != 1 {
				t.Fatalf("list: %s", list.Raw)
			}
			got := h.expect(h.do("GET", path, auth, nil), 200, "")
			if data[hookView](t, got).ID != hook.ID || etag(t, got) != created {
				t.Fatalf("get: %q, created with %q: %s", etag(t, got), created, got.Raw)
			}
			// A tag does not cover the delivery counters, so a 304 could hide a change.
			h.expect(h.do("GET", path, auth, nil, "If-None-Match", created), 400, "precondition_not_supported")
			h.expect(h.do("DELETE", path, auth, nil, "If-Match", created), 400, "precondition_not_supported")

			upd := h.expect(h.do("PATCH", path, auth, M{"description": "SIEM two"}, "If-Match", created), 200, "")
			if etag(t, upd) == created || upd.get(t, "description") != "SIEM two" || upd.get(t, "url") != hookURL {
				t.Fatalf("update: %s", upd.Raw)
			}
			h.expect(h.do("PATCH", path, auth, M{"description": "late"}, "If-Match", created), 412, "precondition_failed")

			rot := h.expect(h.do("POST", path+"/rotate-secret", auth, nil), 200, "")
			if s := rot.get(t, "secret"); !strings.HasPrefix(s, "whsec_") || s == made.Secret {
				t.Fatalf("rotate: %s", rot.Raw)
			}
			if tag := etag(t, rot); tag != etag(t, h.do("GET", path, auth, nil)) || !strings.Contains(rot.Raw, `"previous_secret_until"`) {
				t.Fatalf("rotate: tag %s: %s", tag, rot.Raw)
			}

			// A test delivery, whatever the filters are.
			test := h.expect(h.do("POST", path+"/test", auth, nil), 202, "")
			d := data[deliveryView](t, test)
			if d.State != "pending" || d.EventType != "webhook.test" || d.EndpointID != hook.ID || d.NextAttemptAt == nil ||
				d.Event["type"] != "webhook.test" || d.Event["id"] != d.EventID {
				t.Fatalf("test: %s", test.Raw)
			}
			h.expect(h.do("POST", path+"/deliveries/"+d.ID+"/redeliver", auth, nil), 409, "conflict") // still pending

			// A real event passes the filter; the passes send both.
			h.env.Clock.Advance(time.Second)
			h.do("POST", "/api/v1/auth/login", client, M{"email": "admin@example.com", "password": "wrong password"})
			if scope == "server" {
				h.user(client, "bob@example.com")
			}
			h.work()
			r = h.expect(h.do("GET", path+"/deliveries", auth, nil), 200, "")
			all := data[[]deliveryView](t, r)
			if len(all) < 2 || r.Body.Meta.Pagination.Total != len(all) {
				t.Fatalf("deliveries: %s", r.Raw)
			}
			for _, d := range all {
				if d.State != "delivered" || d.Attempts != 1 || d.LastStatus != 200 || d.LastError != "" || d.FinishedAt == nil ||
					d.NextAttemptAt != nil || d.Event["id"] != d.EventID || !strings.HasPrefix(d.EventType, "user.login.") && d.EventType != "webhook.test" {
					t.Fatalf("delivery %+v", d)
				}
			}
			if n := len(data[[]deliveryView](t, h.expect(h.do("GET", path+"/deliveries?state=pending", auth, nil), 200, ""))); n != 0 {
				t.Fatalf("%d pending deliveries", n)
			}
			// The cursor goes through all of them, one at a time.
			var ids []string
			for next := ""; ; {
				q := path + "/deliveries?state=delivered&limit=1"
				if next != "" {
					q += "&cursor=" + next
				}
				r := h.expect(h.do("GET", q, auth, nil), 200, "")
				for _, d := range data[[]deliveryView](t, r) {
					ids = append(ids, d.ID)
				}
				if next = r.Body.Meta.Pagination.NextCursor; next == "" {
					break
				}
			}
			if len(ids) != len(all) || ids[0] != all[0].ID || ids[len(ids)-1] != all[len(all)-1].ID {
				t.Fatalf("paged %v, want the %d of %s", ids, len(all), r.Raw)
			}

			again := h.expect(h.do("POST", path+"/deliveries/"+d.ID+"/redeliver", auth, nil), 202, "")
			if v := data[deliveryView](t, again); v.ID != d.ID || v.EventID != d.EventID || v.State != "pending" || v.NextAttemptAt == nil {
				t.Fatalf("redeliver: %s", again.Raw)
			}
			h.expect(h.do("POST", path+"/deliveries/nope/redeliver", auth, nil), 404, "not_found")

			off := h.expect(h.do("PATCH", path, auth, M{"enabled": false}), 200, "")
			if off.get(t, "status") != "disabled" || off.get(t, "disabled_reason") != "admin" {
				t.Fatalf("disabled: %s", off.Raw)
			}
			h.expect(h.do("POST", path+"/test", auth, nil), 409, "webhook_disabled")

			h.expect(h.do("DELETE", path, auth, nil), 204, "")
			h.expect(h.do("GET", path, auth, nil), 404, "not_found")
			h.expect(h.do("GET", path+"/deliveries", auth, nil), 404, "not_found")
		})
	}
}

// keysOf collects every object key in a JSON value.
func keysOf(v any, into map[string]bool) {
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			into[k] = true
			keysOf(x, into)
		}
	case []any:
		for _, x := range v {
			keysOf(x, into)
		}
	}
}

func TestWebhookSecretIsShownOnce(t *testing.T) {
	for _, scope := range []string{"tenant", "server"} {
		t.Run(scope, func(t *testing.T) {
			h := newHookHarness(t, nil)
			tid, _ := h.tenant("acme")
			base, tenantID := serverHooks, ""
			if scope == "tenant" {
				base, tenantID = tenantHooks(tid), tid
			}
			var secrets []string // every plain and sealed one so far
			seal := func(id string) {
				t.Helper()
				e, err := h.env.Store.GetWebhookEndpoint(context.Background(), tenantID, id)
				if err != nil || e.Secret == "" {
					t.Fatalf("no sealed secret: %v", err)
				}
				secrets = append(secrets, e.Secret)
				if e.PreviousSecret != "" {
					secrets = append(secrets, e.PreviousSecret)
				}
			}
			shown := func(what string, r response) string {
				t.Helper()
				s := r.get(t, "secret")
				if s == "" || strings.Count(r.Raw, s) != 1 || strings.Count(r.Raw, `"secret"`) != 1 {
					t.Fatalf("%s does not show the secret exactly once: %s", what, r.Raw)
				}
				return s
			}
			hidden := func(what string, r response) {
				t.Helper()
				for _, s := range secrets {
					if strings.Contains(r.Raw, s) {
						t.Fatalf("%s holds a secret: %s", what, r.Raw)
					}
				}
				var body any
				if r.Raw != "" {
					if err := json.Unmarshal([]byte(r.Raw), &body); err != nil {
						t.Fatal(err)
					}
				}
				keys := map[string]bool{}
				keysOf(body, keys)
				for k := range keys {
					// previous_secret_until is a time, not a secret.
					if strings.Contains(k, "secret") && k != "previous_secret_until" || strings.Contains(k, "lease") {
						t.Fatalf("%s has the key %q: %s", what, k, r.Raw)
					}
				}
			}

			r := h.expect(h.do("POST", base, adminKey, M{"url": hookURL, "event_types": []string{"*"}}), 201, "")
			first := shown("create", r)
			hook := data[struct{ Webhook hookView }](t, r).Webhook
			seal(hook.ID)
			if strings.Contains(r.Raw, secrets[0]) {
				t.Fatalf("create holds the sealed secret: %s", r.Raw)
			}
			path := base + "/" + hook.ID
			rot := h.expect(h.do("POST", path+"/rotate-secret", adminKey, nil), 200, "")
			second := shown("rotate", rot)
			seal(hook.ID)
			secrets = append(secrets, first)
			for _, s := range secrets {
				if strings.Contains(rot.Raw, s) {
					t.Fatalf("rotate holds an old or a sealed secret: %s", rot.Raw)
				}
			}
			secrets = append(secrets, second)

			hidden("list", h.expect(h.do("GET", base, adminKey, nil), 200, ""))
			hidden("get", h.expect(h.do("GET", path, adminKey, nil), 200, ""))
			hidden("patch", h.expect(h.do("PATCH", path, adminKey, M{"description": "x"}), 200, ""))
			test := h.expect(h.do("POST", path+"/test", adminKey, nil), 202, "")
			hidden("test", test)
			h.sender.answer(webhook.Result{Status: 500, Reason: webhook.ReasonStatus})
			h.work() // claims it, so the record has had a lease
			hidden("deliveries", h.expect(h.do("GET", path+"/deliveries", adminKey, nil), 200, ""))
			h.sender.answer(webhook.Result{Status: 200})
			h.env.Clock.Advance(time.Hour)
			h.work()
			hidden("redeliver", h.expect(h.do("POST", path+"/deliveries/"+test.get(t, "id")+"/redeliver", adminKey, nil), 202, ""))
			hidden("delete", h.expect(h.do("DELETE", path, adminKey, nil), 204, ""))
			if tenantID != "" {
				hidden("audit events", h.expect(h.do("GET", "/api/v1/tenants/"+tid+"/audit-events", adminKey, nil), 200, ""))
			}
		})
	}
}

func TestWebhookRoutesAreTenantScoped(t *testing.T) {
	h := newHookHarness(t, nil)
	tidA, clientA := h.tenant("acme")
	tidB, _ := h.tenant("beta")
	uid, adminA, _ := h.user(clientA, "admin@example.com")
	h.makeAdmin(tidA, uid)
	_, plain, _ := h.user(clientA, "ada@example.com")

	hookA, _ := h.create(tenantHooks(tidA), adminA, "*")
	hookB, _ := h.create(tenantHooks(tidB), adminKey, "*")
	hookS, _ := h.create(serverHooks, adminKey, "*")
	delivery := func(base, id string) string {
		return h.expect(h.do("POST", base+"/"+id+"/test", adminKey, nil), 202, "").get(t, "id")
	}
	dA, dB, dS := delivery(tenantHooks(tidA), hookA.ID), delivery(tenantHooks(tidB), hookB.ID), delivery(serverHooks, hookS.ID)

	for what, c := range map[string]struct {
		base, id, delivery, auth string
		status                   int
		code                     string
	}{
		"administrator of A on B":                        {tenantHooks(tidB), hookB.ID, dB, adminA, 403, "forbidden"},
		"administrator of A on the server":               {serverHooks, hookS.ID, dS, adminA, 403, "forbidden"},
		"administrator of A on the server, own endpoint": {serverHooks, hookA.ID, dA, adminA, 403, "forbidden"},
		"plain user on A":                                {tenantHooks(tidA), hookA.ID, dA, plain, 403, "forbidden"},
		"plain user on the server":                       {serverHooks, hookS.ID, dS, plain, 403, "forbidden"},
		"no token on A":                                  {tenantHooks(tidA), hookA.ID, dA, "", 401, "unauthenticated"},
		"no token on the server":                         {serverHooks, hookS.ID, dS, "", 401, "unauthenticated"},
		"root, A's under B":                              {tenantHooks(tidB), hookA.ID, dA, adminKey, 404, "not_found"},
		"root, the server's under a tenant":              {tenantHooks(tidA), hookS.ID, dS, adminKey, 404, "not_found"},
		"administrator of A, the server's under A":       {tenantHooks(tidA), hookS.ID, dS, adminA, 404, "not_found"},
		"administrator of A, B's under A":                {tenantHooks(tidA), hookB.ID, dB, adminA, 404, "not_found"},
		"root, a tenant's under the server":              {serverHooks, hookA.ID, dA, adminKey, 404, "not_found"},
	} {
		for op, call := range hookCalls(c.base, c.id, c.delivery) {
			if c.status == 404 && (op == "create" || op == "list") {
				continue // no endpoint is named
			}
			if r := h.do(call.method, call.path, c.auth, call.body); r.Status != c.status || r.code() != c.code {
				t.Errorf("%s, %s: got %d %q, want %d %q", what, op, r.Status, r.code(), c.status, c.code)
			}
		}
	}

	// Another endpoint's delivery is not reached through one's own.
	h.expect(h.do("POST", tenantHooks(tidA)+"/"+hookA.ID+"/deliveries/"+dB+"/redeliver", adminA, nil), 404, "not_found")
	// Each list has its own endpoints only.
	for base, want := range map[string]string{tenantHooks(tidA): hookA.ID, tenantHooks(tidB): hookB.ID, serverHooks: hookS.ID} {
		if got := data[[]hookView](t, h.expect(h.do("GET", base, adminKey, nil), 200, "")); len(got) != 1 || got[0].ID != want {
			t.Errorf("%s: %+v, want only %s", base, got, want)
		}
	}
	// A path without its tenant is not the server's.
	if r := h.do("GET", "/api/v1/tenants//webhooks", adminKey, nil); r.Status != 404 || strings.Contains(r.Raw, hookS.ID) {
		t.Errorf("an empty tenant ID: %d %s", r.Status, r.Raw)
	}
	h.expect(h.do("GET", tenantHooks("nope"), adminKey, nil), 404, "not_found")
}

func TestWebhookRoutesNeedTheKey(t *testing.T) {
	h := newHarness(t, nil)
	tid, _ := h.tenant("acme")
	n := 0
	for _, base := range []string{tenantHooks(tid), serverHooks} {
		for op, c := range hookCalls(base, "some-id", "some-delivery") {
			n++
			h.expect(h.do(c.method, c.path, "", c.body), 401, "unauthenticated")
			h.expect(h.do(c.method, c.path, adminKey, c.body), 403, "webhooks_unavailable")
			if op == "create" || op == "update" { // whatever the body is
				h.expect(h.do(c.method, c.path, adminKey, `{"nope":1}`), 403, "webhooks_unavailable")
			}
		}
	}
	if n != 18 {
		t.Fatalf("%d operations, want 18", n)
	}
}

func TestWebhookTestIsThrottled(t *testing.T) {
	for _, op := range []string{"test", "redeliver"} {
		for _, scope := range []string{"tenant", "server"} {
			t.Run(op+"_"+scope, func(t *testing.T) {
				h := newHookHarness(t, func(c *httpapi.Config) { c.Limiter = ratelimit.New(1, 4) })
				tid, _ := h.tenant("acme")
				base := serverHooks
				if scope == "tenant" {
					base = tenantHooks(tid)
				}
				hook, _ := h.create(base, adminKey, "*")
				c := hookCalls(base, hook.ID, "nope")[op]
				limited := false
				for range 5 {
					r := h.do(c.method, c.path, adminKey, nil)
					limited = limited || r.Status == 429 && r.code() == "rate_limited" && r.Header.Get("Retry-After") != ""
				}
				if !limited {
					t.Fatalf("%s is not rate limited", c.path)
				}
				// The limit is on what sends, not on reading.
				h.expect(h.do("GET", base+"/"+hook.ID+"/deliveries", adminKey, nil), 200, "")
			})
		}
	}
}

func TestWebhookValidationOverREST(t *testing.T) {
	h := newHookHarness(t, nil)
	tid, _ := h.tenant("acme")
	base := tenantHooks(tid)
	good := []string{"*"}
	for name, c := range map[string]struct {
		body  any
		code  string
		field string
	}{
		"http":            {M{"url": "http://siem.example.com/", "event_types": good}, "validation_failed", "url"},
		"private address": {M{"url": "https://10.0.0.1/", "event_types": good}, "validation_failed", "url"},
		"no url":          {M{"event_types": good}, "validation_failed", "url"},
		"no event types":  {M{"url": hookURL}, "validation_failed", "event_types"},
		"empty types":     {M{"url": hookURL, "event_types": []string{}}, "validation_failed", "event_types"},
		"bad filter":      {M{"url": hookURL, "event_types": []string{"User.*"}}, "validation_failed", "event_types"},
		"unknown field":   {M{"url": hookURL, "event_types": good, "secret": "mine"}, "invalid_json", ""},
	} {
		r := h.expect(h.do("POST", base, adminKey, c.body), 400, c.code)
		if c.field != "" && r.Body.Error.Details[c.field] == "" {
			t.Errorf("%s: the field is not named: %s", name, r.Raw)
		}
	}
	h.expect(h.do("POST", base, adminKey, M{"url": hookURL, "event_types": good}, "Idempotency-Key", "k"), 400, "validation_failed")

	hook, _ := h.create(base, adminKey, "*")
	for range 9 {
		h.create(base, adminKey, "*")
	}
	h.expect(h.do("POST", base, adminKey, M{"url": hookURL, "event_types": good}), 409, "webhook_limit_reached")
	h.create(serverHooks, adminKey, "*") // counted apart

	r := h.expect(h.do("GET", base+"/"+hook.ID+"/deliveries?state=banana", adminKey, nil), 400, "validation_failed")
	if r.Body.Error.Details["state"] == "" {
		t.Errorf("the field is not named: %s", r.Raw)
	}
	h.expect(h.do("GET", base+"/"+hook.ID+"/deliveries?limit=101", adminKey, nil), 400, "validation_failed")
	h.expect(h.do("GET", base+"?cursor=garbage", adminKey, nil), 400, "validation_failed")
	h.expect(h.do("PATCH", base+"/"+hook.ID, adminKey, M{"url": "https://127.0.0.1/"}), 400, "validation_failed")
	h.expect(h.do("PATCH", base+"/"+hook.ID, adminKey, M{"status": "disabled"}), 400, "invalid_json")
}

// A tenant is not told that a name of its URL leads to a refused address; the
// root administrator is, for a server-wide endpoint.
func TestWebhookRefusedAddressOverREST(t *testing.T) {
	h := newHookHarness(t, nil)
	tid, _ := h.tenant("acme")
	h.sender.answer(webhook.Result{Reason: webhook.ReasonBlockedAddress})
	for base, want := range map[string]string{tenantHooks(tid): "dns", serverHooks: "blocked_address"} {
		hook, _ := h.create(base, adminKey, "webhook.none")
		h.expect(h.do("POST", base+"/"+hook.ID+"/test", adminKey, nil), 202, "")
		h.work()
		r := h.expect(h.do("GET", base+"/"+hook.ID+"/deliveries", adminKey, nil), 200, "")
		if got := data[[]deliveryView](t, r); len(got) != 1 || got[0].LastError != want || got[0].State != domain.DeliveryPending || got[0].NextAttemptAt == nil {
			t.Errorf("%s: %s, want the reason %q", base, r.Raw, want)
		}
	}
}
