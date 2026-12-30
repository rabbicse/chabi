package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"

	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/server"
	"github.com/rabbicse/chabi/src/internal/webhook"
	"github.com/rabbicse/chabi/src/internal/webhook/webhooktest"
	mongostore "github.com/rabbicse/chabi/src/store/mongodb"
)

var testWebhookKey = base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))

// waitUntil waits for ok, for at most limit.
func waitUntil(t *testing.T, what string, limit time.Duration, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(limit); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("still waiting for %s after %v", what, limit)
		}
	}
}

// hookBody is the body of a webhook request.
type hookBody struct {
	Version    int             `json:"version"`
	DeliveryID string          `json:"delivery_id"`
	Event      json.RawMessage `json:"event"`
}

func readHook(t *testing.T, r webhooktest.Recorded) hookBody {
	t.Helper()
	var b hookBody
	if err := json.Unmarshal(r.Body, &b); err != nil {
		t.Fatalf("the request body: %v", err)
	}
	return b
}

// exportAudit returns the lines of the tenant's audit export by event ID. The
// export holds back the events of the last ten seconds.
func (in *instance) exportAudit(tenantID, query string) map[string]string {
	in.t.Helper()
	const page = 1000
	lines := map[string]string{}
	for cursor := ""; ; {
		target := in.base + "/api/v1/tenants/" + tenantID + "/audit-events/export?limit=" + strconv.Itoa(page) + query
		if cursor != "" {
			target += "&cursor=" + cursor
		}
		req, _ := http.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("Authorization", "Bearer "+testAdminKey)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			in.t.Fatal(err)
		}
		raw, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err != nil || res.StatusCode != http.StatusOK {
			in.t.Fatalf("audit export: status %d, %v", res.StatusCode, err)
		}
		n := 0
		for sc := bufio.NewScanner(bytes.NewReader(raw)); sc.Scan(); n++ {
			var e struct{ ID string }
			if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
				in.t.Fatal(err)
			}
			lines[e.ID] = sc.Text()
		}
		if cursor = res.Header.Get("Next-Cursor"); n < page {
			return lines
		}
	}
}

// TestServerWebhooks registers a tenant's endpoint and a server-wide one
// through the real server (SQLite, migrations, the HTTP API, the worker), and
// checks what arrives at them against the audit trail. Only the address rule of
// the sender is replaced, through server.Extension.Webhooks.
func TestServerWebhooks(t *testing.T) {
	receiver := webhooktest.New(t)
	in := start(t, t.TempDir(), map[string]string{"CHABI_WEBHOOK_KEY": testWebhookKey},
		server.Extension{Name: "test-webhooks", Webhooks: receiver.Sender()})
	defer in.stop()

	var tenant, app struct {
		ID           string `json:"id"`
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	in.want("tenant", 201, &tenant, "POST", "/api/v1/tenants", testAdminKey, map[string]any{"slug": "acme", "name": "Acme"})
	in.want("application", 201, &app, "POST", "/api/v1/tenants/"+tenant.ID+"/applications", testAdminKey, map[string]any{"name": "web"})

	type made struct {
		Webhook struct {
			ID       string
			TenantID string `json:"tenant_id"`
		}
		Secret string
	}
	var ofTenant, ofServer made
	tenantHooks, serverHooks := "/api/v1/tenants/"+tenant.ID+"/webhooks", "/api/v1/webhooks"
	in.want("the tenant's endpoint", 201, &ofTenant, "POST", tenantHooks, testAdminKey,
		map[string]any{"url": receiver.URL() + "/tenant", "event_types": []string{"*"}})
	in.want("the server-wide endpoint", 201, &ofServer, "POST", serverHooks, testAdminKey,
		map[string]any{"url": receiver.URL() + "/server", "event_types": []string{"user.*"}})
	if ofTenant.Webhook.TenantID != tenant.ID || ofServer.Webhook.TenantID != "" {
		t.Fatalf("the endpoints belong to %q and %q", ofTenant.Webhook.TenantID, ofServer.Webhook.TenantID)
	}

	client := app.ClientID + ":" + app.ClientSecret
	creds := map[string]any{"email": "ada@example.com", "password": "correct horse battery"}
	in.want("register", 201, nil, "POST", "/api/v1/auth/register", client, creds)
	in.want("sign in", 200, nil, "POST", "/api/v1/auth/login", client, creds)

	// got returns the events that arrived signed with secret, by ID, and how
	// many of them are sign-ins.
	got := func(secret string) (events map[string]string, signIns int) {
		events = map[string]string{}
		for _, r := range receiver.Requests() {
			if !webhook.Verify([]byte(secret), r.Header.Get("Chabi-Signature"), r.Body, time.Now(), 5*time.Minute) {
				continue
			}
			b := readHook(t, r)
			if id := r.Header.Get("Chabi-Event-Id"); events[id] == "" {
				events[id] = string(b.Event)
				if r.Header.Get("Chabi-Event-Type") == "user.login.succeeded" {
					signIns++
				}
			}
			if b.Version != 1 || b.DeliveryID == "" || b.DeliveryID != r.Header.Get("Chabi-Delivery-Id") {
				t.Fatalf("body version %d, delivery %q; header %q", b.Version, b.DeliveryID, r.Header.Get("Chabi-Delivery-Id"))
			}
		}
		return events, signIns
	}
	type delivery struct {
		EventType     string `json:"event_type"`
		State         string
		Attempts      int
		LastStatus    int        `json:"last_status"`
		LastError     string     `json:"last_error"`
		NextAttemptAt *time.Time `json:"next_attempt_at"`
	}
	signIns := func(path, id string) []delivery {
		t.Helper()
		var all, out []delivery
		in.want("deliveries", 200, &all, "GET", path+"/"+id+"/deliveries?limit=100", testAdminKey, nil)
		for _, d := range all {
			if d.EventType == "user.login.succeeded" {
				out = append(out, d)
			}
		}
		return out
	}
	endpoints := []struct {
		name, path, id, secret string
	}{
		{"tenant", tenantHooks, ofTenant.Webhook.ID, ofTenant.Secret},
		{"server", serverHooks, ofServer.Webhook.ID, ofServer.Secret},
	}
	for _, e := range endpoints {
		waitUntil(t, "the "+e.name+"'s sign-in", 30*time.Second, func() bool { _, n := got(e.secret); return n == 1 })
		waitUntil(t, "its record", 30*time.Second, func() bool {
			l := signIns(e.path, e.id)
			return len(l) == 1 && l[0].State == "delivered" && l[0].Attempts == 1 && l[0].LastStatus == 200
		})
	}

	// A receiver that fails gets the event again later.
	receiver.Respond(http.StatusInternalServerError)
	in.want("sign in again", 200, nil, "POST", "/api/v1/auth/login", client, creds)
	for _, e := range endpoints {
		waitUntil(t, "the failed attempt of the "+e.name, 30*time.Second, func() bool {
			l := signIns(e.path, e.id)
			return len(l) == 2 && l[0].Attempts > 0
		})
		d := signIns(e.path, e.id)[0]
		if d.State != "pending" || d.Attempts != 1 || d.LastStatus != 500 || d.LastError != "status" ||
			d.NextAttemptAt == nil || time.Until(*d.NextAttemptAt) < 30*time.Second {
			t.Errorf("%s: after an answer of 500: %+v", e.name, d)
		}
	}

	// Each event that arrived is the line of the export. Only wanted events are
	// compared: one that was still queued when the endpoint was made reaches it
	// too, so the tenant's own creation may or may not be there.
	compare := func(name, secret string, wanted func(line string) bool, atLeast int) {
		t.Helper()
		var trail, events map[string]string
		same := func() bool {
			trail = in.exportAudit(tenant.ID, "")
			maps.DeleteFunc(trail, func(_, line string) bool { return !wanted(line) })
			events, _ = got(secret)
			maps.DeleteFunc(events, func(_, line string) bool { return !wanted(line) })
			return len(trail) >= atLeast && maps.Equal(events, trail)
		}
		for end := time.Now().Add(time.Minute); !same(); time.Sleep(200 * time.Millisecond) {
			if time.Now().Before(end) {
				continue
			}
			for id, line := range trail {
				if events[id] != line {
					t.Errorf("%s: in the trail %s\narrived %q", name, line, events[id])
				}
			}
			for id, line := range events {
				if trail[id] == "" {
					t.Errorf("%s: not in the trail %s", name, line)
				}
			}
			t.Fatalf("%s: %d events arrived, the trail has %d", name, len(events), len(trail))
		}
	}
	is := func(line, prefix string) bool { return strings.Contains(line, `"type":"`+prefix) }
	// webhook.created, the sign-up and two sign-ins at least.
	compare("tenant", ofTenant.Secret, func(l string) bool { return !is(l, "tenant.") && !is(l, "application.") }, 4)
	compare("server", ofServer.Secret, func(l string) bool { return is(l, "user.") }, 3)
	events, _ := got(ofServer.Secret)
	for _, line := range events {
		if !is(line, "user.") {
			t.Errorf("the server's endpoint asked for user.* and got %s", line)
		}
	}
	for _, s := range []string{ofTenant.Secret, ofServer.Secret, testWebhookKey, receiver.URL()} {
		if in.logged(s) {
			t.Error("the log contains a secret or a target")
		}
	}
}

// countingSender knows how much its instance sent.
type countingSender struct {
	webhook.Sender
	sent, busy atomic.Int32
}

func (s *countingSender) Send(ctx context.Context, r webhook.Request) webhook.Result {
	s.sent.Add(1)
	s.busy.Add(1)
	defer s.busy.Add(-1)
	return s.Sender.Send(ctx, r)
}

// TestWebhookInstancesShareDeliveries runs two servers on one database, both
// with the worker on. While both run, no delivery is made twice; when one
// stops in the middle, none is lost.
func TestWebhookInstancesShareDeliveries(t *testing.T) {
	for _, c := range []struct {
		driver string
		// dsn makes an empty database that is dropped when the test ends.
		dsn  func(t *testing.T) string
		exts []server.Extension
	}{
		// SQLite is for one instance. Here two in one process share a file, so
		// that the first round also runs where there is no database server.
		{"sqlite", func(t *testing.T) string { return "file:" + filepath.Join(t.TempDir(), "chabi.db") }, nil},
		{"postgres", postgresSchema, nil},
		{"mysql", mysqlDatabase, nil},
		{"mongodb", mongoDatabase, []server.Extension{mongostore.Extension()}},
	} {
		t.Run(c.driver, func(t *testing.T) {
			// Each has a database, a receiver and ports of its own. Together, they
			// wait only once for the leases of round two.
			t.Parallel()
			checkInstancesShareDeliveries(t, c.driver, c.dsn(t), c.exts)
		})
	}
}

func checkInstancesShareDeliveries(t *testing.T, driver, dsn string, exts []server.Extension) {
	receiver := webhooktest.New(t)
	dir := t.TempDir()
	env := map[string]string{"CHABI_DB_DRIVER": driver, "CHABI_DB_DSN": dsn, "CHABI_WEBHOOK_KEY": testWebhookKey,
		"CHABI_RATE_LIMIT_PER_MINUTE": "1000000", "CHABI_RATE_LIMIT_BURST": "1000000"}
	senders := [2]*countingSender{{Sender: receiver.Sender()}, {Sender: receiver.Sender()}}
	var running [2]*instance
	for i, s := range senders {
		running[i] = startParallel(t, dir, env, append(slices.Clone(exts), server.Extension{Name: "test-webhooks", Webhooks: s})...)
	}
	a, b := running[0], running[1]
	stopA := func() {
		if a != nil {
			a.stop()
			a = nil
		}
	}
	defer b.stop()
	defer stopA()

	var tenant, app struct {
		ID           string `json:"id"`
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	var hook struct{ Webhook struct{ ID string } }
	a.want("tenant", 201, &tenant, "POST", "/api/v1/tenants", testAdminKey, map[string]any{"slug": "acme", "name": "Acme"})
	a.want("application", 201, &app, "POST", "/api/v1/tenants/"+tenant.ID+"/applications", testAdminKey, map[string]any{"name": "web"})
	a.want("endpoint", 201, &hook, "POST", "/api/v1/tenants/"+tenant.ID+"/webhooks", testAdminKey,
		map[string]any{"url": receiver.URL(), "event_types": []string{"user.login.succeeded"}})
	const users = 8
	for i := range users {
		a.want("register", 201, nil, "POST", "/api/v1/auth/register", app.ClientID+":"+app.ClientSecret,
			map[string]any{"email": fmt.Sprintf("u%d@example.com", i), "password": "correct horse battery"})
	}
	// signIn signs in n times at the first instance, users at a time.
	signIn := func(n int) {
		t.Helper()
		base, errs := a.base, make(chan error, users)
		for i := range users {
			go func() {
				body := fmt.Sprintf(`{"email":"u%d@example.com","password":"correct horse battery"}`, i)
				for range n / users {
					req, _ := http.NewRequest(http.MethodPost, base+"/api/v1/auth/login", strings.NewReader(body))
					req.Header.Set("Content-Type", "application/json")
					req.SetBasicAuth(app.ClientID, app.ClientSecret)
					res, err := http.DefaultClient.Do(req)
					if err == nil {
						_, _ = io.Copy(io.Discard, res.Body)
						if res.Body.Close(); res.StatusCode != http.StatusOK {
							err = fmt.Errorf("status %d", res.StatusCode)
						}
					}
					if err != nil {
						errs <- err
						return
					}
				}
				errs <- nil
			}()
		}
		for range users {
			if err := <-errs; err != nil {
				t.Fatalf("sign in: %v", err)
			}
		}
	}
	// arrived counts the requests by event ID, and by delivery ID.
	arrived := func() (events, deliveries map[string]int) {
		events, deliveries = map[string]int{}, map[string]int{}
		for _, r := range receiver.Requests() {
			events[r.Header.Get("Chabi-Event-Id")]++
			deliveries[r.Header.Get("Chabi-Delivery-Id")]++
		}
		return events, deliveries
	}
	// missing lists the events of the trail that have not arrived.
	missing := func(trail map[string]string) (ids []string) {
		events, _ := arrived()
		for id := range trail {
			if events[id] == 0 {
				ids = append(ids, id)
			}
		}
		return ids
	}

	// signIns returns the n sign-ins of the trail.
	signIns := func(n int) (trail map[string]string) {
		t.Helper()
		waitUntil(t, "the sign-ins in the export", time.Minute, func() bool {
			trail = b.exportAudit(tenant.ID, "&type=user.login.succeeded")
			return len(trail) >= n
		})
		if len(trail) != n {
			t.Fatalf("%d sign-ins in the trail, want %d", len(trail), n)
		}
		return trail
	}

	// Round one: the receiver holds its answers until both instances are
	// sending, so that both have a part in it.
	receiver.RespondWith(func(http.ResponseWriter, *http.Request) {
		for range 100 {
			if senders[0].sent.Load() > 0 && senders[1].sent.Load() > 0 {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
	})
	const first, second = 200, 96 // multiples of users
	signIn(first)
	trail := signIns(first)
	waitUntil(t, "the events of round one", 2*time.Minute, func() bool { return len(missing(trail)) == 0 })
	// If both instances had taken one delivery, its second request would be here by
	// now. One whose result was not recorded comes back only after its lease.
	time.Sleep(3 * time.Second)
	if _, deliveries := arrived(); len(deliveries) != first || len(receiver.Requests()) != first {
		t.Errorf("%d requests for %d deliveries, want %d of each", len(receiver.Requests()), len(deliveries), first)
	}
	if n, m := senders[0].sent.Load(), senders[1].sent.Load(); n == 0 || m == 0 {
		t.Errorf("the instances sent %d and %d", n, m)
	}
	if driver == "sqlite" {
		return // round two waits for a lease to run out, which takes a minute
	}

	// Round two: the first instance stops while it is sending. What it had
	// claimed and not finished goes out again when the leases have run out.
	stopped := make(chan struct{})
	receiver.RespondWith(func(http.ResponseWriter, *http.Request) {
		select {
		case <-stopped:
		case <-time.After(8 * time.Second):
		}
	})
	signIn(second)
	waitUntil(t, "the first instance to be sending", 30*time.Second, func() bool { return senders[0].busy.Load() > 0 })
	stopA()
	// total counts the endpoint's deliveries in one state, or all with "".
	total := func(state string) int {
		t.Helper()
		status, out := b.callRaw("GET", "/api/v1/tenants/"+tenant.ID+"/webhooks/"+hook.Webhook.ID+"/deliveries?limit=1&state="+state, testAdminKey, nil)
		meta, _ := out["meta"].(map[string]any)
		page, _ := meta["pagination"].(map[string]any)
		n, ok := page["total"].(float64)
		if status != http.StatusOK || !ok {
			t.Fatalf("list the deliveries: status %d, total %v", status, page["total"])
		}
		return int(n)
	}
	if total("pending") == 0 {
		t.Error("nothing was left to deliver when the first instance stopped")
	}
	close(stopped)
	trail = signIns(first + second)
	waitUntil(t, "the events of round two", 3*time.Minute, func() bool { return len(missing(trail)) == 0 })
	// The receiver counts a request before it answers, so an event that the
	// first instance was sending has arrived already. That another instance
	// took it over shows only in its record.
	waitUntil(t, "every delivery to be delivered", 2*time.Minute, func() bool { return total("delivered") == first+second })
	if n := total(""); n != first+second {
		t.Errorf("%d deliveries, want %d", n, first+second)
	}
}

// mongoDatabase returns the DSN of a new database name on the server of
// CHABI_TEST_MONGODB_DSN. The database is dropped when the test ends.
func mongoDatabase(t *testing.T) string {
	t.Helper()
	dsn := serviceDSN(t, "CHABI_TEST_MONGODB_DSN")
	base, query, _ := strings.Cut(dsn, "?")
	slash := strings.LastIndexByte(base, '/')
	if slash < len("mongodb://") {
		t.Fatal("CHABI_TEST_MONGODB_DSN has no database name")
	}
	client, err := mongo.Connect(options.Client().ApplyURI(dsn))
	if err != nil {
		t.Fatal("CHABI_TEST_MONGODB_DSN is not a valid connection string")
	}
	name := "chabi_test_" + security.NewID()[:8]
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if client.Database(name).Drop(ctx) != nil {
			t.Error("cannot drop the test database")
		}
		_ = client.Disconnect(ctx)
	})
	return base[:slash+1] + name + "?" + query
}
