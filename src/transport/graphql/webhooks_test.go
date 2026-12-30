package graphqlapi_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/rabbicse/chabi/src/internal/webhook"
)

const (
	hookFields = `id tenantId url description eventTypes status disabledReason consecutiveFailures failingSince
		lastSuccessAt lastFailureAt previousSecretUntil createdAt updatedAt etag`
	deliveryFields = `id endpointId eventId eventType state attempts nextAttemptAt lastStatus lastError createdAt finishedAt
		event { id tenantId type actorType actorId targetId ip userAgent requestId metadata createdAt }`

	createHook = `mutation($t: ID, $in: WebhookInput!) { createWebhook(tenantId: $t, input: $in) { secret webhook { ` + hookFields + ` } } }`
	listHooks  = `query($t: ID, $limit: Int, $cursor: String) { webhooks(tenantId: $t, limit: $limit, cursor: $cursor) {
		items { ` + hookFields + ` } total nextCursor } }`
	getHook    = `query($t: ID, $id: ID!) { webhook(tenantId: $t, id: $id) { ` + hookFields + ` } }`
	updateHook = `mutation($t: ID, $id: ID!, $in: WebhookInput!, $m: String) {
		updateWebhook(tenantId: $t, id: $id, input: $in, ifMatch: $m) { ` + hookFields + ` } }`
	deleteHook     = `mutation($t: ID, $id: ID!) { deleteWebhook(tenantId: $t, id: $id) }`
	rotateHook     = `mutation($t: ID, $id: ID!) { rotateWebhookSecret(tenantId: $t, id: $id) { secret webhook { ` + hookFields + ` } } }`
	testHook       = `mutation($t: ID, $id: ID!) { testWebhook(tenantId: $t, id: $id) { ` + deliveryFields + ` } }`
	hookDeliveries = `query($t: ID, $id: ID!, $state: String, $limit: Int, $offset: Int, $cursor: String) {
		webhookDeliveries(tenantId: $t, webhookId: $id, state: $state, limit: $limit, offset: $offset, cursor: $cursor) {
			items { ` + deliveryFields + ` } total nextCursor } }`
	redeliverHook = `mutation($t: ID, $id: ID!, $d: ID!) { redeliverWebhook(tenantId: $t, webhookId: $id, deliveryId: $d) { ` + deliveryFields + ` } }`
)

func hookInput(types ...string) M {
	return M{"url": "https://siem.example.com/chabi", "description": "SIEM", "eventTypes": types}
}

func TestWebhooks(t *testing.T) {
	for _, scope := range []string{"tenant", "server"} {
		t.Run(scope, func(t *testing.T) {
			h := newHarness(t, withWebhooks(&hookSender{}))
			tid, client := h.tenant("acme")
			uid, access, _ := h.user(client, "admin@example.com")
			auth, tenant := adminKey, any(nil)
			if scope == "tenant" {
				h.makeAdmin(tid, uid)
				auth, tenant = access, tid
			}
			h.work() // what the setup did is behind us
			call := func(query string, more ...any) result {
				t.Helper()
				v := M{"t": tenant}
				for i := 0; i+1 < len(more); i += 2 {
					v[more[i].(string)] = more[i+1]
				}
				return h.gql(auth, query, v)
			}

			made := h.ok(call(createHook, "in", hookInput("user.login.*")))
			secret, id, tag := made.str("createWebhook.secret"), made.str("createWebhook.webhook.id"), made.str("createWebhook.webhook.etag")
			if !strings.HasPrefix(secret, "whsec_") || made.at("createWebhook.webhook.tenantId") != tenant ||
				made.str("createWebhook.webhook.status") != "active" || made.at("createWebhook.webhook.disabledReason") != nil ||
				made.str("createWebhook.webhook.eventTypes.0") != "user.login.*" {
				t.Fatalf("created: %s", made.Raw)
			}
			if r := h.ok(call(listHooks)); r.num("webhooks.total") != 1 || r.str("webhooks.items.0.id") != id || r.str("webhooks.items.0.etag") != tag {
				t.Fatalf("list: %s", r.Raw)
			}
			if r := h.ok(call(getHook, "id", id)); r.str("webhook.etag") != tag || r.str("webhook.url") != "https://siem.example.com/chabi" {
				t.Fatalf("get: %s", r.Raw)
			}

			r := h.ok(call(updateHook, "id", id, "in", M{"description": "two"}, "m", tag))
			if r.str("updateWebhook.description") != "two" || r.str("updateWebhook.etag") == tag || r.str("updateWebhook.eventTypes.0") != "user.login.*" {
				t.Fatalf("update: %s", r.Raw)
			}
			h.fails(call(updateHook, "id", id, "in", M{"description": "late"}, "m", tag), "precondition_failed")
			h.fails(call(updateHook, "id", id, "in", M{"description": "late"}, "m", ""), "validation_failed")

			r = h.ok(call(rotateHook, "id", id))
			if s := r.str("rotateWebhookSecret.secret"); !strings.HasPrefix(s, "whsec_") || s == secret || r.at("rotateWebhookSecret.webhook.previousSecretUntil") == nil {
				t.Fatalf("rotate: %s", r.Raw)
			}

			r = h.ok(call(testHook, "id", id))
			did := r.str("testWebhook.id")
			wantTenant := ""
			if scope == "tenant" {
				wantTenant = tid
			}
			if r.str("testWebhook.state") != "pending" || r.at("testWebhook.nextAttemptAt") == nil || r.at("testWebhook.lastStatus") != nil ||
				r.str("testWebhook.event.type") != "webhook.test" || r.str("testWebhook.event.id") != r.str("testWebhook.eventId") ||
				r.str("testWebhook.event.tenantId") != wantTenant || r.str("testWebhook.event.targetId") != id || r.str("testWebhook.endpointId") != id {
				t.Fatalf("test: %s", r.Raw)
			}
			h.fails(call(redeliverHook, "id", id, "d", did), "conflict")

			h.env.Clock.Advance(time.Second)
			h.ok(h.gql(client, loginMutation, M{"email": "admin@example.com", "password": password}))
			h.work()
			r = h.ok(call(hookDeliveries, "id", id))
			if r.num("webhookDeliveries.total") != 2 || r.str("webhookDeliveries.items.0.eventType") != "user.login.succeeded" ||
				r.str("webhookDeliveries.items.1.id") != did {
				t.Fatalf("deliveries: %s", r.Raw)
			}
			for i := range 2 {
				at := fmt.Sprintf("webhookDeliveries.items.%d.", i)
				if r.str(at+"state") != "delivered" || r.num(at+"attempts") != 1 || r.num(at+"lastStatus") != 200 || r.at(at+"lastError") != nil ||
					r.at(at+"nextAttemptAt") != nil || r.at(at+"finishedAt") == nil {
					t.Fatalf("delivery %d: %s", i, r.Raw)
				}
			}
			// The event is the one of the audit trail.
			trail := h.ok(h.gql(adminKey, `query($t: ID!) { auditEvents(tenantId: $t, type: "user.login.succeeded", limit: 1) {
				items { id tenantId type actorType actorId targetId ip userAgent requestId metadata createdAt } } }`, M{"t": tid}))
			if got, want := fmt.Sprint(r.at("webhookDeliveries.items.0.event")), fmt.Sprint(trail.at("auditEvents.items.0")); got != want {
				t.Fatalf("event %s, in the trail %s", got, want)
			}

			first := h.ok(call(hookDeliveries, "id", id, "state", "delivered", "limit", 1))
			second := h.ok(call(hookDeliveries, "id", id, "state", "delivered", "limit", 1, "cursor", first.str("webhookDeliveries.nextCursor")))
			if second.str("webhookDeliveries.items.0.id") != did || second.at("webhookDeliveries.nextCursor") != nil {
				t.Fatalf("second page: %s", second.Raw)
			}
			if r := h.ok(call(hookDeliveries, "id", id, "limit", 1, "offset", 1)); r.str("webhookDeliveries.items.0.id") != did || r.num("webhookDeliveries.total") != 2 {
				t.Fatalf("offset 1: %s", r.Raw)
			}
			h.fails(call(hookDeliveries, "id", id, "offset", -1), "validation_failed")
			h.fails(call(hookDeliveries, "id", id, "offset", 1, "cursor", first.str("webhookDeliveries.nextCursor")), "validation_failed")
			if r := h.ok(call(hookDeliveries, "id", id, "state", "failed")); r.num("webhookDeliveries.total") != 0 {
				t.Fatalf("failed ones: %s", r.Raw)
			}
			h.fails(call(hookDeliveries, "id", id, "state", "banana"), "validation_failed")
			h.fails(call(hookDeliveries, "id", id, "limit", 101), "validation_failed")

			r = h.ok(call(redeliverHook, "id", id, "d", did))
			if r.str("redeliverWebhook.id") != did || r.str("redeliverWebhook.state") != "pending" || r.at("redeliverWebhook.nextAttemptAt") == nil {
				t.Fatalf("redeliver: %s", r.Raw)
			}

			for name, in := range map[string]M{
				"http":            {"url": "http://siem.example.com/", "eventTypes": []string{"*"}},
				"private address": {"url": "https://10.0.0.1/", "eventTypes": []string{"*"}},
				"no url":          {"eventTypes": []string{"*"}},
				"no event types":  {"url": "https://siem.example.com/"},
				"empty types":     {"url": "https://siem.example.com/", "eventTypes": []string{}},
			} {
				t.Log(name)
				h.fails(call(createHook, "in", in), "validation_failed")
			}
			for range 9 {
				h.ok(call(createHook, "in", hookInput("*")))
			}
			h.fails(call(createHook, "in", hookInput("*")), "webhook_limit_reached")

			r = h.ok(call(updateHook, "id", id, "in", M{"enabled": false}))
			if r.str("updateWebhook.status") != "disabled" || r.str("updateWebhook.disabledReason") != "admin" {
				t.Fatalf("disabled: %s", r.Raw)
			}
			h.fails(call(testHook, "id", id), "webhook_disabled")
			h.fails(call(redeliverHook, "id", id, "d", did), "webhook_disabled")

			if r := h.ok(call(deleteHook, "id", id)); r.at("deleteWebhook") != true {
				t.Fatalf("delete: %s", r.Raw)
			}
			for _, q := range []string{getHook, deleteHook, rotateHook, testHook, hookDeliveries} {
				h.fails(call(q, "id", id), "not_found")
			}
		})
	}
}

// hookQueries is every webhook field, with all variables declared nullable
// where the schema allows it.
var hookQueries = map[string]string{"webhooks": listHooks, "webhook": getHook, "webhookDeliveries": hookDeliveries, "createWebhook": createHook,
	"updateWebhook": updateHook, "deleteWebhook": deleteHook, "rotateWebhookSecret": rotateHook, "testWebhook": testHook, "redeliverWebhook": redeliverHook}

func hookVars(query string, tenant any, id, delivery string) M {
	v := M{"t": tenant}
	if strings.Contains(query, "$id:") {
		v["id"] = id
	}
	if strings.Contains(query, "$d:") {
		v["d"] = delivery
	}
	if strings.Contains(query, "$in:") {
		v["in"] = hookInput("*")
	}
	return v
}

func TestWebhookScopes(t *testing.T) {
	h := newHarness(t, withWebhooks(&hookSender{}))
	tidA, clientA := h.tenant("acme")
	tidB, _ := h.tenant("beta")
	uid, adminA, _ := h.user(clientA, "admin@example.com")
	h.makeAdmin(tidA, uid)
	ids, deliveries := map[any]string{}, map[any]string{}
	for _, tenant := range []any{tidA, tidB, nil} {
		ids[tenant] = h.ok(h.gql(adminKey, createHook, M{"t": tenant, "in": hookInput("*")})).str("createWebhook.webhook.id")
		deliveries[tenant] = h.ok(h.gql(adminKey, testHook, M{"t": tenant, "id": ids[tenant]})).str("testWebhook.id")
	}

	// An endpoint is found only in its own scope, by root too.
	for field, q := range hookQueries {
		if field == "webhooks" || field == "createWebhook" {
			continue // no endpoint is named
		}
		for _, in := range []any{tidA, tidB, nil} {
			for _, of := range []any{tidA, tidB, nil} {
				if in != of {
					h.fails(h.gql(adminKey, q, hookVars(q, in, ids[of], deliveries[of])), "not_found")
				}
			}
		}
		for _, of := range []any{tidB, nil} {
			h.fails(h.gql(adminA, q, hookVars(q, tidA, ids[of], deliveries[of])), "not_found")
			h.fails(h.gql(adminA, q, hookVars(q, of, ids[of], deliveries[of])), "forbidden")
		}
	}
	h.fails(h.gql(adminA, redeliverHook, M{"t": tidA, "id": ids[tidA], "d": deliveries[tidB]}), "not_found")
	for _, tenant := range []any{tidA, tidB, nil} {
		if r := h.ok(h.gql(adminKey, listHooks, M{"t": tenant})); r.num("webhooks.total") != 1 || r.str("webhooks.items.0.id") != ids[tenant] {
			t.Errorf("list of %v: %s", tenant, r.Raw)
		}
	}

	// An empty tenant ID is not "no tenant ID", even for root.
	for field, q := range hookQueries {
		r := h.fails(h.gql(adminKey, q, hookVars(q, "", ids[nil], deliveries[nil])), "validation_failed")
		if r.Errors[0].Extensions.Details["tenant_id"] == "" {
			t.Errorf("%s: the argument is not named: %s", field, r.Raw)
		}
		h.fails(h.gql(adminA, q, hookVars(q, "", ids[nil], deliveries[nil])), "validation_failed")
		h.fails(h.gql("", q, hookVars(q, "", ids[nil], deliveries[nil])), "unauthenticated")
	}
	if r := h.ok(h.gql(adminKey, listHooks, M{"t": nil})); r.num("webhooks.total") != 1 {
		t.Errorf("a refused field changed the server-wide webhooks: %s", r.Raw)
	}
}

func TestWebhooksWithoutAKey(t *testing.T) {
	h := newHarness(t, nil)
	tid, _ := h.tenant("acme")
	for _, q := range hookQueries {
		for _, tenant := range []any{tid, nil} {
			v := hookVars(q, tenant, "x", "y")
			h.fails(h.gql(adminKey, q, v), "webhooks_unavailable")
			h.fails(h.gql("", q, v), "unauthenticated")
		}
	}
	// Whatever the arguments are.
	h.fails(h.gql(adminKey, listHooks, M{"t": tid, "limit": 101}), "webhooks_unavailable")
}

// The secret, plain or sealed, is in no answer but the one that makes it.
func TestWebhookSecretIsShownOnce(t *testing.T) {
	for _, scope := range []string{"tenant", "server"} {
		t.Run(scope, func(t *testing.T) {
			sender := &hookSender{}
			h := newHarness(t, withWebhooks(sender))
			tid, _ := h.tenant("acme")
			tenant, storeTenant := any(nil), ""
			if scope == "tenant" {
				tenant, storeTenant = tid, tid
			}
			made := h.ok(h.gql(adminKey, createHook, M{"t": tenant, "in": hookInput("*")}))
			id := made.str("createWebhook.webhook.id")
			secrets := map[string]string{"first secret": made.str("createWebhook.secret")}
			hidden := func(what string, r result) {
				t.Helper()
				h.ok(r)
				for name, s := range secrets {
					if s == "" || strings.Contains(r.Raw, s) {
						t.Errorf("%s: the %s (%q) in %s", what, name, s, r.Raw)
					}
				}
			}
			rot := h.ok(h.gql(adminKey, rotateHook, M{"t": tenant, "id": id}))
			e, err := h.env.Store.GetWebhookEndpoint(context.Background(), storeTenant, id)
			if err != nil {
				t.Fatal(err)
			}
			secrets["sealed secret"], secrets["sealed previous secret"] = e.Secret, e.PreviousSecret
			hidden("rotate", rot)
			secrets["second secret"] = rot.str("rotateWebhookSecret.secret")

			hidden("list", h.gql(adminKey, listHooks, M{"t": tenant}))
			hidden("get", h.gql(adminKey, getHook, M{"t": tenant, "id": id}))
			hidden("update", h.gql(adminKey, updateHook, M{"t": tenant, "id": id, "in": M{"description": "x"}}))
			test := h.gql(adminKey, testHook, M{"t": tenant, "id": id})
			hidden("test", test)
			h.work()
			hidden("deliveries", h.gql(adminKey, hookDeliveries, M{"t": tenant, "id": id}))
			hidden("redeliver", h.gql(adminKey, redeliverHook, M{"t": tenant, "id": id, "d": test.str("testWebhook.id")}))
			hidden("audit trail", h.gql(adminKey, `query($t: ID!) { auditEvents(tenantId: $t, limit: 100) { items { type metadata targetId } } }`, M{"t": tid}))
			hidden("delete", h.gql(adminKey, deleteHook, M{"t": tenant, "id": id}))
		})
	}
}

// A tenant is not told that a name of its URL leads to a refused address; the
// root administrator is, for a server-wide endpoint.
func TestWebhookRefusedAddress(t *testing.T) {
	sender := &hookSender{}
	h := newHarness(t, withWebhooks(sender))
	tid, _ := h.tenant("acme")
	sender.answer(webhook.Result{Reason: webhook.ReasonBlockedAddress})
	for tenant, want := range map[any]string{tid: "dns", nil: "blocked_address"} {
		id := h.ok(h.gql(adminKey, createHook, M{"t": tenant, "in": hookInput("webhook.none")})).str("createWebhook.webhook.id")
		h.ok(h.gql(adminKey, testHook, M{"t": tenant, "id": id}))
		h.work()
		r := h.ok(h.gql(adminKey, hookDeliveries, M{"t": tenant, "id": id}))
		if r.str("webhookDeliveries.items.0.lastError") != want || r.at("webhookDeliveries.items.0.lastStatus") != nil {
			t.Errorf("%v: %s, want the reason %q", tenant, r.Raw, want)
		}
	}
}
