package grpcapi_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/dynamicpb"

	"github.com/rabbicse/chabi/src/internal/webhook"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

const hookURL = "https://siem.example.com/chabi"

// scopeOf is the tenant_id of a request. In these tests "" stands for the
// server-wide endpoints, which a request names by leaving the field unset.
func scopeOf(tenant string) *string {
	if tenant == "" {
		return nil
	}
	return &tenant
}

func newHook(tenantID string, types ...string) *chabipb.CreateWebhookRequest {
	return &chabipb.CreateWebhookRequest{TenantId: scopeOf(tenantID), Url: hookURL, Description: "SIEM", EventTypes: types}
}

func TestWebhookService(t *testing.T) {
	for _, scope := range []string{"tenant", "server"} {
		t.Run(scope, func(t *testing.T) {
			h := newHarness(t, withWebhooks(&hookSender{}))
			tid, c := h.tenant("acme")
			uid, tok := h.user(c, "admin@example.com")
			ctx, tenant := h.root(), ""
			if scope == "tenant" {
				h.makeAdmin(tid, uid)
				ctx, tenant = h.bearer(tok.GetAccessToken()), tid
			}
			h.work() // what the setup did is behind us

			made := must(h.hooks.CreateWebhook(ctx, newHook(tenant, "user.login.*")))(t)
			hook := made.GetWebhook()
			if !strings.HasPrefix(made.GetSecret(), "whsec_") || hook.GetTenantId() != tenant || hook.GetStatus() != "active" ||
				hook.GetDisabledReason() != "" || hook.GetUrl() != hookURL || hook.GetEventTypes()[0] != "user.login.*" {
				t.Fatalf("created: %v", made)
			}
			id := hook.GetId()
			if l := must(h.hooks.ListWebhooks(ctx, &chabipb.ListWebhooksRequest{TenantId: scopeOf(tenant)}))(t); l.GetTotal() != 1 || !proto.Equal(l.GetWebhooks()[0], hook) {
				t.Fatalf("list: %v", l)
			}
			if g := must(h.hooks.GetWebhook(ctx, &chabipb.GetWebhookRequest{TenantId: scopeOf(tenant), Id: id}))(t); !proto.Equal(g.GetWebhook(), hook) {
				t.Fatalf("get: %v", g)
			}

			update := func(change func(*chabipb.UpdateWebhookRequest)) (*chabipb.Webhook, error) {
				req := &chabipb.UpdateWebhookRequest{TenantId: scopeOf(tenant), Id: id}
				change(req)
				res, err := h.hooks.UpdateWebhook(ctx, req)
				return res.GetWebhook(), err
			}
			two, tag, empty := "two", hook.GetEtag(), ""
			u := must(update(func(r *chabipb.UpdateWebhookRequest) { r.Description, r.IfMatch = &two, &tag }))(t)
			if u.GetDescription() != two || u.GetEtag() == tag || u.GetUrl() != hookURL || len(u.GetEventTypes()) != 1 {
				t.Fatalf("update: %v", u)
			}
			_, err := update(func(r *chabipb.UpdateWebhookRequest) { r.Description, r.IfMatch = &two, &tag })
			expect(t, err, codes.FailedPrecondition, "precondition_failed")
			_, err = update(func(r *chabipb.UpdateWebhookRequest) { r.IfMatch = &empty })
			expect(t, err, codes.InvalidArgument, "validation_failed")
			_, err = update(func(r *chabipb.UpdateWebhookRequest) { r.EventTypes = &chabipb.StringList{} })
			expect(t, err, codes.InvalidArgument, "validation_failed")

			rot := must(h.hooks.RotateWebhookSecret(ctx, &chabipb.RotateWebhookSecretRequest{TenantId: scopeOf(tenant), Id: id}))(t)
			if s := rot.GetSecret(); !strings.HasPrefix(s, "whsec_") || s == made.GetSecret() || rot.GetWebhook().GetPreviousSecretUntil() == nil {
				t.Fatalf("rotate: %v", rot)
			}

			test := must(h.hooks.TestWebhook(ctx, &chabipb.TestWebhookRequest{TenantId: scopeOf(tenant), Id: id}))(t).GetDelivery()
			if test.GetState() != "pending" || test.GetNextAttemptAt() == nil || test.GetFinishedAt() != nil || test.GetEndpointId() != id ||
				test.GetEvent().GetType() != "webhook.test" || test.GetEvent().GetId() != test.GetEventId() || test.GetEvent().GetTenantId() != tenant {
				t.Fatalf("test: %v", test)
			}
			redeliver := func(delivery string) (*chabipb.WebhookDelivery, error) {
				res, err := h.hooks.RedeliverWebhook(ctx, &chabipb.RedeliverWebhookRequest{TenantId: scopeOf(tenant), WebhookId: id, DeliveryId: delivery})
				return res.GetDelivery(), err
			}
			_, err = redeliver(test.GetId())
			expect(t, err, codes.AlreadyExists, "conflict") // still pending

			h.env.Clock.Advance(time.Second)
			must(h.auth.Login(h.basic(c), &chabipb.LoginRequest{Email: "admin@example.com", Password: password}))(t)
			h.work()
			deliveries := func(req *chabipb.ListWebhookDeliveriesRequest) (*chabipb.ListWebhookDeliveriesResponse, error) {
				req.TenantId, req.WebhookId = scopeOf(tenant), id
				return h.hooks.ListWebhookDeliveries(ctx, req)
			}
			all := must(deliveries(&chabipb.ListWebhookDeliveriesRequest{}))(t)
			if all.GetTotal() != 2 || len(all.GetDeliveries()) != 2 || all.GetDeliveries()[1].GetId() != test.GetId() {
				t.Fatalf("deliveries: %v", all)
			}
			for _, d := range all.GetDeliveries() {
				if d.GetState() != "delivered" || d.GetAttempts() != 1 || d.GetLastStatus() != 200 || d.GetLastError() != "" ||
					d.GetNextAttemptAt() != nil || d.GetFinishedAt() == nil {
					t.Fatalf("delivery: %v", d)
				}
			}
			// The event is the one of the audit trail.
			trail := must(h.audit.ListAuditEvents(h.root(), &chabipb.ListAuditEventsRequest{TenantId: tid, Type: "user.login.succeeded", Limit: 1}))(t)
			if got, want := all.GetDeliveries()[0].GetEvent(), trail.GetEvents()[0]; !proto.Equal(got, want) {
				t.Fatalf("event %v, in the trail %v", got, want)
			}

			first := must(deliveries(&chabipb.ListWebhookDeliveriesRequest{State: "delivered", Limit: 1}))(t)
			next := first.GetNextCursor()
			second := must(deliveries(&chabipb.ListWebhookDeliveriesRequest{State: "delivered", Limit: 1, Cursor: &next}))(t)
			if second.GetDeliveries()[0].GetId() != test.GetId() || second.GetNextCursor() != "" {
				t.Fatalf("second page: %v", second)
			}
			for _, req := range []*chabipb.ListWebhookDeliveriesRequest{{State: "banana"}, {Limit: 101}, {Cursor: &empty}} {
				_, err = deliveries(req)
				expect(t, err, codes.InvalidArgument, "validation_failed")
			}

			if d := must(redeliver(test.GetId()))(t); d.GetId() != test.GetId() || d.GetState() != "pending" || d.GetNextAttemptAt() == nil {
				t.Fatalf("redeliver: %v", d)
			}
			_, err = redeliver("nope")
			expect(t, err, codes.NotFound, "not_found")

			for name, req := range map[string]*chabipb.CreateWebhookRequest{
				"http":            {Url: "http://siem.example.com/", EventTypes: []string{"*"}},
				"private address": {Url: "https://10.0.0.1/", EventTypes: []string{"*"}},
				"no url":          {EventTypes: []string{"*"}},
				"no event types":  {Url: hookURL},
			} {
				t.Log(name)
				req.TenantId = scopeOf(tenant)
				_, err := h.hooks.CreateWebhook(ctx, req)
				expect(t, err, codes.InvalidArgument, "validation_failed")
			}
			for range 9 {
				must(h.hooks.CreateWebhook(ctx, newHook(tenant, "*")))(t)
			}
			_, err = h.hooks.CreateWebhook(ctx, newHook(tenant, "*"))
			expect(t, err, codes.AlreadyExists, "webhook_limit_reached")

			off := false
			if u := must(update(func(r *chabipb.UpdateWebhookRequest) { r.Enabled = &off }))(t); u.GetStatus() != "disabled" || u.GetDisabledReason() != "admin" {
				t.Fatalf("disabled: %v", u)
			}
			_, err = h.hooks.TestWebhook(ctx, &chabipb.TestWebhookRequest{TenantId: scopeOf(tenant), Id: id})
			expect(t, err, codes.AlreadyExists, "webhook_disabled")
			_, err = redeliver(test.GetId())
			expect(t, err, codes.AlreadyExists, "webhook_disabled")

			must(h.hooks.DeleteWebhook(ctx, &chabipb.DeleteWebhookRequest{TenantId: scopeOf(tenant), Id: id}))(t)
			_, err = h.hooks.GetWebhook(ctx, &chabipb.GetWebhookRequest{TenantId: scopeOf(tenant), Id: id})
			expect(t, err, codes.NotFound, "not_found")
		})
	}
}

// namedHookCalls calls every RPC that names an endpoint.
func namedHookCalls(h *harness, ctx context.Context, tenant, id, delivery string) map[string]error {
	errs := map[string]error{}
	_, errs["get"] = h.hooks.GetWebhook(ctx, &chabipb.GetWebhookRequest{TenantId: scopeOf(tenant), Id: id})
	_, errs["update"] = h.hooks.UpdateWebhook(ctx, &chabipb.UpdateWebhookRequest{TenantId: scopeOf(tenant), Id: id})
	_, errs["rotate"] = h.hooks.RotateWebhookSecret(ctx, &chabipb.RotateWebhookSecretRequest{TenantId: scopeOf(tenant), Id: id})
	_, errs["test"] = h.hooks.TestWebhook(ctx, &chabipb.TestWebhookRequest{TenantId: scopeOf(tenant), Id: id})
	_, errs["deliveries"] = h.hooks.ListWebhookDeliveries(ctx, &chabipb.ListWebhookDeliveriesRequest{TenantId: scopeOf(tenant), WebhookId: id})
	_, errs["redeliver"] = h.hooks.RedeliverWebhook(ctx, &chabipb.RedeliverWebhookRequest{TenantId: scopeOf(tenant), WebhookId: id, DeliveryId: delivery})
	_, errs["delete"] = h.hooks.DeleteWebhook(ctx, &chabipb.DeleteWebhookRequest{TenantId: scopeOf(tenant), Id: id})
	return errs
}

func TestWebhookScopes(t *testing.T) {
	h := newHarness(t, withWebhooks(&hookSender{}))
	tidA, clientA := h.tenant("acme")
	tidB, _ := h.tenant("beta")
	uid, tok := h.user(clientA, "admin@example.com")
	h.makeAdmin(tidA, uid)
	admin := h.bearer(tok.GetAccessToken())
	scopes := []string{tidA, tidB, ""}
	ids, deliveries := map[string]string{}, map[string]string{}
	for _, tenant := range scopes {
		ids[tenant] = must(h.hooks.CreateWebhook(h.root(), newHook(tenant, "*")))(t).GetWebhook().GetId()
		deliveries[tenant] = must(h.hooks.TestWebhook(h.root(), &chabipb.TestWebhookRequest{TenantId: scopeOf(tenant), Id: ids[tenant]}))(t).GetDelivery().GetId()
	}
	for _, in := range scopes {
		for _, of := range scopes {
			if in == of {
				continue
			}
			for name, err := range namedHookCalls(h, h.root(), in, ids[of], deliveries[of]) {
				t.Log("root", name)
				expect(t, err, codes.NotFound, "not_found")
			}
		}
	}
	for _, of := range []string{tidB, ""} {
		for name, err := range namedHookCalls(h, admin, tidA, ids[of], deliveries[of]) {
			t.Log("administrator, own tenant", name)
			expect(t, err, codes.NotFound, "not_found")
		}
		for name, err := range namedHookCalls(h, admin, of, ids[of], deliveries[of]) {
			t.Log("administrator, elsewhere", name)
			expect(t, err, codes.PermissionDenied, "forbidden")
		}
	}
	for _, tenant := range scopes {
		l := must(h.hooks.ListWebhooks(h.root(), &chabipb.ListWebhooksRequest{TenantId: scopeOf(tenant)}))(t)
		if l.GetTotal() != 1 || l.GetWebhooks()[0].GetId() != ids[tenant] {
			t.Errorf("list of %q: %v", tenant, l)
		}
	}
}

// A client that sets tenant_id to an empty string has lost a tenant ID. That
// is not the server, even for root, and says so before anything else but who
// is calling.
func TestWebhookEmptyTenantIsRefused(t *testing.T) {
	for name, configure := range map[string]func(*setup){"on": withWebhooks(&hookSender{}), "off": nil} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, configure)
			tid, c := h.tenant("acme")
			uid, tok := h.user(c, "admin@example.com")
			h.makeAdmin(tid, uid)
			for _, m := range methodsOf([]protoreflect.FileDescriptor{chabipb.File_chabi_v1_webhook_proto}) {
				req := dynamicpb.NewMessage(m.Input())
				req.Set(m.Input().Fields().ByName("tenant_id"), protoreflect.ValueOfString(""))
				call := func(ctx context.Context) error {
					return h.conn.Invoke(ctx, fullMethod(m), req, dynamicpb.NewMessage(m.Output()))
				}
				t.Log(m.Name())
				expect(t, call(h.root()), codes.InvalidArgument, "validation_failed")
				expect(t, call(h.bearer(tok.GetAccessToken())), codes.InvalidArgument, "validation_failed")
				expect(t, call(h.ctx()), codes.Unauthenticated, "unauthenticated")
			}
			if name == "on" {
				if l := must(h.hooks.ListWebhooks(h.root(), &chabipb.ListWebhooksRequest{}))(t); l.GetTotal() != 0 {
					t.Errorf("a refused call made a server-wide webhook: %v", l)
				}
			}
		})
	}
}

func TestWebhooksWithoutAKey(t *testing.T) {
	h := newHarness(t, nil)
	tid, _ := h.tenant("acme")
	for _, m := range methodsOf([]protoreflect.FileDescriptor{chabipb.File_chabi_v1_webhook_proto}) {
		for _, tenant := range []string{tid, ""} {
			t.Log(m.Name(), tenant)
			expect(t, h.invoke(h.root(), m, tenant), codes.PermissionDenied, "webhooks_unavailable")
			expect(t, h.invoke(h.ctx(), m, tenant), codes.Unauthenticated, "unauthenticated")
		}
	}
	// Whatever the request holds.
	_, err := h.hooks.ListWebhooks(h.root(), &chabipb.ListWebhooksRequest{TenantId: &tid, Limit: 101})
	expect(t, err, codes.PermissionDenied, "webhooks_unavailable")
}

// The secret, plain or sealed, is in no answer but the one that makes it.
func TestWebhookSecretIsShownOnce(t *testing.T) {
	for _, scope := range []string{"tenant", "server"} {
		t.Run(scope, func(t *testing.T) {
			h := newHarness(t, withWebhooks(&hookSender{}))
			tid, _ := h.tenant("acme")
			tenant := ""
			if scope == "tenant" {
				tenant = tid
			}
			made := must(h.hooks.CreateWebhook(h.root(), newHook(tenant, "*")))(t)
			id := made.GetWebhook().GetId()
			secrets := map[string]string{"first secret": made.GetSecret()}
			hidden := func(what string, m proto.Message) {
				t.Helper()
				raw, err := proto.Marshal(m)
				if err != nil {
					t.Fatal(err)
				}
				for name, s := range secrets {
					if s == "" || strings.Contains(string(raw), s) {
						t.Errorf("%s: the %s (%q) in %v", what, name, s, m)
					}
				}
			}
			rot := must(h.hooks.RotateWebhookSecret(h.root(), &chabipb.RotateWebhookSecretRequest{TenantId: scopeOf(tenant), Id: id}))(t)
			e, err := h.env.Store.GetWebhookEndpoint(context.Background(), tenant, id)
			if err != nil {
				t.Fatal(err)
			}
			secrets["sealed secret"], secrets["sealed previous secret"] = e.Secret, e.PreviousSecret
			hidden("rotate", rot)
			secrets["second secret"] = rot.GetSecret()

			hidden("list", must(h.hooks.ListWebhooks(h.root(), &chabipb.ListWebhooksRequest{TenantId: scopeOf(tenant)}))(t))
			hidden("get", must(h.hooks.GetWebhook(h.root(), &chabipb.GetWebhookRequest{TenantId: scopeOf(tenant), Id: id}))(t))
			hidden("update", must(h.hooks.UpdateWebhook(h.root(), &chabipb.UpdateWebhookRequest{TenantId: scopeOf(tenant), Id: id}))(t))
			test := must(h.hooks.TestWebhook(h.root(), &chabipb.TestWebhookRequest{TenantId: scopeOf(tenant), Id: id}))(t)
			hidden("test", test)
			h.work()
			hidden("deliveries", must(h.hooks.ListWebhookDeliveries(h.root(), &chabipb.ListWebhookDeliveriesRequest{TenantId: scopeOf(tenant), WebhookId: id}))(t))
			hidden("redeliver", must(h.hooks.RedeliverWebhook(h.root(), &chabipb.RedeliverWebhookRequest{TenantId: scopeOf(tenant), WebhookId: id, DeliveryId: test.GetDelivery().GetId()}))(t))
			hidden("audit trail", must(h.audit.ListAuditEvents(h.root(), &chabipb.ListAuditEventsRequest{TenantId: tid, Limit: 100}))(t))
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
	for tenant, want := range map[string]string{tid: "dns", "": "blocked_address"} {
		id := must(h.hooks.CreateWebhook(h.root(), newHook(tenant, "webhook.none")))(t).GetWebhook().GetId()
		must(h.hooks.TestWebhook(h.root(), &chabipb.TestWebhookRequest{TenantId: scopeOf(tenant), Id: id}))(t)
		h.work()
		l := must(h.hooks.ListWebhookDeliveries(h.root(), &chabipb.ListWebhookDeliveriesRequest{TenantId: scopeOf(tenant), WebhookId: id}))(t)
		if d := l.GetDeliveries()[0]; d.GetLastError() != want || d.GetLastStatus() != 0 {
			t.Errorf("%q: %v, want the reason %q", tenant, d, want)
		}
	}
}
