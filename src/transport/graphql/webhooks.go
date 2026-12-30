package graphqlapi

import (
	"context"

	graphql "github.com/graph-gophers/graphql-go"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

// webhookAdmin authorises management of the webhooks of the tenant named by an
// argument, or with a null tenantId of the server-wide ones, and returns the
// tenant ID for the service.
func (r *resolver) webhookAdmin(ctx context.Context, tenantID *graphql.ID) (string, service.Meta, error) {
	c := callerFrom(ctx)
	return r.gate.WebhookAdmin(ctx, c.bearer, (*string)(tenantID), c.meta)
}

type webhookInput struct {
	URL, Description *string
	EventTypes       *[]string
	Enabled          *bool
}

func (in webhookInput) input() service.WebhookInput {
	return service.WebhookInput{URL: in.URL, Description: in.Description, EventTypes: in.EventTypes, Enabled: in.Enabled}
}

func (r *resolver) Webhooks(ctx context.Context, args struct {
	TenantID *graphql.ID
	pageArgs
}) (*connection[webhookEndpoint], error) {
	tenantID, _, err := r.webhookAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	p, err := args.page()
	if err != nil {
		return nil, err
	}
	list, info, err := r.svc.ListWebhooks(ctx, tenantID, p)
	if err != nil {
		return nil, err
	}
	return newConnection(list, newWebhookEndpoint, info, p), nil
}

func (r *resolver) Webhook(ctx context.Context, args struct {
	TenantID *graphql.ID
	ID       graphql.ID
}) (*webhookEndpoint, error) {
	tenantID, _, err := r.webhookAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	e, err := r.svc.GetWebhook(ctx, tenantID, string(args.ID))
	if err != nil {
		return nil, err
	}
	return newWebhookEndpoint(e), nil
}

func (r *resolver) WebhookDeliveries(ctx context.Context, args struct {
	TenantID  *graphql.ID
	WebhookID graphql.ID
	State     *string
	pageArgs
}) (*connection[webhookDelivery], error) {
	tenantID, _, err := r.webhookAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	p, err := args.page()
	if err != nil {
		return nil, err
	}
	list, info, err := r.svc.ListWebhookDeliveries(ctx, tenantID, string(args.WebhookID), deref(args.State), p)
	if err != nil {
		return nil, err
	}
	out := newConnection([]*domain.WebhookDelivery{}, func(*domain.WebhookDelivery) *webhookDelivery { return nil }, info, p)
	for _, d := range list {
		v, err := newWebhookDelivery(d)
		if err != nil {
			return nil, err
		}
		out.Items = append(out.Items, v)
	}
	return out, nil
}

func (r *resolver) CreateWebhook(ctx context.Context, args struct {
	TenantID *graphql.ID
	Input    webhookInput
}) (*webhookWithSecret, error) {
	tenantID, m, err := r.webhookAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	e, secret, err := r.svc.CreateWebhook(ctx, tenantID, args.Input.input(), m)
	if err != nil {
		return nil, err
	}
	return &webhookWithSecret{Webhook: newWebhookEndpoint(e), Secret: secret}, nil
}

func (r *resolver) UpdateWebhook(ctx context.Context, args struct {
	TenantID *graphql.ID
	ID       graphql.ID
	Input    webhookInput
	IfMatch  *string
}) (*webhookEndpoint, error) {
	tenantID, m, err := r.webhookAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	if _, err := (condition{IfMatch: args.IfMatch}).apply(&m); err != nil {
		return nil, err
	}
	e, err := r.svc.UpdateWebhook(ctx, tenantID, string(args.ID), args.Input.input(), m)
	if err != nil {
		return nil, err
	}
	return newWebhookEndpoint(e), nil
}

func (r *resolver) DeleteWebhook(ctx context.Context, args struct {
	TenantID *graphql.ID
	ID       graphql.ID
}) (*bool, error) {
	tenantID, m, err := r.webhookAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	return done(r.svc.DeleteWebhook(ctx, tenantID, string(args.ID), m))
}

func (r *resolver) RotateWebhookSecret(ctx context.Context, args struct {
	TenantID *graphql.ID
	ID       graphql.ID
}) (*webhookWithSecret, error) {
	tenantID, m, err := r.webhookAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	e, secret, err := r.svc.RotateWebhookSecret(ctx, tenantID, string(args.ID), m)
	if err != nil {
		return nil, err
	}
	return &webhookWithSecret{Webhook: newWebhookEndpoint(e), Secret: secret}, nil
}

// TestWebhook and RedeliverWebhook make the server send a request, so they are
// throttled like the operations that take credentials.
func (r *resolver) TestWebhook(ctx context.Context, args struct {
	TenantID *graphql.ID
	ID       graphql.ID
}) (*webhookDelivery, error) {
	if _, err := r.throttled(ctx); err != nil {
		return nil, err
	}
	tenantID, m, err := r.webhookAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	d, err := r.svc.TestWebhook(ctx, tenantID, string(args.ID), m)
	if err != nil {
		return nil, err
	}
	return newWebhookDelivery(d)
}

func (r *resolver) RedeliverWebhook(ctx context.Context, args struct {
	TenantID              *graphql.ID
	WebhookID, DeliveryID graphql.ID
}) (*webhookDelivery, error) {
	if _, err := r.throttled(ctx); err != nil {
		return nil, err
	}
	tenantID, m, err := r.webhookAdmin(ctx, args.TenantID)
	if err != nil {
		return nil, err
	}
	d, err := r.svc.RedeliverWebhook(ctx, tenantID, string(args.WebhookID), string(args.DeliveryID), m)
	if err != nil {
		return nil, err
	}
	return newWebhookDelivery(d)
}
