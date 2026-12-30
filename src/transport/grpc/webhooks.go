package grpcapi

import (
	"context"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
	"github.com/rabbicse/chabi/src/transport/grpc/chabipb"
)

// WebhookService (new, not independently reviewed). The signing secret appears
// in exactly two responses: CreateWebhook and RotateWebhookSecret. TestWebhook
// and RedeliverWebhook are throttled by the interceptor (credentialMethods).

// webhookAdmin authorises management of the webhooks of the tenant named in
// the request, or with an empty tenant ID of the server-wide ones, which need
// the root key.
func (a *api) webhookAdmin(ctx context.Context, tenantID string) (service.Meta, error) {
	m, err := a.gate.WebhookAdmin(ctx, bearer(ctx), tenantID, meta(ctx))
	if err == nil && !a.svc.WebhooksEnabled() {
		err = domain.ErrWebhooksUnavailable // whatever the request holds
	}
	return m, err
}

func (a *api) CreateWebhook(ctx context.Context, req *chabipb.CreateWebhookRequest) (*chabipb.CreateWebhookResponse, error) {
	m, err := a.webhookAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	e, secret, err := a.svc.CreateWebhook(ctx, req.GetTenantId(), service.WebhookInput{
		URL: &req.Url, Description: &req.Description, EventTypes: &req.EventTypes, Enabled: req.Enabled}, m)
	if err != nil {
		return nil, err
	}
	return &chabipb.CreateWebhookResponse{Webhook: webhookMsg(e), Secret: secret}, nil
}

func (a *api) ListWebhooks(ctx context.Context, req *chabipb.ListWebhooksRequest) (*chabipb.ListWebhooksResponse, error) {
	if _, err := a.webhookAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	pg, err := pageOf(req)
	if err != nil {
		return nil, err
	}
	list, info, err := a.svc.ListWebhooks(ctx, req.GetTenantId(), pg)
	if err != nil {
		return nil, err
	}
	return &chabipb.ListWebhooksResponse{Webhooks: each(list, webhookMsg), Total: int64(info.Total), NextCursor: info.NextCursor}, nil
}

func (a *api) GetWebhook(ctx context.Context, req *chabipb.GetWebhookRequest) (*chabipb.GetWebhookResponse, error) {
	if _, err := a.webhookAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	e, err := a.svc.GetWebhook(ctx, req.GetTenantId(), req.GetId())
	if err != nil {
		return nil, err
	}
	return &chabipb.GetWebhookResponse{Webhook: webhookMsg(e)}, nil
}

func (a *api) UpdateWebhook(ctx context.Context, req *chabipb.UpdateWebhookRequest) (*chabipb.UpdateWebhookResponse, error) {
	m, err := a.webhookAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if _, err := ifMatch(req.IfMatch).apply(&m); err != nil {
		return nil, err
	}
	e, err := a.svc.UpdateWebhook(ctx, req.GetTenantId(), req.GetId(), service.WebhookInput{
		URL: req.Url, Description: req.Description, EventTypes: replacement(req.GetEventTypes()), Enabled: req.Enabled}, m)
	if err != nil {
		return nil, err
	}
	return &chabipb.UpdateWebhookResponse{Webhook: webhookMsg(e)}, nil
}

func (a *api) DeleteWebhook(ctx context.Context, req *chabipb.DeleteWebhookRequest) (*chabipb.DeleteWebhookResponse, error) {
	m, err := a.webhookAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	if err := a.svc.DeleteWebhook(ctx, req.GetTenantId(), req.GetId(), m); err != nil {
		return nil, err
	}
	return &chabipb.DeleteWebhookResponse{}, nil
}

func (a *api) RotateWebhookSecret(ctx context.Context, req *chabipb.RotateWebhookSecretRequest) (*chabipb.RotateWebhookSecretResponse, error) {
	m, err := a.webhookAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	e, secret, err := a.svc.RotateWebhookSecret(ctx, req.GetTenantId(), req.GetId(), m)
	if err != nil {
		return nil, err
	}
	return &chabipb.RotateWebhookSecretResponse{Webhook: webhookMsg(e), Secret: secret}, nil
}

func (a *api) TestWebhook(ctx context.Context, req *chabipb.TestWebhookRequest) (*chabipb.TestWebhookResponse, error) {
	m, err := a.webhookAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	d, err := a.svc.TestWebhook(ctx, req.GetTenantId(), req.GetId(), m)
	if err != nil {
		return nil, err
	}
	msg, err := webhookDeliveryMsg(d)
	if err != nil {
		return nil, err
	}
	return &chabipb.TestWebhookResponse{Delivery: msg}, nil
}

func (a *api) ListWebhookDeliveries(ctx context.Context, req *chabipb.ListWebhookDeliveriesRequest) (*chabipb.ListWebhookDeliveriesResponse, error) {
	if _, err := a.webhookAdmin(ctx, req.GetTenantId()); err != nil {
		return nil, err
	}
	pg, err := pageOf(req)
	if err != nil {
		return nil, err
	}
	list, info, err := a.svc.ListWebhookDeliveries(ctx, req.GetTenantId(), req.GetWebhookId(), req.GetState(), pg)
	if err != nil {
		return nil, err
	}
	out := &chabipb.ListWebhookDeliveriesResponse{Total: int64(info.Total), NextCursor: info.NextCursor}
	for _, d := range list {
		msg, err := webhookDeliveryMsg(d)
		if err != nil {
			return nil, err
		}
		out.Deliveries = append(out.Deliveries, msg)
	}
	return out, nil
}

func (a *api) RedeliverWebhook(ctx context.Context, req *chabipb.RedeliverWebhookRequest) (*chabipb.RedeliverWebhookResponse, error) {
	m, err := a.webhookAdmin(ctx, req.GetTenantId())
	if err != nil {
		return nil, err
	}
	d, err := a.svc.RedeliverWebhook(ctx, req.GetTenantId(), req.GetWebhookId(), req.GetDeliveryId(), m)
	if err != nil {
		return nil, err
	}
	msg, err := webhookDeliveryMsg(d)
	if err != nil {
		return nil, err
	}
	return &chabipb.RedeliverWebhookResponse{Delivery: msg}, nil
}
