package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/service"
)

// Webhooks (new, not independently reviewed) have the same nine operations
// under two prefixes, served by the same handlers: a tenant's endpoints below
// its path, and the server-wide ones, which need the root key, below
// serverWebhooks.
const serverWebhooks = "/api/v1/webhooks"

func (a *API) webhookRoutes(prefix string) {
	a.handle("POST "+prefix, a.createWebhook)
	a.handle("GET "+prefix, a.listWebhooks)
	a.handle("GET "+prefix+"/{id}", a.getWebhook)
	a.handle("PATCH "+prefix+"/{id}", a.updateWebhook)
	a.handle("DELETE "+prefix+"/{id}", a.deleteWebhook)
	a.handle("POST "+prefix+"/{id}/rotate-secret", a.rotateWebhookSecret)
	a.handle("POST "+prefix+"/{id}/test", a.testWebhook)
	a.handle("GET "+prefix+"/{id}/deliveries", a.listWebhookDeliveries)
	a.handle("POST "+prefix+"/{id}/deliveries/{delivery_id}/redeliver", a.redeliverWebhook)
}

// webhookAdmin authorises management of the webhooks the route names. The
// tenant ID "" means the server-wide ones, so it comes only from a route
// below serverWebhooks: anywhere else an empty one is refused here.
func (a *API) webhookAdmin(r *http.Request) (string, service.Meta, error) {
	tenantID := r.PathValue("tenant_id")
	if _, path, _ := strings.Cut(r.Pattern, " "); tenantID == "" && path != serverWebhooks && !strings.HasPrefix(path, serverWebhooks+"/") {
		return "", service.Meta{}, domain.Invalid("tenant_id", "must not be empty")
	}
	m, err := a.gate.WebhookAdmin(r.Context(), bearer(r), tenantID, metaFrom(r))
	if err == nil && !a.svc.WebhooksEnabled() {
		err = domain.ErrWebhooksUnavailable // whatever the request holds
	}
	return tenantID, m, err
}

// webhookView is an endpoint as it is returned: never with a secret, sealed or
// not.
type webhookView struct {
	ID                  string     `json:"id"`
	TenantID            string     `json:"tenant_id"` // "" for a server-wide endpoint
	URL                 string     `json:"url"`
	Description         string     `json:"description"`
	EventTypes          []string   `json:"event_types"`
	Status              string     `json:"status"`
	DisabledReason      string     `json:"disabled_reason"`
	ConsecutiveFailures int        `json:"consecutive_failures"`
	FailingSince        *time.Time `json:"failing_since,omitempty"`
	LastSuccessAt       *time.Time `json:"last_success_at,omitempty"`
	LastFailureAt       *time.Time `json:"last_failure_at,omitempty"`
	PreviousSecretUntil *time.Time `json:"previous_secret_until,omitempty"`
	CreatedAt           time.Time  `json:"created_at"`
	UpdatedAt           time.Time  `json:"updated_at"`
}

func newWebhookView(e *domain.WebhookEndpoint) webhookView {
	return webhookView{
		ID: e.ID, TenantID: e.TenantID, URL: e.URL, Description: e.Description, EventTypes: e.EventTypes,
		Status: e.Status, DisabledReason: e.DisabledReason, ConsecutiveFailures: e.ConsecutiveFailures,
		FailingSince: e.FailingSince, LastSuccessAt: e.LastSuccessAt, LastFailureAt: e.LastFailureAt,
		PreviousSecretUntil: e.PreviousSecretUntil, CreatedAt: e.CreatedAt, UpdatedAt: e.UpdatedAt,
	}
}

// webhookWithSecret answers a create and a rotation, the only two places that
// show the signing secret.
type webhookWithSecret struct {
	Webhook webhookView `json:"webhook"`
	Secret  string      `json:"secret"`
}

// webhookDeliveryView is a delivery as it is returned: without its lease.
type webhookDeliveryView struct {
	ID            string          `json:"id"`
	EndpointID    string          `json:"endpoint_id"`
	EventID       string          `json:"event_id"`
	EventType     string          `json:"event_type"`
	Event         json.RawMessage `json:"event"`
	State         string          `json:"state"`
	Attempts      int             `json:"attempts"`
	NextAttemptAt *time.Time      `json:"next_attempt_at,omitempty"` // only while pending
	LastStatus    int             `json:"last_status"`
	LastError     string          `json:"last_error"`
	CreatedAt     time.Time       `json:"created_at"`
	FinishedAt    *time.Time      `json:"finished_at,omitempty"`
}

func newWebhookDeliveryView(d *domain.WebhookDelivery) webhookDeliveryView {
	v := webhookDeliveryView{
		ID: d.ID, EndpointID: d.EndpointID, EventID: d.EventID, EventType: d.EventType, Event: json.RawMessage(d.Payload),
		State: d.State, Attempts: d.Attempts, LastStatus: d.LastStatus, LastError: d.LastError,
		CreatedAt: d.CreatedAt, FinishedAt: d.FinishedAt,
	}
	if d.State == domain.DeliveryPending {
		v.NextAttemptAt = &d.NextAttemptAt
	}
	return v
}

// decodeWebhook reads the body of a create or an update.
func decodeWebhook(w http.ResponseWriter, r *http.Request) (service.WebhookInput, error) {
	var req struct {
		URL         *string   `json:"url"`
		Description *string   `json:"description"`
		EventTypes  *[]string `json:"event_types"`
		Enabled     *bool     `json:"enabled"`
	}
	err := decode(w, r, &req)
	return service.WebhookInput{URL: req.URL, Description: req.Description, EventTypes: req.EventTypes, Enabled: req.Enabled}, err
}

func (a *API) createWebhook(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.webhookAdmin(r)
	if err != nil {
		return err
	}
	in, err := decodeWebhook(w, r)
	if err != nil {
		return err
	}
	e, secret, err := a.svc.CreateWebhook(r.Context(), tenantID, in, m)
	if err != nil {
		return err
	}
	respondTagged(w, r, http.StatusCreated, webhookWithSecret{newWebhookView(e), secret}, service.WebhookETag(e))
	return nil
}

func (a *API) listWebhooks(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.webhookAdmin(r)
	if err != nil {
		return err
	}
	pg, err := pageFrom(r)
	if err != nil {
		return err
	}
	list, info, err := a.svc.ListWebhooks(r.Context(), tenantID, pg)
	if err != nil {
		return err
	}
	out := make([]webhookView, len(list))
	for i, e := range list {
		out[i] = newWebhookView(e)
	}
	respondPage(w, r, out, pg, info)
	return nil
}

// getWebhook answers the tag for a later PATCH, but takes no If-None-Match:
// see service.WebhookETag.
func (a *API) getWebhook(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.webhookAdmin(r)
	if err != nil {
		return err
	}
	e, err := a.svc.GetWebhook(r.Context(), tenantID, r.PathValue("id"))
	if err != nil {
		return err
	}
	respondTagged(w, r, http.StatusOK, newWebhookView(e), service.WebhookETag(e))
	return nil
}

func (a *API) updateWebhook(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.webhookAdmin(r)
	if err != nil {
		return err
	}
	in, err := decodeWebhook(w, r)
	if err != nil {
		return err
	}
	e, err := a.svc.UpdateWebhook(r.Context(), tenantID, r.PathValue("id"), in, m)
	if err != nil {
		return err
	}
	respondTagged(w, r, http.StatusOK, newWebhookView(e), service.WebhookETag(e))
	return nil
}

func (a *API) deleteWebhook(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.webhookAdmin(r)
	if err != nil {
		return err
	}
	if err := a.svc.DeleteWebhook(r.Context(), tenantID, r.PathValue("id"), m); err != nil {
		return err
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) rotateWebhookSecret(w http.ResponseWriter, r *http.Request) error {
	tenantID, m, err := a.webhookAdmin(r)
	if err != nil {
		return err
	}
	e, secret, err := a.svc.RotateWebhookSecret(r.Context(), tenantID, r.PathValue("id"), m)
	if err != nil {
		return err
	}
	respondTagged(w, r, http.StatusOK, webhookWithSecret{newWebhookView(e), secret}, service.WebhookETag(e))
	return nil
}

// testWebhook and redeliverWebhook make the server send a request, so they are
// throttled like the operations that take credentials.
func (a *API) testWebhook(w http.ResponseWriter, r *http.Request) error {
	if err := a.gate.Throttle(clientIP(r)); err != nil {
		return err
	}
	tenantID, m, err := a.webhookAdmin(r)
	if err != nil {
		return err
	}
	d, err := a.svc.TestWebhook(r.Context(), tenantID, r.PathValue("id"), m)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusAccepted, newWebhookDeliveryView(d))
	return nil
}

func (a *API) listWebhookDeliveries(w http.ResponseWriter, r *http.Request) error {
	tenantID, _, err := a.webhookAdmin(r)
	if err != nil {
		return err
	}
	pg, err := pageFrom(r)
	if err != nil {
		return err
	}
	list, info, err := a.svc.ListWebhookDeliveries(r.Context(), tenantID, r.PathValue("id"), r.URL.Query().Get("state"), pg)
	if err != nil {
		return err
	}
	out := make([]webhookDeliveryView, len(list))
	for i, d := range list {
		out[i] = newWebhookDeliveryView(d)
	}
	respondPage(w, r, out, pg, info)
	return nil
}

func (a *API) redeliverWebhook(w http.ResponseWriter, r *http.Request) error {
	if err := a.gate.Throttle(clientIP(r)); err != nil {
		return err
	}
	tenantID, m, err := a.webhookAdmin(r)
	if err != nil {
		return err
	}
	d, err := a.svc.RedeliverWebhook(r.Context(), tenantID, r.PathValue("id"), r.PathValue("delivery_id"), m)
	if err != nil {
		return err
	}
	respond(w, r, http.StatusAccepted, newWebhookDeliveryView(d))
	return nil
}
