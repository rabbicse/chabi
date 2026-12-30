// Webhooks post audit events to endpoints that a tenant administrator, or the
// root administrator for the whole server, registered. They are off unless
// Options.WebhookKey is set. New, not independently reviewed.
package service

import (
	"context"
	"encoding/binary"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
)

const (
	// webhookMaxEndpoints is per tenant, and again for the server-wide ones.
	// It is approximate: the count is read before the create, so creates that
	// run at the same time can exceed it by a few.
	webhookMaxEndpoints = 10
	webhookMaxFilters   = 50
	// webhookMaxFilterLength keeps a filter list small enough to store on
	// every database.
	webhookMaxFilterLength = 100

	webhookLease       = time.Minute
	webhookBatch       = 20
	webhookParallel    = 8
	webhookMaxAttempts = 10

	webhookDisableAfter       = 24 * time.Hour
	webhookDisableMinFailures = 5

	webhookKeepDelivered   = 7 * 24 * time.Hour
	webhookKeepFailed      = 30 * 24 * time.Hour
	webhookEventTTL        = 7 * 24 * time.Hour
	webhookRotationOverlap = 24 * time.Hour

	// sealWebhook is the vault purpose of a signing secret. The owner is the
	// endpoint ID, so a sealed secret copied to another endpoint does not open.
	sealWebhook = "webhook-secret"
)

// webhookBackoff[n-1] is the wait after the n-th failed attempt.
var webhookBackoff = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour,
	2 * time.Hour, 4 * time.Hour, 4 * time.Hour, 6 * time.Hour, 6 * time.Hour}

// defaultWebhookJitter lengthens d by up to a tenth, so that deliveries that
// failed together are not all retried together.
func defaultWebhookJitter(d time.Duration) time.Duration {
	if d <= 0 {
		return d
	}
	n := binary.BigEndian.Uint64(security.RandomBytes(8))
	return d + time.Duration(n%uint64(d/10+1))
}

// WebhooksEnabled reports whether webhooks are on.
func (s *Service) WebhooksEnabled() bool { return s.webhookVault != nil }

// ---- endpoints ----

// WebhookInput holds the fields a caller may set; a nil field is left as it is
// by an update.
type WebhookInput struct {
	URL, Description *string
	EventTypes       *[]string
	Enabled          *bool
}

// In the functions below, tenantID "" means the server-wide endpoints. Who may
// name a tenant, or "", is decided by the transports' gate.

// CreateWebhook registers an endpoint and returns it with its signing secret,
// which cannot be read again.
func (s *Service) CreateWebhook(ctx context.Context, tenantID string, in WebhookInput, m Meta) (*domain.WebhookEndpoint, string, error) {
	if err := s.webhookScope(ctx, tenantID); err != nil {
		return nil, "", err
	}
	if in.URL == nil {
		return nil, "", domain.Invalid("url", "is required")
	}
	if in.EventTypes == nil {
		return nil, "", domain.Invalid("event_types", "is required")
	}
	now := s.now()
	e := &domain.WebhookEndpoint{ID: security.NewID(), TenantID: tenantID, Status: domain.WebhookActive,
		CreatedAt: now, UpdatedAt: now}
	if err := s.applyWebhookInput(e, in); err != nil {
		return nil, "", err
	}
	// The limit is approximate: see webhookMaxEndpoints.
	_, n, err := s.store.ListWebhookEndpoints(ctx, tenantID, store.Page{Limit: 1})
	if err != nil {
		return nil, "", err
	}
	if n >= webhookMaxEndpoints {
		return nil, "", domain.ErrWebhookLimitReached
	}
	secret := s.newWebhookSecret(e)
	if err := s.store.CreateWebhookEndpoint(ctx, e); err != nil {
		return nil, "", err
	}
	s.auditWebhook(ctx, e, "webhook.created", m, nil)
	return e, secret, nil
}

// GetWebhook returns one endpoint. Its secrets are sealed and must not leave
// the server.
func (s *Service) GetWebhook(ctx context.Context, tenantID, id string) (*domain.WebhookEndpoint, error) {
	if err := s.webhookScope(ctx, tenantID); err != nil {
		return nil, err
	}
	return s.store.GetWebhookEndpoint(ctx, tenantID, id)
}

// ListWebhooks returns a page of the tenant's endpoints.
func (s *Service) ListWebhooks(ctx context.Context, tenantID string, req PageRequest) ([]*domain.WebhookEndpoint, PageInfo, error) {
	if err := s.webhookScope(ctx, tenantID); err != nil {
		return nil, PageInfo{}, err
	}
	return listPage(req, listScope("webhooks", tenantID), func(e *domain.WebhookEndpoint) store.Cursor { return store.Cursor{CreatedAt: e.CreatedAt, ID: e.ID} },
		func(p store.Page) ([]*domain.WebhookEndpoint, int, error) {
			return s.store.ListWebhookEndpoints(ctx, tenantID, p)
		})
}

// WebhookETag is the entity tag of an endpoint: of what an administrator sets
// and of its status, not of what deliveries count (the last success and
// failure and the run of failures), so that a delivery does not refuse an
// update. UpdateWebhook checks If-Match against it, and REST, GraphQL and gRPC
// must answer this tag, not ETag of the record or of their own
// representation. As the tag leaves the counters out, a read must not answer
// If-None-Match: a 304 would hide counters that have changed.
func WebhookETag(e *domain.WebhookEndpoint) string { return ETag(webhookTagged(e)) }

// webhookTagged is what WebhookETag covers.
func webhookTagged(e *domain.WebhookEndpoint) any {
	return struct {
		ID, TenantID, URL, Description string
		EventTypes                     []string
		Status, DisabledReason         string
		PreviousSecretUntil            *time.Time
		CreatedAt, UpdatedAt           time.Time
	}{e.ID, e.TenantID, e.URL, e.Description, e.EventTypes, e.Status, e.DisabledReason,
		e.PreviousSecretUntil, e.CreatedAt, e.UpdatedAt}
}

// UpdateWebhook changes an endpoint. Enabling a disabled one, or giving an
// active one another URL, forgets its failures. A rotated-out secret whose
// overlap has ended is dropped.
func (s *Service) UpdateWebhook(ctx context.Context, tenantID, id string, in WebhookInput, m Meta) (*domain.WebhookEndpoint, error) {
	if err := s.webhookScope(ctx, tenantID); err != nil {
		return nil, err
	}
	var e *domain.WebhookEndpoint
	err := writeCAS(m.IfMatch != "", func() (err error) {
		if e, err = s.store.GetWebhookEndpoint(ctx, tenantID, id); err != nil {
			return err
		}
		if err := checkIfMatch(m.IfMatch, webhookTagged(e)); err != nil {
			return err
		}
		read, wasDisabled, oldURL := e.UpdatedAt, e.Status == domain.WebhookDisabled, e.URL
		if err := s.applyWebhookInput(e, in); err != nil {
			return err
		}
		if e.PreviousSecretUntil == nil || !e.PreviousSecretUntil.After(s.now()) {
			e.PreviousSecret, e.PreviousSecretUntil = "", nil
		}
		e.UpdatedAt = s.touch(read)
		if e.Status == domain.WebhookActive && (wasDisabled || e.URL != oldURL) {
			// The failures were of an endpoint that was off, or of another
			// address. Cleared before the write: a delivery that fails
			// right after it must not find the old count and disable it.
			if err := s.store.ClearWebhookFailures(ctx, tenantID, id); err != nil {
				return err
			}
			e.ConsecutiveFailures, e.FailingSince = 0, nil
		}
		return s.store.UpdateWebhookEndpoint(ctx, e, read)
	})
	if err != nil {
		return nil, err
	}
	s.auditWebhook(ctx, e, "webhook.updated", m, map[string]string{"status": e.Status})
	return e, nil
}

// DeleteWebhook removes an endpoint and its delivery records.
func (s *Service) DeleteWebhook(ctx context.Context, tenantID, id string, m Meta) error {
	if err := s.webhookScope(ctx, tenantID); err != nil {
		return err
	}
	// Read first, for the host that the audit names.
	e, err := s.store.GetWebhookEndpoint(ctx, tenantID, id)
	if err != nil {
		return err
	}
	if err := s.store.DeleteWebhookEndpoint(ctx, tenantID, id); err != nil {
		return err
	}
	s.auditWebhook(ctx, e, "webhook.deleted", m, nil)
	return nil
}

// RotateWebhookSecret gives an endpoint a new signing secret and returns it.
// The old one goes on signing, next to the new one, for
// webhookRotationOverlap; an older one still in its overlap is dropped. A current one that
// cannot be opened, as after a change of key, is not kept.
func (s *Service) RotateWebhookSecret(ctx context.Context, tenantID, id string, m Meta) (*domain.WebhookEndpoint, string, error) {
	if err := s.webhookScope(ctx, tenantID); err != nil {
		return nil, "", err
	}
	var e *domain.WebhookEndpoint
	var secret string
	err := writeCAS(false, func() (err error) {
		if e, err = s.store.GetWebhookEndpoint(ctx, tenantID, id); err != nil {
			return err
		}
		read := e.UpdatedAt
		e.PreviousSecret, e.PreviousSecretUntil = "", nil
		if _, err := s.webhookVault.Open(sealWebhook, e.ID, e.Secret); err == nil {
			until := s.now().Add(webhookRotationOverlap)
			e.PreviousSecret, e.PreviousSecretUntil = e.Secret, &until
		}
		secret = s.newWebhookSecret(e)
		e.UpdatedAt = s.touch(read)
		return s.store.UpdateWebhookEndpoint(ctx, e, read)
	})
	if err != nil {
		return nil, "", err
	}
	s.auditWebhook(ctx, e, "webhook.secret_rotated", m, nil)
	return e, secret, nil
}

// webhookScope refuses everything while webhooks are off, and a tenant that
// does not exist.
func (s *Service) webhookScope(ctx context.Context, tenantID string) error {
	if !s.WebhooksEnabled() {
		return domain.ErrWebhooksUnavailable
	}
	if tenantID == "" {
		return nil
	}
	_, err := s.store.GetTenant(ctx, tenantID)
	return err
}

// newWebhookSecret makes a signing secret, puts it sealed on e and returns it.
// The plain secret is never stored.
func (s *Service) newWebhookSecret(e *domain.WebhookEndpoint) string {
	secret := security.NewToken("whsec_")
	e.Secret = s.webhookVault.Seal(sealWebhook, e.ID, []byte(secret))
	return secret
}

// applyWebhookInput validates the fields that are set and puts them on e.
func (s *Service) applyWebhookInput(e *domain.WebhookEndpoint, in WebhookInput) error {
	// A URL that does not change is not checked again; a new endpoint has none.
	if in.URL != nil && (e.URL == "" || *in.URL != e.URL) {
		if err := s.webhooks.CheckURL(*in.URL); err != nil {
			return err
		}
		e.URL = *in.URL
	}
	if in.Description != nil {
		d, err := validateDisplayName("description", *in.Description, false)
		if err != nil {
			return err
		}
		e.Description = d
	}
	if in.EventTypes != nil {
		if err := validWebhookFilters(*in.EventTypes); err != nil {
			return err
		}
		types := []string{}
		for _, f := range *in.EventTypes {
			if !slices.Contains(types, f) {
				types = append(types, f)
			}
		}
		e.EventTypes = types
	}
	if in.Enabled != nil {
		if *in.Enabled {
			e.Status, e.DisabledReason = domain.WebhookActive, ""
		} else {
			e.Status, e.DisabledReason = domain.WebhookDisabled, domain.WebhookReasonAdmin
		}
	}
	return nil
}

// A filter is "*", an event type, or a prefix of one ending in ".*". Its shape
// is checked, not whether such a type exists.
var webhookFilterRe = regexp.MustCompile(`^(\*|[a-z0-9_]+(\.[a-z0-9_]+)*(\.\*)?)$`)

func validWebhookFilters(f []string) error {
	if len(f) < 1 || len(f) > webhookMaxFilters {
		return domain.Invalid("event_types", "must have between 1 and "+itoa(webhookMaxFilters)+" entries")
	}
	for _, x := range f {
		if len(x) > webhookMaxFilterLength {
			return domain.Invalid("event_types", "each entry must be at most "+itoa(webhookMaxFilterLength)+" characters")
		}
		if !webhookFilterRe.MatchString(x) {
			return domain.Invalid("event_types", `each entry must be "*", an event type such as user.created, or a prefix such as user.*`)
		}
	}
	return nil
}

// webhookMatches reports whether an event of type typ passes the filters.
// "a.*" passes "a.b" and "a.b.c", not "a".
func webhookMatches(filters []string, typ string) bool {
	return slices.ContainsFunc(filters, func(f string) bool {
		if f == "*" || f == typ {
			return true
		}
		prefix, ok := strings.CutSuffix(f, "*")
		return ok && len(typ) > len(prefix) && strings.HasPrefix(typ, prefix)
	})
}

// auditWebhook records a change to an endpoint: in the tenant's audit trail,
// or for a server-wide one in the server log, as an audit event needs a tenant.
// Of the URL only the host is written.
func (s *Service) auditWebhook(ctx context.Context, e *domain.WebhookEndpoint, typ string, m Meta, md map[string]string) {
	host := ""
	if u, err := url.Parse(e.URL); err == nil {
		host = u.Hostname()
	}
	if e.TenantID == "" {
		attrs := []any{"action", typ, "webhook_id", e.ID, "host", host, "actor", m.ActorType, "actor_id", m.ActorID}
		for _, k := range slices.Sorted(maps.Keys(md)) {
			attrs = append(attrs, k, md[k])
		}
		s.log.Info("server-wide webhook changed", attrs...)
		return
	}
	md = maps.Clone(md)
	if md == nil {
		md = map[string]string{}
	}
	md["host"] = host
	s.audit(ctx, e.TenantID, typ, m, e.ID, md)
}
