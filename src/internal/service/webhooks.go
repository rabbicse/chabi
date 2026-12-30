// Webhooks post audit events to endpoints that a tenant administrator, or the
// root administrator for the whole server, registered. They are off unless
// Options.WebhookKey is set. New, not independently reviewed.
package service

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/security"
	"github.com/rabbicse/chabi/src/internal/store"
	"github.com/rabbicse/chabi/src/internal/webhook"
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

	webhookLease = time.Minute
	webhookBatch = 20 // outbox rows of a dispatch pass
	// webhookSlots is how many sends an instance has in flight at most, and
	// webhookShare how many of them can be of one tenant. The server-wide
	// endpoints share as one tenant.
	webhookSlots       = 20
	webhookShare       = 5
	webhookMaxAttempts = 10
	// webhookSendTimeout ends a send that the sender's own, shorter limit did
	// not.
	webhookSendTimeout = 15 * time.Second
	// webhookReadTimeout ends a claim, and the read of an endpoint before its
	// send, when the database does not answer. Both can take that long and
	// still leave time for the send within the lease.
	webhookReadTimeout = 20 * time.Second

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

// ---- events to deliveries ----

// appendAudit stores an audit event, and with webhooks on its outbox row with
// it. It reads no endpoint: which ones want the event is decided by
// DispatchWebhooks, so that a request never waits for that.
func (s *Service) appendAudit(ctx context.Context, e *domain.AuditEvent) error {
	if !s.WebhooksEnabled() {
		return s.store.AppendAuditEvent(ctx, e)
	}
	payload, err := json.Marshal(NewAuditLine(e))
	if err != nil {
		return err
	}
	return s.store.AppendAuditEventWithOutbox(ctx, e, &domain.WebhookEvent{ID: e.ID, TenantID: e.TenantID, Type: e.Type,
		Payload: string(payload), CreatedAt: e.CreatedAt, ExpiresAt: e.CreatedAt.Add(webhookEventTTL)})
}

// DispatchWebhooks takes a batch of audit events from the outbox and makes a
// delivery for each active endpoint whose filters pass the event. It is one
// pass, and returns how many events it fanned out. An event it could not fan
// out stays in the outbox until its lease runs out.
//
// Several instances may run it at once. A delivery's ID comes from the event
// and the endpoint, so an event that is fanned out twice is delivered once.
func (s *Service) DispatchWebhooks(ctx context.Context) (int, error) {
	if !s.WebhooksEnabled() {
		return 0, nil
	}
	now, token := s.now(), security.NewID()
	claimCtx, cancel := context.WithTimeout(ctx, webhookReadTimeout)
	events, err := s.store.ClaimWebhookEvents(claimCtx, now, now.Add(webhookLease), token, webhookBatch)
	cancel()
	if err != nil {
		return 0, err
	}
	handled := 0
	var errs []error
	endpoints := map[string][]*domain.WebhookEndpoint{} // by tenant, for this pass only
	for _, ev := range events {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		active, ok := endpoints[ev.TenantID]
		if !ok {
			if active, err = s.store.ListActiveWebhookEndpoints(ctx, ev.TenantID); err != nil {
				errs = append(errs, err)
				continue
			}
			endpoints[ev.TenantID] = active
		}
		var deliveries []*domain.WebhookDelivery
		for _, e := range active {
			if webhookMatches(e.EventTypes, ev.Type) {
				deliveries = append(deliveries, newWebhookDelivery(webhookDeliveryID(ev.ID, e.ID), e, ev.ID, ev.Type, ev.Payload, now))
			}
		}
		switch err := s.store.FanOutWebhookEvent(ctx, ev.ID, token, deliveries); {
		case err == nil:
			handled++
		case errors.Is(err, store.ErrStale):
			s.log.Debug("webhook event taken over by another worker", "event_id", ev.ID)
		default:
			errs = append(errs, err)
		}
	}
	return handled, errors.Join(errs...)
}

// webhookDeliveryID names the delivery of one event to one endpoint.
func webhookDeliveryID(eventID, endpointID string) string {
	sum := sha256.Sum256([]byte(eventID + "\x00" + endpointID))
	return hex.EncodeToString(sum[:])[:32]
}

// newWebhookDelivery is a delivery to e that is due at once.
func newWebhookDelivery(id string, e *domain.WebhookEndpoint, eventID, eventType, payload string, now time.Time) *domain.WebhookDelivery {
	return &domain.WebhookDelivery{ID: id, EndpointID: e.ID, TenantID: e.TenantID, EventID: eventID, EventType: eventType,
		Payload: payload, State: domain.DeliveryPending, NextAttemptAt: now, CreatedAt: now, ExpiresAt: now.Add(webhookEventTTL)}
}

// DeliverWebhooks sends the deliveries that are due, as many as there are
// slots, and records what came of each. It is one pass, and returns how many
// results it recorded. A delivery it could not finish, because the store failed
// or ctx ended, is taken again when its lease has run out.
//
// A server uses SendWebhooks, which goes on while a send is slow.
func (s *Service) DeliverWebhooks(ctx context.Context) (int, error) {
	if !s.WebhooksEnabled() {
		return 0, nil
	}
	p := s.newWebhookSender()
	errs := []error{p.fill(ctx)}
	handled := 0
	for p.used > 0 {
		r := p.wait()
		errs = append(errs, r.err)
		if r.recorded {
			handled++
		}
	}
	return handled, errors.Join(errs...)
}

// SendWebhooks sends deliveries until ctx ends. It looks for due ones at each
// tick, and again whenever a send has ended, so that a free slot does not wait
// for the slow sends next to it. failed is told of each error; after one, the
// next look is at the next tick, so that a store that keeps failing is not kept
// busy. SendWebhooks returns when its last send has ended and is recorded.
func (s *Service) SendWebhooks(ctx context.Context, tick <-chan time.Time, failed func(error)) {
	if !s.WebhooksEnabled() {
		return
	}
	p := s.newWebhookSender()
	broken := false // since the last tick
	report := func(err error) {
		if err != nil {
			broken = true
			failed(err)
		}
	}
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-tick:
			broken, p.unreadable = false, &sync.Once{}
			report(p.fill(ctx))
		case r := <-p.done:
			p.release(r)
			errs := []error{r.err}
			for len(p.done) > 0 { // more that ended meanwhile
				errs = append(errs, p.wait().err)
			}
			report(errors.Join(errs...))
			if !broken {
				report(p.fill(ctx))
			}
		}
	}
	for p.used > 0 {
		report(p.wait().err)
	}
}

// webhookSender has the slots of one worker. Only the goroutine that made it
// uses it; the sends report to it through done.
type webhookSender struct {
	s    *Service
	used int            // sends in flight
	busy map[string]int // the same by tenant; "" is the server-wide endpoints
	// done has room for every slot, so a send never waits to report.
	done chan webhookSent
	// unreadable lets a wrong key be logged once, not for each delivery.
	unreadable *sync.Once
}

type webhookSent struct {
	tenantID string
	recorded bool
	err      error
}

func (s *Service) newWebhookSender() *webhookSender {
	return &webhookSender{s: s, busy: map[string]int{}, done: make(chan webhookSent, webhookSlots), unreadable: &sync.Once{}}
}

// fill claims due deliveries for the free slots and starts to send them. No
// tenant gets more than webhookShare slots, counting what is in flight, so its
// slow receivers cost it its own share only. Those who hold the fewest slots
// are asked for first. An error does not undo what was started before it.
//
// A delivery is claimed only for a slot that is free, so its lease begins when
// its send does.
func (p *webhookSender) fill(ctx context.Context) error {
	// Each round asks for the tenants that hold up to held slots. No claim is
	// larger than what the fullest of them may still get.
	for held := 0; held < webhookShare && p.used < webhookSlots && ctx.Err() == nil; {
		var skip []string
		next := webhookShare
		for tenantID, n := range p.busy {
			if n > held {
				skip = append(skip, tenantID)
				next = min(next, n)
			}
		}
		limit := min(webhookShare-held, webhookSlots-p.used)
		token := security.NewID()
		got, err := p.claim(ctx, token, limit, skip)
		for _, d := range got {
			p.start(ctx, d, token)
		}
		if err != nil {
			return err
		}
		if len(got) < limit {
			held = next // nothing else is due for the ones asked for
		}
	}
	return nil
}

func (p *webhookSender) claim(ctx context.Context, token string, limit int, skip []string) ([]*domain.WebhookDelivery, error) {
	ctx, cancel := context.WithTimeout(ctx, webhookReadTimeout)
	defer cancel()
	now := p.s.now()
	return p.s.store.ClaimWebhookDeliveries(ctx, now, now.Add(webhookLease), token, limit, skip)
}

func (p *webhookSender) start(ctx context.Context, d *domain.WebhookDelivery, token string) {
	p.used++
	p.busy[d.TenantID]++
	unreadable, tenantID := p.unreadable, d.TenantID
	go func() {
		recorded, err := p.s.deliverWebhook(ctx, d, token, unreadable)
		p.done <- webhookSent{tenantID, recorded, err}
	}()
}

// wait returns the next send that ends, and frees its slot.
func (p *webhookSender) wait() webhookSent {
	r := <-p.done
	p.release(r)
	return r
}

func (p *webhookSender) release(r webhookSent) {
	p.used--
	if p.busy[r.tenantID]--; p.busy[r.tenantID] == 0 {
		delete(p.busy, r.tenantID)
	}
}

// deliverWebhook makes one attempt at a claimed delivery and reports whether
// its result was recorded. unreadable is shared with other deliveries: a wrong key is
// logged once, not for each delivery.
func (s *Service) deliverWebhook(ctx context.Context, d *domain.WebhookDelivery, token string, unreadable *sync.Once) (bool, error) {
	if ctx.Err() != nil {
		return false, nil // shutting down: start nothing new
	}
	readCtx, cancelRead := context.WithTimeout(ctx, webhookReadTimeout)
	e, err := s.store.GetWebhookEndpoint(readCtx, d.TenantID, d.EndpointID)
	cancelRead()
	if errors.Is(err, domain.ErrNotFound) || err == nil && e.Status != domain.WebhookActive {
		s.endDelivery(d, domain.DeliveryFailed, webhook.ReasonEndpointNotActive)
		return s.recordAttempt(ctx, nil, d, token)
	}
	if err != nil {
		return false, err
	}
	secrets := s.signingSecrets(e)
	if len(secrets) == 0 {
		// This server's key is wrong, or the record is damaged. Another
		// attempt may find it put right, and the receiver is not to blame.
		unreadable.Do(func() {
			s.log.Error("a webhook signing secret cannot be opened; check that CHABI_WEBHOOK_KEY is the key it was sealed with",
				"webhook_id", e.ID)
		})
		s.failAttempt(d, 0, webhook.ReasonSecretUnreadable)
		return s.recordAttempt(ctx, nil, d, token)
	}
	body, err := json.Marshal(struct {
		Version    int             `json:"version"`
		DeliveryID string          `json:"delivery_id"`
		Event      json.RawMessage `json:"event"`
	}{1, d.ID, json.RawMessage(d.Payload)})
	if err != nil {
		return false, err
	}
	now := s.now()
	if now.Add(webhookSendTimeout).After(d.LeaseUntil) {
		// The database took too long. Another worker could take the delivery
		// during the send and send it too.
		return false, nil
	}
	sendCtx, cancel := context.WithTimeout(ctx, webhookSendTimeout)
	res := s.webhooks.Send(sendCtx, webhook.Request{URL: e.URL, Body: body, Header: map[string]string{
		"Content-Type":           "application/json",
		"User-Agent":             "Chabi-Webhooks",
		"Chabi-Event-Id":         d.EventID,
		"Chabi-Event-Type":       d.EventType,
		"Chabi-Delivery-Id":      d.ID,
		"Chabi-Delivery-Attempt": itoa(d.Attempts + 1),
		"Chabi-Signature":        webhook.Signature(secrets, now, body),
	}})
	cancel()
	switch {
	case res.OK():
		d.Attempts++
		d.LastStatus = res.Status
		s.endDelivery(d, domain.DeliveryDelivered, "")
	case ctx.Err() != nil:
		return false, nil // a shutdown, not a failure of the receiver
	default:
		s.failAttempt(d, res.Status, fixedReason(res.Reason))
	}
	return s.recordAttempt(ctx, e, d, token)
}

// failAttempt counts a failed attempt on d. It is due again after the next
// wait of webhookBackoff, or failed for good after webhookMaxAttempts.
func (s *Service) failAttempt(d *domain.WebhookDelivery, status int, reason string) {
	d.Attempts++
	d.LastStatus = status
	if d.Attempts >= webhookMaxAttempts {
		s.endDelivery(d, domain.DeliveryFailed, reason)
		return
	}
	d.LastError = reason
	d.NextAttemptAt = s.now().Add(s.opt.WebhookJitter(webhookBackoff[d.Attempts-1]))
}

// signingSecrets opens the endpoint's current secret and, during the overlap
// of a rotation, the previous one after it. It returns none if the current one
// cannot be opened. A previous one that cannot be is left out.
func (s *Service) signingSecrets(e *domain.WebhookEndpoint) [][]byte {
	current, err := s.webhookVault.Open(sealWebhook, e.ID, e.Secret)
	if err != nil || len(current) == 0 {
		return nil
	}
	secrets := [][]byte{current}
	if e.PreviousSecretUntil != nil && e.PreviousSecretUntil.After(s.now()) {
		if previous, err := s.webhookVault.Open(sealWebhook, e.ID, e.PreviousSecret); err == nil && len(previous) > 0 {
			secrets = append(secrets, previous)
		}
	}
	return secrets
}

// fixedReason returns reason if it is one that a sender may give. Anything
// else, which could be text from the receiver, is not kept.
func fixedReason(reason string) string {
	switch reason {
	case webhook.ReasonBlockedAddress, webhook.ReasonDNS, webhook.ReasonConnect, webhook.ReasonTLS,
		webhook.ReasonTimeout, webhook.ReasonRedirect, webhook.ReasonStatus:
		return reason
	}
	return webhook.ReasonConnect
}

// endDelivery puts d in its final state.
func (s *Service) endDelivery(d *domain.WebhookDelivery, state, reason string) {
	now, keep := s.now(), webhookKeepFailed
	if state == domain.DeliveryDelivered {
		keep = webhookKeepDelivered
	}
	d.State, d.LastError, d.FinishedAt, d.ExpiresAt = state, reason, &now, now.Add(keep)
}

// recordAttempt writes d, whose LastError says how the attempt went, and
// applies the result to e unless e is nil. It reports whether d was written.
// It goes on if ctx ends, for at most auditTimeout: an answer that is not
// recorded means sending the event again.
func (s *Service) recordAttempt(ctx context.Context, e *domain.WebhookEndpoint, d *domain.WebhookDelivery, token string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if d.LastError != "" {
		s.log.Info("webhook delivery attempt failed", "delivery_id", d.ID, "webhook_id", d.EndpointID, "tenant_id", d.TenantID,
			"attempts", d.Attempts, "state", d.State, "status", d.LastStatus, "reason", d.LastError)
	}
	err := s.store.FinishWebhookAttempt(ctx, d, token)
	if errors.Is(err, store.ErrStale) {
		s.log.Debug("webhook delivery taken over by another worker", "delivery_id", d.ID)
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if e == nil {
		return true, nil
	}
	now := s.now()
	disabled, err := s.store.RecordWebhookResult(ctx, d.TenantID, d.EndpointID, store.WebhookResult{Success: d.LastError == "",
		At: now, DisableIfFailingSince: now.Add(-webhookDisableAfter), MinFailures: webhookDisableMinFailures})
	if err != nil && !errors.Is(err, domain.ErrNotFound) { // deleted meanwhile
		return true, err
	}
	if disabled {
		s.auditWebhook(ctx, e, "webhook.disabled", Meta{ActorType: "system", ActorID: "webhooks"},
			map[string]string{"reason": domain.WebhookReasonFailures})
	}
	return true, nil
}

// ---- delivery records ----

// TestWebhook queues a made-up event of type webhook.test for one endpoint,
// whatever its filters are. The event is not in the audit trail.
func (s *Service) TestWebhook(ctx context.Context, tenantID, id string, m Meta) (*domain.WebhookDelivery, error) {
	e, err := s.activeWebhook(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	now, eventID := s.now(), security.NewID()
	payload, err := json.Marshal(NewAuditLine(&domain.AuditEvent{ID: eventID, TenantID: tenantID, Type: domain.WebhookTestEvent,
		ActorType: m.ActorType, ActorID: m.ActorID, TargetID: e.ID, CreatedAt: now}))
	if err != nil {
		return nil, err
	}
	d := newWebhookDelivery(security.NewID(), e, eventID, domain.WebhookTestEvent, string(payload), now)
	if err := s.store.CreateWebhookDelivery(ctx, d); err != nil {
		return nil, err
	}
	return d, nil
}

// ListWebhookDeliveries returns a page of an endpoint's deliveries, newest
// first. state is "" for all of them, or one of the delivery states.
func (s *Service) ListWebhookDeliveries(ctx context.Context, tenantID, endpointID, state string, req PageRequest) ([]*domain.WebhookDelivery, PageInfo, error) {
	if _, err := s.GetWebhook(ctx, tenantID, endpointID); err != nil {
		return nil, PageInfo{}, err
	}
	switch state {
	case "", domain.DeliveryPending, domain.DeliveryDelivered, domain.DeliveryFailed:
	default:
		return nil, PageInfo{}, domain.Invalid("state", "must be pending, delivered or failed")
	}
	list, info, err := listPage(req, listScope("webhook-deliveries", tenantID, endpointID, state),
		func(d *domain.WebhookDelivery) store.Cursor { return store.Cursor{CreatedAt: d.CreatedAt, ID: d.ID} },
		func(p store.Page) ([]*domain.WebhookDelivery, int, error) {
			return s.store.ListWebhookDeliveries(ctx, tenantID, endpointID, store.WebhookDeliveryFilter{State: state}, p)
		})
	for _, d := range list {
		mergeAddressReasons(d)
	}
	return list, info, err
}

// RedeliverWebhook sends a delivered or failed delivery again, with the same
// delivery and event ID and a full set of attempts. One that is still pending
// is domain.ErrConflict.
func (s *Service) RedeliverWebhook(ctx context.Context, tenantID, endpointID, deliveryID string, _ Meta) (*domain.WebhookDelivery, error) {
	if _, err := s.activeWebhook(ctx, tenantID, endpointID); err != nil {
		return nil, err
	}
	now := s.now()
	if err := s.store.RequeueWebhookDelivery(ctx, tenantID, endpointID, deliveryID, now, now.Add(webhookEventTTL)); err != nil {
		return nil, err
	}
	d, err := s.store.GetWebhookDelivery(ctx, tenantID, endpointID, deliveryID)
	if err != nil {
		return nil, err
	}
	mergeAddressReasons(d)
	return d, nil
}

// activeWebhook returns an endpoint that something can be sent to.
func (s *Service) activeWebhook(ctx context.Context, tenantID, id string) (*domain.WebhookEndpoint, error) {
	e, err := s.GetWebhook(ctx, tenantID, id)
	if err != nil {
		return nil, err
	}
	if e.Status != domain.WebhookActive {
		return nil, domain.ErrWebhookDisabled
	}
	return e, nil
}

// mergeAddressReasons makes a refused address read as a name that did not
// resolve, in what a tenant is shown. Apart, the two would tell a tenant which
// names exist on the operator's network. The server log has the exact reason,
// and so do the deliveries of server-wide endpoints, which only the root
// administrator reads.
func mergeAddressReasons(d *domain.WebhookDelivery) {
	if d.TenantID != "" && d.LastError == webhook.ReasonBlockedAddress {
		d.LastError = webhook.ReasonDNS
	}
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
