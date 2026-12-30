package mongostore

import (
	"context"
	"errors"
	"slices"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/readconcern"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

// A server-wide endpoint or delivery has the tenant_id "", so owned matches the
// server-wide records with "" and never a tenant's with it.

// ---- endpoints ----

func toWebhookEndpoint(d *webhookEndpointDoc) *domain.WebhookEndpoint {
	if d == nil {
		return nil
	}
	if d.EventTypes == nil {
		d.EventTypes = []string{}
	}
	return (*domain.WebhookEndpoint)(d)
}

func (s *Store) CreateWebhookEndpoint(ctx context.Context, e *domain.WebhookEndpoint) error {
	if e.TenantID == "" {
		return insert(ctx, s.webhookEndpoints, (*webhookEndpointDoc)(e))
	}
	return s.insertOwned(ctx, s.webhookEndpoints, e.TenantID, (*webhookEndpointDoc)(e))
}

func (s *Store) GetWebhookEndpoint(ctx context.Context, tenantID, id string) (*domain.WebhookEndpoint, error) {
	d, err := findOne[webhookEndpointDoc](ctx, s.webhookEndpoints, owned(tenantID, id))
	return toWebhookEndpoint(d), err
}

func (s *Store) ListWebhookEndpoints(ctx context.Context, tenantID string, p store.Page) ([]*domain.WebhookEndpoint, int, error) {
	return list(ctx, s.webhookEndpoints, bson.D{eq("tenant_id", tenantID)}, p, toWebhookEndpoint)
}

func (s *Store) ListActiveWebhookEndpoints(ctx context.Context, tenantID string) ([]*domain.WebhookEndpoint, error) {
	docs, err := findAll[webhookEndpointDoc](ctx, s.webhookEndpoints, bson.D{
		eq("tenant_id", bson.D{eq("$in", bson.A{tenantID, ""})}), eq("status", domain.WebhookActive),
		eq("closed", nil)}) // one that is being deleted gets no more events
	if err != nil {
		return nil, err
	}
	out := make([]*domain.WebhookEndpoint, len(docs))
	for i := range docs {
		out[i] = toWebhookEndpoint(&docs[i])
	}
	return out, nil
}

func (s *Store) UpdateWebhookEndpoint(ctx context.Context, e *domain.WebhookEndpoint, expect time.Time) error {
	return updateCAS(ctx, s.webhookEndpoints, owned(e.TenantID, e.ID), set(
		eq("url", e.URL), eq("description", e.Description), eq("event_types", e.EventTypes), eq("secret", e.Secret),
		eq("previous_secret", e.PreviousSecret), eq("previous_secret_until", e.PreviousSecretUntil),
		eq("status", e.Status), eq("disabled_reason", e.DisabledReason), eq("updated_at", e.UpdatedAt)), expect)
}

func (s *Store) ClearWebhookFailures(ctx context.Context, tenantID, id string) error {
	return update(ctx, s.webhookEndpoints, owned(tenantID, id),
		set(eq("consecutive_failures", 0), eq("failing_since", nil)))
}

// RecordWebhookResult applies an attempt with one atomic write, so no other
// result can come between counting a failure and disabling the endpoint. A
// failure is an aggregation pipeline: the first stage counts, the second
// disables if the counted record qualifies. The write returns the record as it
// was before, from which the same conditions tell whether this call was the one
// that disabled it.
func (s *Store) RecordWebhookResult(ctx context.Context, tenantID, id string, r store.WebhookResult) (bool, error) {
	if r.Success {
		return false, update(ctx, s.webhookEndpoints, owned(tenantID, id),
			set(eq("consecutive_failures", 0), eq("failing_since", nil), eq("last_success_at", r.At)))
	}
	// Every value here is Chabi's own, never text that a pipeline could read
	// as a field name.
	pipeline := mongo.Pipeline{set(
		eq("consecutive_failures", bson.D{eq("$add", bson.A{"$consecutive_failures", 1})}),
		eq("failing_since", bson.D{eq("$ifNull", bson.A{"$failing_since", r.At})}),
		eq("last_failure_at", r.At))}
	disables := !r.DisableIfFailingSince.IsZero()
	if disables {
		qualifies := bson.D{eq("$and", bson.A{
			bson.D{eq("$eq", bson.A{"$status", domain.WebhookActive})},
			bson.D{eq("$lte", bson.A{"$failing_since", r.DisableIfFailingSince})},
			bson.D{eq("$gte", bson.A{"$consecutive_failures", r.MinFailures})},
		})}
		ifQualifies := func(then any, otherwise string) bson.D {
			return bson.D{eq("$cond", bson.A{qualifies, then, otherwise})}
		}
		// updated_at moves forward even if r.At is not later than it.
		later := bson.D{eq("$max", bson.A{r.At, bson.D{eq("$add", bson.A{"$updated_at", 1})}})}
		pipeline = append(pipeline, set(
			eq("status", ifQualifies(domain.WebhookDisabled, "$status")),
			eq("disabled_reason", ifQualifies(domain.WebhookReasonFailures, "$disabled_reason")),
			eq("updated_at", ifQualifies(later, "$updated_at"))))
	}
	var before webhookEndpointDoc
	if err := s.webhookEndpoints.FindOneAndUpdate(ctx, owned(tenantID, id), pipeline,
		options.FindOneAndUpdate().SetReturnDocument(options.Before)).Decode(&before); err != nil {
		return false, mapErr(err)
	}
	since := r.At
	if before.FailingSince != nil {
		since = *before.FailingSince
	}
	// The server compares to the millisecond.
	return disables && before.Status == domain.WebhookActive && since.UnixMilli() <= r.DisableIfFailingSince.UnixMilli() &&
		before.ConsecutiveFailures+1 >= r.MinFailures, nil
}

// endpointOf is the parent of a delivery: the endpoint of that tenant.
func (s *Store) endpointOf(d *domain.WebhookDelivery) parent {
	return parent{s.webhookEndpoints, owned(d.TenantID, d.EndpointID)}
}

// DeleteWebhookEndpoint closes the endpoint, so that no delivery can be added,
// then deletes its deliveries and it. If it stops partway, deleting it again
// continues.
func (s *Store) DeleteWebhookEndpoint(ctx context.Context, tenantID, id string) error {
	ctx, cancel := context.WithTimeout(ctx, maintenanceTimeout)
	defer cancel()
	if found, err := closeRecords(ctx, s.webhookEndpoints, owned(tenantID, id)); err != nil {
		return err
	} else if len(found) == 0 {
		return domain.ErrNotFound
	}
	if _, err := s.webhookDeliveries.DeleteMany(ctx, bson.D{eq("endpoint_id", id)}); err != nil {
		return mapErr(err)
	}
	return remove(ctx, s.webhookEndpoints, owned(tenantID, id))
}

// ---- claims ----

// claimQuery is how a claim finds its candidates. An index in indexes gives
// them in the order of sort.
type claimQuery struct {
	filter, sort bson.D
	limit        int
}

func eventsDue(now time.Time, limit int) claimQuery {
	return claimQuery{bson.D{eq("lease_until", bson.D{eq("$lt", now)})}, asc("created_at", "_id"), limit}
}

func deliveriesDue(now time.Time, limit int) claimQuery {
	return claimQuery{bson.D{eq("state", domain.DeliveryPending), eq("next_attempt_at", bson.D{eq("$lte", now)}),
		eq("lease_until", bson.D{eq("$lt", now)})}, asc("next_attempt_at", "_id"), limit}
}

// candidate is what a claim reads of a record before it takes it. TenantID is
// that of a delivery.
type candidate struct {
	ID       string `bson:"_id"`
	TenantID string `bson:"tenant_id"`
}

func candidates(ctx context.Context, c *mongo.Collection, q claimQuery) ([]candidate, error) {
	return findAll[candidate](ctx, c, q.filter, options.Find().SetSort(q.sort).SetLimit(int64(q.limit)).
		SetProjection(bson.D{eq("_id", 1), eq("tenant_id", 1)}))
}

// dueByEndpoint finds the first candidates of q without those of the tenants in
// skip. It runs on the endpoints and reads at most q.limit due deliveries of
// each, in order from an index. A server-wide endpoint has the tenant ID "".
func (s *Store) dueByEndpoint(q claimQuery, skip []string) mongo.Pipeline {
	return mongo.Pipeline{
		{eq("$match", bson.D{eq("tenant_id", bson.D{eq("$nin", skip)})})},
		{eq("$project", bson.D{eq("_id", 1)})},
		{eq("$lookup", bson.D{eq("from", s.webhookDeliveries.Name()), eq("localField", "_id"), eq("foreignField", "endpoint_id"),
			eq("pipeline", mongo.Pipeline{
				{eq("$match", q.filter)}, {eq("$sort", q.sort)}, {eq("$limit", q.limit)},
				{eq("$project", bson.D{eq("next_attempt_at", 1)})},
			}), eq("as", "due")})},
		{eq("$unwind", "$due")},
		{eq("$replaceRoot", bson.D{eq("newRoot", "$due")})},
		{eq("$sort", q.sort)},
		{eq("$limit", q.limit)},
	}
}

// dueDeliveries returns the oldest due deliveries, without those of the tenants
// in skip. A condition on the tenant would make MongoDB walk past everything
// that is due for them. So this looks at the first few of all that is due, and
// asks for each endpoint only if those are not enough.
func (s *Store) dueDeliveries(ctx context.Context, now time.Time, limit int, skip []string) ([]candidate, error) {
	if len(skip) == 0 {
		return candidates(ctx, s.webhookDeliveries, deliveriesDue(now, limit))
	}
	for _, window := range store.WebhookClaimWindows(limit) {
		oldest, err := candidates(ctx, s.webhookDeliveries, deliveriesDue(now, window))
		if err != nil {
			return nil, err
		}
		all := len(oldest) < window // nothing else is due
		oldest = slices.DeleteFunc(oldest, func(d candidate) bool { return slices.Contains(skip, d.TenantID) })
		if all || len(oldest) >= limit {
			return oldest[:min(limit, len(oldest))], nil
		}
	}
	cur, err := s.webhookEndpoints.Aggregate(ctx, s.dueByEndpoint(deliveriesDue(now, limit), skip))
	if err != nil {
		return nil, mapErr(err)
	}
	var oldest []candidate
	err = cur.All(ctx, &oldest)
	return oldest, mapErr(err)
}

// claim takes each candidate with one write that checks all of the filter that
// found it again, so that of several workers only one gets a record. That write
// returns the record as claimed. An error after records were taken ends the
// claim without being returned: the caller gets those records, which would
// otherwise wait for their lease to run out.
func claim[D, T any](ctx context.Context, c *mongo.Collection, found []candidate, filter bson.D, leaseUntil time.Time, token string,
	convert func(*D) *T) ([]*T, error) {
	out := []*T{}
	for _, one := range found {
		d := new(D)
		err := c.FindOneAndUpdate(ctx, append(bson.D{eq("_id", one.ID)}, filter...),
			set(eq("lease_token", token), eq("lease_until", leaseUntil)),
			options.FindOneAndUpdate().SetReturnDocument(options.After)).Decode(d)
		if errors.Is(err, mongo.ErrNoDocuments) {
			continue // taken, changed or deleted since
		}
		if err != nil {
			if len(out) > 0 {
				return out, nil
			}
			return nil, mapErr(err)
		}
		out = append(out, convert(d))
	}
	return out, nil
}

// ---- outbox ----

func toWebhookEvent(d *webhookEventDoc) *domain.WebhookEvent { return (*domain.WebhookEvent)(d) }

// AppendAuditEventWithOutbox is not atomic on MongoDB: it inserts the audit
// event and then the outbox row. If the second insert fails, or Chabi stops
// between the two, the audit event stays and no webhook is sent for it.
// Retrying with the same event then gets domain.ErrConflict and never adds the
// row.
func (s *Store) AppendAuditEventWithOutbox(ctx context.Context, e *domain.AuditEvent, o *domain.WebhookEvent) error {
	if err := s.AppendAuditEvent(ctx, e); err != nil {
		return err
	}
	return insert(ctx, s.webhookOutbox, (*webhookEventDoc)(o))
}

func (s *Store) ClaimWebhookEvents(ctx context.Context, now, leaseUntil time.Time, token string, limit int) ([]*domain.WebhookEvent, error) {
	if limit <= 0 { // to MongoDB, a limit of 0 is no limit
		return []*domain.WebhookEvent{}, nil
	}
	q := eventsDue(now, limit)
	found, err := candidates(ctx, s.webhookOutbox, q)
	if err != nil {
		return nil, err
	}
	return claim(ctx, s.webhookOutbox, found, q.filter, leaseUntil, token, toWebhookEvent)
}

// fanOutDelivery adds a delivery as insertChild does, with two differences,
// because another worker may be fanning out the same row. A delivery that is
// there already is checked like a new one, as its worker may have stopped
// before its check. And a delivery is removed only if the endpoint is gone or
// closed: after any other error it stays, the outbox row stays too, and the
// next fan-out checks again. Removing it then could lose it, if another worker
// had skipped it as present and removed the row.
//
// A worker may claim and send a delivery before it is removed here. That is
// acceptable: the endpoint was being deleted as it was sent.
func (s *Store) fanOutDelivery(ctx context.Context, d *domain.WebhookDelivery) error {
	endpoint := s.endpointOf(d)
	err := endpoint.checkOpen(ctx, readconcern.Majority())
	if err == nil {
		err = insert(ctx, s.webhookDeliveries, (*webhookDeliveryDoc)(d))
		if errors.Is(err, domain.ErrConflict) {
			err = nil // checked like a new one
		}
		if err == nil {
			err = endpoint.checkOpen(ctx, readconcern.Linearizable())
		}
	}
	gone := errors.Is(err, domain.ErrNotFound)
	if !gone {
		return err
	}
	// Remove it even if the request was cancelled.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), defaultTimeout)
	defer cancel()
	_, err = s.webhookDeliveries.DeleteOne(ctx, deliveryKey(d.TenantID, d.EndpointID, d.ID))
	return mapErr(err)
}

// FanOutWebhookEvent has no transaction: it adds the deliveries and then
// removes the outbox row. If it stops in between, or the token is no longer the
// row's, the deliveries stay, and their IDs stop a later fan-out from doubling
// them.
func (s *Store) FanOutWebhookEvent(ctx context.Context, eventID, token string, deliveries []*domain.WebhookDelivery) error {
	if token == "" {
		return store.ErrStale // an unclaimed row holds ""
	}
	for _, d := range deliveries {
		if err := s.fanOutDelivery(ctx, d); err != nil {
			return err
		}
	}
	err := remove(ctx, s.webhookOutbox, bson.D{eq("_id", eventID), eq("lease_token", token)})
	if errors.Is(err, domain.ErrNotFound) {
		return store.ErrStale
	}
	return err
}

// ---- deliveries ----

func toWebhookDelivery(d *webhookDeliveryDoc) *domain.WebhookDelivery {
	return (*domain.WebhookDelivery)(d)
}

// deliveryKey matches one delivery of exactly that tenant and endpoint.
func deliveryKey(tenantID, endpointID, id string) bson.D {
	return append(owned(tenantID, id), eq("endpoint_id", endpointID))
}

func (s *Store) CreateWebhookDelivery(ctx context.Context, d *domain.WebhookDelivery) error {
	return insertChild(ctx, s.webhookDeliveries, d.ID, (*webhookDeliveryDoc)(d), s.endpointOf(d))
}

func (s *Store) GetWebhookDelivery(ctx context.Context, tenantID, endpointID, id string) (*domain.WebhookDelivery, error) {
	d, err := findOne[webhookDeliveryDoc](ctx, s.webhookDeliveries, deliveryKey(tenantID, endpointID, id))
	return toWebhookDelivery(d), err
}

func (s *Store) ListWebhookDeliveries(ctx context.Context, tenantID, endpointID string, f store.WebhookDeliveryFilter, p store.Page) ([]*domain.WebhookDelivery, int, error) {
	filter := bson.D{eq("endpoint_id", endpointID), eq("tenant_id", tenantID)}
	if f.State != "" {
		filter = append(filter, eq("state", f.State))
	}
	return list(ctx, s.webhookDeliveries, filter, p, toWebhookDelivery)
}

func (s *Store) ClaimWebhookDeliveries(ctx context.Context, now, leaseUntil time.Time, token string, limit int, skipTenants []string) ([]*domain.WebhookDelivery, error) {
	if limit <= 0 {
		return []*domain.WebhookDelivery{}, nil
	}
	found, err := s.dueDeliveries(ctx, now, limit, skipTenants)
	if err != nil {
		return nil, err
	}
	return claim(ctx, s.webhookDeliveries, found, deliveriesDue(now, limit).filter, leaseUntil, token, toWebhookDelivery)
}

func (s *Store) FinishWebhookAttempt(ctx context.Context, d *domain.WebhookDelivery, token string) error {
	if token == "" {
		return store.ErrStale // an unclaimed row holds ""
	}
	err := update(ctx, s.webhookDeliveries,
		bson.D{eq("_id", d.ID), eq("state", domain.DeliveryPending), eq("lease_token", token)},
		set(eq("state", d.State), eq("attempts", d.Attempts), eq("next_attempt_at", d.NextAttemptAt),
			eq("last_status", d.LastStatus), eq("last_error", d.LastError), eq("finished_at", d.FinishedAt),
			eq("expires_at", d.ExpiresAt), eq("lease_token", ""), eq("lease_until", time.Time{})))
	if errors.Is(err, domain.ErrNotFound) {
		return store.ErrStale
	}
	return err
}

func (s *Store) RequeueWebhookDelivery(ctx context.Context, tenantID, endpointID, id string, at, expires time.Time) error {
	key := deliveryKey(tenantID, endpointID, id)
	err := update(ctx, s.webhookDeliveries,
		append(slices.Clone(key), eq("state", bson.D{eq("$ne", domain.DeliveryPending)})),
		set(eq("state", domain.DeliveryPending), eq("attempts", 0), eq("next_attempt_at", at), eq("finished_at", nil),
			eq("expires_at", expires), eq("lease_token", ""), eq("lease_until", time.Time{})))
	if !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	if err := exists(ctx, s.webhookDeliveries, key); err != nil {
		return err
	}
	return domain.ErrConflict
}

// deleteExpiredWebhooks removes outbox rows and deliveries that expired.
func (s *Store) deleteExpiredWebhooks(ctx context.Context, before time.Time) (int, error) {
	total := 0
	for _, c := range []*mongo.Collection{s.webhookOutbox, s.webhookDeliveries} {
		res, err := c.DeleteMany(ctx, bson.D{eq("expires_at", bson.D{eq("$lt", before)})})
		if err != nil {
			return total, mapErr(err)
		}
		total += int(res.DeletedCount)
	}
	return total, nil
}

func (s *Store) CountUnsentWebhooks(ctx context.Context, before time.Time) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, maintenanceTimeout)
	defer cancel()
	expired := eq("expires_at", bson.D{eq("$lt", before)})
	events, err := s.webhookOutbox.CountDocuments(ctx, bson.D{expired})
	if err != nil {
		return 0, mapErr(err)
	}
	deliveries, err := s.webhookDeliveries.CountDocuments(ctx, bson.D{expired, eq("state", domain.DeliveryPending)})
	return int(events + deliveries), mapErr(err)
}
