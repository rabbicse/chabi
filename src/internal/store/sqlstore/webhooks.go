package sqlstore

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/rabbicse/chabi/src/internal/domain"
	"github.com/rabbicse/chabi/src/internal/store"
)

var _ store.Webhooks = (*Store)(nil)

// A server-wide endpoint or delivery has the tenant ID "" in the domain and
// NULL in the database, so that the foreign key to tenants applies to the
// others only.

func nullTenant(tenantID string) sql.NullString {
	return sql.NullString{String: tenantID, Valid: tenantID != ""}
}

// webhookTenant is the condition that matches exactly the tenant's records, or
// with "" exactly the server-wide ones.
func webhookTenant(tenantID string) (string, []any) {
	if tenantID == "" {
		return "tenant_id IS NULL", nil
	}
	return "tenant_id = ?", []any{tenantID}
}

// notTenants is the condition that leaves out the records of these tenants, and
// with "" among them the server-wide ones; it is "" for none. NULL needs its own
// test: neither "NULL NOT IN ('a')" nor "x NOT IN (NULL)" is ever true.
func notTenants(tenantIDs []string) (string, []any) {
	if len(tenantIDs) == 0 {
		return "", nil
	}
	var named []any
	serverWide := false
	for _, id := range tenantIDs {
		if id == "" {
			serverWide = true
		} else {
			named = append(named, id)
		}
	}
	if len(named) == 0 {
		return "tenant_id IS NOT NULL", nil
	}
	in := "tenant_id NOT IN (?" + strings.Repeat(",?", len(named)-1) + ")"
	if serverWide {
		return in, named // not true for NULL
	}
	return "(tenant_id IS NULL OR " + in + ")", named
}

// endpointKey selects one endpoint of exactly that tenant.
func endpointKey(tenantID, id string) (string, []any) {
	tenant, args := webhookTenant(tenantID)
	return "id = ? AND " + tenant, append([]any{id}, args...)
}

// deliveryKey selects one delivery of exactly that tenant and endpoint.
func deliveryKey(tenantID, endpointID, id string) (string, []any) {
	tenant, args := webhookTenant(tenantID)
	return "id = ? AND endpoint_id = ? AND " + tenant, append([]any{id, endpointID}, args...)
}

// ---- endpoints ----

const webhookEndpointCols = "id, tenant_id, url, description, event_types, secret, previous_secret, previous_secret_until, " +
	"status, disabled_reason, consecutive_failures, failing_since, last_success_at, last_failure_at, created_at, updated_at"

func scanWebhookEndpoint(r scanner) (*domain.WebhookEndpoint, error) {
	var e domain.WebhookEndpoint
	var tenant sql.NullString
	var types string
	var until, failing, success, failure sql.NullInt64
	var c, u int64
	if err := r.Scan(&e.ID, &tenant, &e.URL, &e.Description, &types, &e.Secret, &e.PreviousSecret, &until,
		&e.Status, &e.DisabledReason, &e.ConsecutiveFailures, &failing, &success, &failure, &c, &u); err != nil {
		return nil, mapErr(err)
	}
	e.TenantID, e.EventTypes = tenant.String, listFromJSON(types)
	e.PreviousSecretUntil, e.FailingSince = fromNullMs(until), fromNullMs(failing)
	e.LastSuccessAt, e.LastFailureAt = fromNullMs(success), fromNullMs(failure)
	e.CreatedAt, e.UpdatedAt = fromMs(c), fromMs(u)
	return &e, nil
}

func (s *Store) CreateWebhookEndpoint(ctx context.Context, e *domain.WebhookEndpoint) error {
	_, err := s.exec(ctx, "INSERT INTO webhook_endpoints ("+webhookEndpointCols+") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
		e.ID, nullTenant(e.TenantID), e.URL, e.Description, toJSON(e.EventTypes), e.Secret, e.PreviousSecret,
		nullMs(e.PreviousSecretUntil), e.Status, e.DisabledReason, e.ConsecutiveFailures, nullMs(e.FailingSince),
		nullMs(e.LastSuccessAt), nullMs(e.LastFailureAt), ms(e.CreatedAt), ms(e.UpdatedAt))
	return err
}

func (s *Store) GetWebhookEndpoint(ctx context.Context, tenantID, id string) (*domain.WebhookEndpoint, error) {
	where, args := endpointKey(tenantID, id)
	return scanWebhookEndpoint(s.db.QueryRowContext(ctx,
		s.q("SELECT "+webhookEndpointCols+" FROM webhook_endpoints WHERE "+where), args...))
}

func (s *Store) ListWebhookEndpoints(ctx context.Context, tenantID string, p store.Page) ([]*domain.WebhookEndpoint, int, error) {
	where, args := webhookTenant(tenantID)
	return list(ctx, s, webhookEndpointCols, "webhook_endpoints", where, args, p, scanWebhookEndpoint)
}

func (s *Store) ListActiveWebhookEndpoints(ctx context.Context, tenantID string) ([]*domain.WebhookEndpoint, error) {
	// No tenant has the ID "", so "" selects the server-wide ones only.
	rows, err := s.db.QueryContext(ctx, s.q("SELECT "+webhookEndpointCols+
		" FROM webhook_endpoints WHERE status = ? AND (tenant_id = ? OR tenant_id IS NULL)"), domain.WebhookActive, tenantID)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	out := []*domain.WebhookEndpoint{}
	for rows.Next() {
		e, err := scanWebhookEndpoint(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, mapErr(rows.Err())
}

func (s *Store) UpdateWebhookEndpoint(ctx context.Context, e *domain.WebhookEndpoint, expect time.Time) error {
	where, keyArgs := endpointKey(e.TenantID, e.ID)
	args := []any{e.URL, e.Description, toJSON(e.EventTypes), e.Secret, e.PreviousSecret, nullMs(e.PreviousSecretUntil),
		e.Status, e.DisabledReason, ms(e.UpdatedAt)}
	return s.execCAS(ctx, expect, "UPDATE webhook_endpoints SET url = ?, description = ?, event_types = ?, secret = ?, "+
		"previous_secret = ?, previous_secret_until = ?, status = ?, disabled_reason = ?, updated_at = ? WHERE "+where,
		append(args, keyArgs...), "webhook_endpoints", where, keyArgs...)
}

func (s *Store) ClearWebhookFailures(ctx context.Context, tenantID, id string) error {
	where, args := endpointKey(tenantID, id)
	return s.execOne(ctx, "UPDATE webhook_endpoints SET consecutive_failures = 0, failing_since = NULL WHERE "+where, args...)
}

// RecordWebhookResult counts a failure and then disables with a second,
// conditional update. Only the caller whose update changes the status from
// active sees disabled true.
func (s *Store) RecordWebhookResult(ctx context.Context, tenantID, id string, r store.WebhookResult) (bool, error) {
	where, key := endpointKey(tenantID, id)
	at := ms(r.At)
	if r.Success {
		return false, s.execOne(ctx, "UPDATE webhook_endpoints SET consecutive_failures = 0, failing_since = NULL, "+
			"last_success_at = ? WHERE "+where, append([]any{at}, key...)...)
	}
	if err := s.execOne(ctx, "UPDATE webhook_endpoints SET consecutive_failures = consecutive_failures + 1, "+
		"failing_since = COALESCE(failing_since, ?), last_failure_at = ? WHERE "+where,
		append([]any{at, at}, key...)...); err != nil {
		return false, err
	}
	if r.DisableIfFailingSince.IsZero() {
		return false, nil
	}
	args := append([]any{domain.WebhookDisabled, domain.WebhookReasonFailures, at, at}, key...)
	n, err := s.exec(ctx, "UPDATE webhook_endpoints SET status = ?, disabled_reason = ?, "+
		"updated_at = CASE WHEN updated_at + 1 > ? THEN updated_at + 1 ELSE ? END WHERE "+where+
		" AND status = ? AND failing_since <= ? AND consecutive_failures >= ?",
		append(args, domain.WebhookActive, ms(r.DisableIfFailingSince), r.MinFailures)...)
	return n > 0, err
}

func (s *Store) DeleteWebhookEndpoint(ctx context.Context, tenantID, id string) error {
	// The foreign key deletes the deliveries.
	where, args := endpointKey(tenantID, id)
	return s.execOne(ctx, "DELETE FROM webhook_endpoints WHERE "+where, args...)
}

// ---- transactions ----

// inTx runs fn in one transaction, again if the database chose it as a deadlock
// victim. fn must return driver errors unchanged.
func (s *Store) inTx(ctx context.Context, fn func(*sql.Tx) error) error {
	return mapErr(retryDeadlock(ctx, func() error {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if err := fn(tx); err != nil {
			return err
		}
		return tx.Commit()
	}))
}

// ---- outbox ----

const webhookEventCols = "id, tenant_id, type, payload, lease_token, lease_until, created_at, expires_at"

func scanWebhookEvent(r scanner) (*domain.WebhookEvent, error) {
	var o domain.WebhookEvent
	var lease, c, x int64
	if err := r.Scan(&o.ID, &o.TenantID, &o.Type, &o.Payload, &o.LeaseToken, &lease, &c, &x); err != nil {
		return nil, mapErr(err)
	}
	o.LeaseUntil, o.CreatedAt, o.ExpiresAt = fromMs(lease), fromMs(c), fromMs(x)
	return &o, nil
}

func (s *Store) AppendAuditEventWithOutbox(ctx context.Context, e *domain.AuditEvent, o *domain.WebhookEvent) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, s.q("INSERT INTO audit_events ("+auditCols+") VALUES (?,?,?,?,?,?,?,?,?,?,?)"),
			e.ID, e.TenantID, e.Type, e.ActorType, e.ActorID, e.TargetID, e.IP, e.UserAgent, e.RequestID,
			toJSON(e.Metadata), ms(e.CreatedAt)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, s.q("INSERT INTO webhook_outbox ("+webhookEventCols+") VALUES (?,?,?,?,?,?,?,?)"),
			o.ID, o.TenantID, o.Type, o.Payload, o.LeaseToken, ms(o.LeaseUntil), ms(o.CreatedAt), ms(o.ExpiresAt))
		return err
	})
}

// claim takes each candidate with one update that checks again that it is due,
// so that of several workers only one gets a row. It reads back only the rows it
// took. An error after rows were taken ends the claim without being returned:
// the caller gets those rows, which would otherwise wait for their lease to run
// out.
func claim[T any](ctx context.Context, s *Store, table, cols string, candidates []string, due string, dueArgs []any,
	leaseUntil time.Time, token string, scan func(scanner) (T, error)) ([]T, error) {
	out := []T{}
	for _, id := range candidates {
		args := append([]any{token, ms(leaseUntil), id}, dueArgs...)
		n, err := s.exec(ctx, "UPDATE "+table+" SET lease_token = ?, lease_until = ? WHERE id = ? AND "+due, args...)
		var v T
		if err == nil {
			if n == 0 {
				continue
			}
			v, err = scan(s.db.QueryRowContext(ctx, s.q("SELECT "+cols+" FROM "+table+" WHERE id = ? AND lease_token = ?"), id, token))
			if errors.Is(err, domain.ErrNotFound) {
				continue // deleted since
			}
		}
		if err != nil {
			if len(out) > 0 {
				return out, nil
			}
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// ids returns the first column of every row, and closes the rows before it
// returns.
func (s *Store) ids(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, s.q(query), args...)
	if err != nil {
		return nil, mapErr(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, mapErr(rows.Err())
}

func (s *Store) ClaimWebhookEvents(ctx context.Context, now, leaseUntil time.Time, token string, limit int) ([]*domain.WebhookEvent, error) {
	if limit <= 0 {
		return []*domain.WebhookEvent{}, nil
	}
	const due = "lease_until < ?"
	candidates, err := s.ids(ctx, "SELECT id FROM webhook_outbox WHERE "+due+" ORDER BY created_at, id LIMIT ?", ms(now), limit)
	if err != nil {
		return nil, err
	}
	return claim(ctx, s, "webhook_outbox", webhookEventCols, candidates, due, []any{ms(now)}, leaseUntil, token, scanWebhookEvent)
}

// FanOutWebhookEvent deletes the outbox row first: that checks the token and
// locks the row until the deliveries are in.
func (s *Store) FanOutWebhookEvent(ctx context.Context, eventID, token string, deliveries []*domain.WebhookDelivery) error {
	if token == "" {
		return store.ErrStale // an unclaimed row holds ""
	}
	return s.inTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, s.q("DELETE FROM webhook_outbox WHERE id = ? AND lease_token = ?"), eventID, token)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			return store.ErrStale
		}
		// Every fan-out locks endpoints in one order. The copy leaves the
		// caller's slice as it is.
		sorted := slices.Clone(deliveries)
		slices.SortStableFunc(sorted, func(a, b *domain.WebhookDelivery) int { return cmp.Compare(a.EndpointID, b.EndpointID) })
		for _, d := range sorted {
			found, err := s.lockEndpoint(ctx, tx, d.TenantID, d.EndpointID)
			if err != nil {
				return err
			}
			if !found {
				continue
			}
			// As in ReserveIdempotencyKey: MySQL has no ON CONFLICT, and a
			// duplicate key there undoes only this statement.
			query := insertWebhookDelivery
			if !s.mysql {
				query += " ON CONFLICT (id) DO NOTHING"
			}
			_, err = tx.ExecContext(ctx, s.q(query), webhookDeliveryArgs(d)...)
			if err != nil && !(s.mysql && mysqlErrorNumber(err.Error()) == "1062") {
				return err
			}
		}
		return nil
	})
}

// lockEndpoint reports whether the endpoint exists in that tenant and, if so,
// keeps it from being deleted until tx ends. Without the lock, a delete
// between this check and the insert would fail the foreign key and undo the
// whole transaction. SQLite has one writer at a time and needs no lock.
func (s *Store) lockEndpoint(ctx context.Context, tx *sql.Tx, tenantID, id string) (bool, error) {
	where, args := endpointKey(tenantID, id)
	query := "SELECT 1 FROM webhook_endpoints WHERE " + where
	switch {
	case s.postgres:
		query += " FOR KEY SHARE" // does not block updates of the endpoint
	case s.mysql:
		query += " FOR SHARE"
	}
	var one int
	err := tx.QueryRowContext(ctx, s.q(query), args...).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// ---- deliveries ----

const webhookDeliveryCols = "id, endpoint_id, tenant_id, event_id, event_type, payload, state, attempts, next_attempt_at, " +
	"lease_token, lease_until, last_status, last_error, created_at, finished_at, expires_at"

const insertWebhookDelivery = "INSERT INTO webhook_deliveries (" + webhookDeliveryCols + ") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"

func webhookDeliveryArgs(d *domain.WebhookDelivery) []any {
	return []any{d.ID, d.EndpointID, nullTenant(d.TenantID), d.EventID, d.EventType, d.Payload, d.State, d.Attempts,
		ms(d.NextAttemptAt), d.LeaseToken, ms(d.LeaseUntil), d.LastStatus, d.LastError, ms(d.CreatedAt),
		nullMs(d.FinishedAt), ms(d.ExpiresAt)}
}

func scanWebhookDelivery(r scanner) (*domain.WebhookDelivery, error) {
	var d domain.WebhookDelivery
	var tenant sql.NullString
	var next, lease, c, x int64
	var finished sql.NullInt64
	if err := r.Scan(&d.ID, &d.EndpointID, &tenant, &d.EventID, &d.EventType, &d.Payload, &d.State, &d.Attempts, &next,
		&d.LeaseToken, &lease, &d.LastStatus, &d.LastError, &c, &finished, &x); err != nil {
		return nil, mapErr(err)
	}
	d.TenantID, d.FinishedAt = tenant.String, fromNullMs(finished)
	d.NextAttemptAt, d.LeaseUntil, d.CreatedAt, d.ExpiresAt = fromMs(next), fromMs(lease), fromMs(c), fromMs(x)
	return &d, nil
}

func (s *Store) CreateWebhookDelivery(ctx context.Context, d *domain.WebhookDelivery) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		found, err := s.lockEndpoint(ctx, tx, d.TenantID, d.EndpointID)
		if err != nil {
			return err
		}
		if !found {
			return domain.ErrNotFound
		}
		_, err = tx.ExecContext(ctx, s.q(insertWebhookDelivery), webhookDeliveryArgs(d)...)
		return err
	})
}

func (s *Store) GetWebhookDelivery(ctx context.Context, tenantID, endpointID, id string) (*domain.WebhookDelivery, error) {
	where, args := deliveryKey(tenantID, endpointID, id)
	return scanWebhookDelivery(s.db.QueryRowContext(ctx,
		s.q("SELECT "+webhookDeliveryCols+" FROM webhook_deliveries WHERE "+where), args...))
}

func (s *Store) ListWebhookDeliveries(ctx context.Context, tenantID, endpointID string, f store.WebhookDeliveryFilter, p store.Page) ([]*domain.WebhookDelivery, int, error) {
	tenant, args := webhookTenant(tenantID)
	where, args := "endpoint_id = ? AND "+tenant, append([]any{endpointID}, args...)
	if f.State != "" {
		where += " AND state = ?"
		args = append(args, f.State)
	}
	return list(ctx, s, webhookDeliveryCols, "webhook_deliveries", where, args, p, scanWebhookDelivery)
}

// deliveryDue takes the arguments of deliveryDueArgs.
const deliveryDue = "state = ? AND next_attempt_at <= ? AND lease_until < ?"

func deliveryDueArgs(now time.Time) []any {
	return []any{domain.DeliveryPending, ms(now), ms(now)}
}

func (s *Store) ClaimWebhookDeliveries(ctx context.Context, now, leaseUntil time.Time, token string, limit int, skipTenants []string) ([]*domain.WebhookDelivery, error) {
	if limit <= 0 {
		return []*domain.WebhookDelivery{}, nil
	}
	candidates, err := s.dueDeliveries(ctx, now, limit, skipTenants)
	if err != nil {
		return nil, err
	}
	return claim(ctx, s, "webhook_deliveries", webhookDeliveryCols, candidates, deliveryDue, deliveryDueArgs(now),
		leaseUntil, token, scanWebhookDelivery)
}

// dueDelivery is a candidate for a claim.
type dueDelivery struct {
	id     string
	tenant sql.NullString
	due    int64
}

// These queries read pending deliveries in the order of an index and stop after
// a number of them, or after the first. None has a condition on the due time:
// MySQL can check it on each entry instead of ending the scan there, and would
// then walk through everything that waits for later. In this order, the first
// that is not yet due ends the ones that are, so the time is compared
// afterwards. Only the few deliveries that are being sent are passed over.
const pendingFree = "state = ? AND lease_until < ?"

// deliveriesBy names the table for a read that needs the order of an index. MySQL
// is told to use it: it could otherwise take another index and sort all that it
// finds. (Its INDEX hint came after the oldest version that Chabi supports.)
func (s *Store) deliveriesBy(index string) string {
	if s.mysql {
		return "webhook_deliveries d FORCE INDEX (" + index + ")"
	}
	return "webhook_deliveries d"
}

// firstDue runs a query for the first limit pending deliveries in order and
// returns those that are due. more reports whether there can be others.
func (s *Store) firstDue(ctx context.Context, now time.Time, limit int, index, where string, args ...any) (due []dueDelivery, more bool, err error) {
	rows, err := s.db.QueryContext(ctx, s.q("SELECT d.id, d.tenant_id, d.next_attempt_at FROM "+s.deliveriesBy(index)+
		" WHERE "+where+pendingFree+" ORDER BY d.next_attempt_at, d.id LIMIT ?"),
		append(args, domain.DeliveryPending, ms(now), limit)...)
	if err != nil {
		return nil, false, mapErr(err)
	}
	defer rows.Close()
	for rows.Next() {
		var d dueDelivery
		if err := rows.Scan(&d.id, &d.tenant, &d.due); err != nil {
			return nil, false, err
		}
		if d.due <= ms(now) {
			due = append(due, d)
		}
	}
	return due, len(due) == limit, mapErr(rows.Err())
}

// dueDeliveries returns the IDs of the oldest due deliveries, without those of
// the tenants in skip. A condition on the tenant would make the database walk
// past everything that is due for them. So this looks at the first few of all
// that is due, and asks for each endpoint only if those are not enough.
func (s *Store) dueDeliveries(ctx context.Context, now time.Time, limit int, skip []string) ([]string, error) {
	windows := []int{limit}
	if len(skip) > 0 {
		windows = store.WebhookClaimWindows(limit)
	}
	var oldest []dueDelivery
	for _, window := range windows {
		var more bool
		var err error
		if oldest, more, err = s.firstDue(ctx, now, window, "idx_webhook_deliveries_due", ""); err != nil {
			return nil, err
		}
		oldest = slices.DeleteFunc(oldest, func(d dueDelivery) bool { return slices.Contains(skip, d.tenant.String) })
		if !more || len(oldest) >= limit {
			return firstIDs(oldest, limit), nil
		}
	}
	oldest, err := s.dueByEndpoint(ctx, now, limit, skip)
	return firstIDs(oldest, limit), err
}

func firstIDs(list []dueDelivery, limit int) []string {
	ids := []string{}
	for _, d := range list[:min(limit, len(list))] {
		ids = append(ids, d.id)
	}
	return ids
}

// dueByEndpoint returns the oldest due deliveries of the endpoints whose tenant
// is not in skip, at most limit of each endpoint, oldest first. It reads the
// first pending delivery of every such endpoint, and then more of the limit
// endpoints whose first is the oldest: the ones to claim can only be there.
//
// The subqueries order by every column of the index. MySQL does not treat e.id as
// a constant for the order: with the due time and the ID alone, it reads and sorts
// all that is pending for the endpoint.
func (s *Store) dueByEndpoint(ctx context.Context, now time.Time, limit int, skip []string) ([]dueDelivery, error) {
	const index = "idx_webhook_deliveries_endpoint_due"
	first := func(col string) string {
		return "(SELECT d." + col + " FROM " + s.deliveriesBy(index) + " WHERE d.endpoint_id = e.id AND " + pendingFree +
			" ORDER BY d.endpoint_id, d.state, d.next_attempt_at, d.id LIMIT 1)"
	}
	args := []any{domain.DeliveryPending, ms(now), domain.DeliveryPending, ms(now)}
	query := "SELECT id FROM (SELECT e.id AS id, " + first("next_attempt_at") + " AS first_due, " + first("id") +
		" AS first_id FROM webhook_endpoints e"
	if others, othersArgs := notTenants(skip); others != "" {
		query += " WHERE " + others
		args = append(args, othersArgs...)
	}
	endpoints, err := s.ids(ctx, query+") f WHERE first_due <= ? ORDER BY first_due, first_id LIMIT ?", append(args, ms(now), limit)...)
	if err != nil {
		return nil, err
	}
	var out []dueDelivery
	for _, id := range endpoints {
		some, _, err := s.firstDue(ctx, now, limit, index, "d.endpoint_id = ? AND ", id)
		if err != nil {
			return nil, err
		}
		out = append(out, some...)
	}
	slices.SortFunc(out, func(a, b dueDelivery) int { return cmp.Or(cmp.Compare(a.due, b.due), cmp.Compare(a.id, b.id)) })
	return out, nil
}

func (s *Store) FinishWebhookAttempt(ctx context.Context, d *domain.WebhookDelivery, token string) error {
	if token == "" {
		return store.ErrStale // an unclaimed row holds ""
	}
	n, err := s.exec(ctx, "UPDATE webhook_deliveries SET state = ?, attempts = ?, next_attempt_at = ?, last_status = ?, "+
		"last_error = ?, finished_at = ?, expires_at = ?, lease_token = '', lease_until = ? "+
		"WHERE id = ? AND state = ? AND lease_token = ?",
		d.State, d.Attempts, ms(d.NextAttemptAt), d.LastStatus, d.LastError, nullMs(d.FinishedAt), ms(d.ExpiresAt),
		ms(time.Time{}), d.ID, domain.DeliveryPending, token)
	if err != nil {
		return err
	}
	if n == 0 {
		return store.ErrStale
	}
	return nil
}

func (s *Store) RequeueWebhookDelivery(ctx context.Context, tenantID, endpointID, id string, at, expires time.Time) error {
	where, key := deliveryKey(tenantID, endpointID, id)
	args := append([]any{domain.DeliveryPending, ms(at), ms(expires), ms(time.Time{})}, key...)
	n, err := s.exec(ctx, "UPDATE webhook_deliveries SET state = ?, attempts = 0, next_attempt_at = ?, finished_at = NULL, "+
		"expires_at = ?, lease_token = '', lease_until = ? WHERE "+where+" AND state <> ?",
		append(args, domain.DeliveryPending)...)
	if err != nil || n > 0 {
		return err
	}
	var one int
	if err := s.db.QueryRowContext(ctx, s.q("SELECT 1 FROM webhook_deliveries WHERE "+where), key...).Scan(&one); err != nil {
		return mapErr(err)
	}
	return domain.ErrConflict
}

func (s *Store) CountUnsentWebhooks(ctx context.Context, before time.Time) (int, error) {
	var events, deliveries int
	err := s.db.QueryRowContext(ctx, s.q("SELECT COUNT(*) FROM webhook_outbox WHERE expires_at < ?"), ms(before)).Scan(&events)
	if err != nil {
		return 0, mapErr(err)
	}
	err = s.db.QueryRowContext(ctx, s.q("SELECT COUNT(*) FROM webhook_deliveries WHERE expires_at < ? AND state = ?"),
		ms(before), domain.DeliveryPending).Scan(&deliveries)
	return events + deliveries, mapErr(err)
}
