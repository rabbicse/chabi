-- The oldest due deliveries of one endpoint. A claim that leaves out the tenants
-- with enough sends in flight uses it, so that it need not read their backlog.
CREATE INDEX idx_webhook_deliveries_endpoint_due ON webhook_deliveries (endpoint_id, state, next_attempt_at, id);
