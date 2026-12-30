-- The oldest due deliveries of one endpoint. It matches migration 0023 on
-- PostgreSQL and SQLite, where the index is explained. Running it again is safe:
-- an index that exists (error 1061) is skipped.
ALTER TABLE webhook_deliveries ADD INDEX idx_webhook_deliveries_endpoint_due (endpoint_id, state, next_attempt_at, id);
