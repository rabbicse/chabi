-- Idempotency keys for admin creates. The table is new, so servers on the
-- previous version do not notice it.

-- id is a SHA-256 hash of the caller, tenant, operation and key: the raw key
-- is not stored. fingerprint is a hash of the request without any password.
-- state is 'pending' while a request holds the key (token says which one,
-- until lease_until) and 'done' once resource_id was created. There are
-- deliberately no foreign keys: a record only expires.
CREATE TABLE idempotency_keys (
    id          TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    state       TEXT NOT NULL,
    token       TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    lease_until BIGINT NOT NULL,
    created_at  BIGINT NOT NULL,
    expires_at  BIGINT NOT NULL
);
CREATE INDEX idx_idempotency_keys_expires ON idempotency_keys (expires_at);
