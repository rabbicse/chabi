-- Idempotency keys. It matches migration 0011 on PostgreSQL and SQLite, where
-- the table is explained. Like every MySQL migration, it must be safe to run
-- again, so the table is created only if it is missing.

CREATE TABLE IF NOT EXISTS idempotency_keys (
    id VARCHAR(64) PRIMARY KEY,
    fingerprint VARCHAR(64) NOT NULL,
    state VARCHAR(16) NOT NULL,
    token VARCHAR(64) NOT NULL,
    resource_id VARCHAR(64) NOT NULL,
    lease_until BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    INDEX idx_idempotency_keys_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
