-- Webhooks. It matches migration 0017 on PostgreSQL and SQLite, where the
-- tables are explained. Like every MySQL migration, it must be safe to run
-- again, so each table is created only if it is missing.

CREATE TABLE IF NOT EXISTS webhook_endpoints (
    id VARCHAR(64) PRIMARY KEY,
    tenant_id VARCHAR(255),
    url TEXT NOT NULL,
    description TEXT NOT NULL,
    event_types TEXT NOT NULL,
    secret TEXT NOT NULL,
    previous_secret TEXT NOT NULL,
    previous_secret_until BIGINT,
    status VARCHAR(16) NOT NULL,
    disabled_reason VARCHAR(16) NOT NULL,
    consecutive_failures INTEGER NOT NULL,
    failing_since BIGINT,
    last_success_at BIGINT,
    last_failure_at BIGINT,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    INDEX idx_webhook_endpoints_tenant (tenant_id, created_at),
    CONSTRAINT fk_webhook_endpoints_tenant FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS webhook_outbox (
    id VARCHAR(255) PRIMARY KEY,
    tenant_id VARCHAR(255) NOT NULL,
    type VARCHAR(255) NOT NULL,
    payload MEDIUMTEXT NOT NULL,
    lease_token VARCHAR(64) NOT NULL,
    lease_until BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    INDEX idx_webhook_outbox_created (created_at),
    INDEX idx_webhook_outbox_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS webhook_deliveries (
    id VARCHAR(64) PRIMARY KEY,
    endpoint_id VARCHAR(64) NOT NULL,
    tenant_id VARCHAR(255),
    event_id VARCHAR(255) NOT NULL,
    event_type VARCHAR(255) NOT NULL,
    payload MEDIUMTEXT NOT NULL,
    state VARCHAR(16) NOT NULL,
    attempts INTEGER NOT NULL,
    next_attempt_at BIGINT NOT NULL,
    lease_token VARCHAR(64) NOT NULL,
    lease_until BIGINT NOT NULL,
    last_status INTEGER NOT NULL,
    last_error VARCHAR(255) NOT NULL,
    created_at BIGINT NOT NULL,
    finished_at BIGINT,
    expires_at BIGINT NOT NULL,
    INDEX idx_webhook_deliveries_due (state, next_attempt_at),
    INDEX idx_webhook_deliveries_endpoint (endpoint_id, created_at),
    INDEX idx_webhook_deliveries_expires (expires_at),
    CONSTRAINT fk_webhook_deliveries_endpoint FOREIGN KEY (endpoint_id) REFERENCES webhook_endpoints (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
