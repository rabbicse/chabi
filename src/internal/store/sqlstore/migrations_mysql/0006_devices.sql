-- Known devices. It matches migration 0009 on PostgreSQL and SQLite, where the
-- columns are explained. Like every MySQL migration, it must be safe to run
-- again: each ALTER TABLE makes one change, and Chabi ignores the error for a
-- column or index that already exists.

ALTER TABLE applications ADD COLUMN track_devices BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE tenants ADD COLUMN mfa_remember_days INT NOT NULL DEFAULT 0;

ALTER TABLE sessions ADD COLUMN device_id VARCHAR(255) NOT NULL DEFAULT '';

CREATE INDEX idx_sessions_device ON sessions (device_id);

CREATE TABLE IF NOT EXISTS devices (
    id VARCHAR(255) PRIMARY KEY,
    tenant_id VARCHAR(255) NOT NULL,
    user_id VARCHAR(255) NOT NULL,
    name MEDIUMTEXT NOT NULL,
    token_hash VARCHAR(255) NOT NULL UNIQUE,
    created_at BIGINT NOT NULL,
    last_seen_at BIGINT NOT NULL,
    last_ip MEDIUMTEXT NOT NULL,
    user_agent MEDIUMTEXT NOT NULL,
    trusted_until BIGINT,
    trust_stamp VARCHAR(255) NOT NULL,
    INDEX idx_devices_user (tenant_id, user_id),
    FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
