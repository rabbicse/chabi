-- Multi-factor authentication. It matches migration 0005 on PostgreSQL and
-- SQLite. Like every MySQL migration, it must be safe to run again.

CREATE TABLE IF NOT EXISTS user_mfa (
    user_id VARCHAR(255) PRIMARY KEY,
    tenant_id VARCHAR(255) NOT NULL,
    id VARCHAR(255) NOT NULL,
    version BIGINT NOT NULL,
    totp_secret MEDIUMTEXT NOT NULL,
    last_step BIGINT NOT NULL,
    recovery_hashes MEDIUMTEXT NOT NULL,
    failures BIGINT NOT NULL,
    locked_until BIGINT,
    created_at BIGINT NOT NULL,
    confirmed_at BIGINT,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
