-- OPAQUE password sign-in. It matches migration 0007 on PostgreSQL and SQLite,
-- where the tables are explained. Like every MySQL migration, it must be safe
-- to run again.

CREATE TABLE IF NOT EXISTS opaque_records (
    user_id VARCHAR(255) PRIMARY KEY,
    tenant_id VARCHAR(255) NOT NULL,
    id VARCHAR(255) NOT NULL,
    suite INT NOT NULL,
    record MEDIUMTEXT NOT NULL,
    created_at BIGINT NOT NULL,
    FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS opaque_logins (
    id VARCHAR(255) PRIMARY KEY,
    tenant_id VARCHAR(255) NOT NULL,
    user_id VARCHAR(255) NOT NULL,
    application_id VARCHAR(255) NOT NULL,
    record_id VARCHAR(255) NOT NULL,
    state MEDIUMTEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    used_at BIGINT,
    INDEX idx_opaque_logins_expires (expires_at),
    FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
