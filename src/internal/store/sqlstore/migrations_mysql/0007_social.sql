-- Social login. It matches migration 0010 on PostgreSQL and SQLite, where the
-- tables are explained. Like every MySQL migration, it must be safe to run
-- again, so each table is created only if it is missing.

CREATE TABLE IF NOT EXISTS identity_providers (
    tenant_id VARCHAR(255) NOT NULL,
    provider VARCHAR(32) NOT NULL,
    client_id MEDIUMTEXT NOT NULL,
    client_secret MEDIUMTEXT NOT NULL,
    allowed_domains MEDIUMTEXT NOT NULL,
    enabled BOOLEAN NOT NULL,
    allow_sign_up BOOLEAN NOT NULL,
    created_at BIGINT NOT NULL,
    updated_at BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, provider),
    FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS external_identities (
    id VARCHAR(255) PRIMARY KEY,
    tenant_id VARCHAR(255) NOT NULL,
    user_id VARCHAR(255) NOT NULL,
    provider VARCHAR(32) NOT NULL,
    subject VARCHAR(255) NOT NULL,
    email MEDIUMTEXT NOT NULL,
    created_at BIGINT NOT NULL,
    last_used_at BIGINT,
    UNIQUE KEY idx_external_identities_subject (tenant_id, provider, subject),
    UNIQUE KEY idx_external_identities_user (tenant_id, user_id, provider),
    FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS external_logins (
    id VARCHAR(255) PRIMARY KEY,
    tenant_id VARCHAR(255) NOT NULL,
    application_id VARCHAR(255) NOT NULL,
    provider VARCHAR(32) NOT NULL,
    redirect_uri MEDIUMTEXT NOT NULL,
    verifier MEDIUMTEXT NOT NULL,
    nonce MEDIUMTEXT NOT NULL,
    link_user_id VARCHAR(255) NOT NULL,
    authorize_request MEDIUMTEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    used_at BIGINT,
    INDEX idx_external_logins_expires (expires_at),
    FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
