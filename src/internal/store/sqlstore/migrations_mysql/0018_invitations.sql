-- Invitations. It matches migration 0021 on PostgreSQL and SQLite, where the
-- table is explained. Like every MySQL migration, it must be safe to run again,
-- so the one statement creates the table with its indexes and foreign key, only
-- if the table does not exist.
CREATE TABLE IF NOT EXISTS invitations (
    id              VARCHAR(255) PRIMARY KEY,
    tenant_id       VARCHAR(255) NOT NULL,
    email           VARCHAR(255) NOT NULL,
    name            VARCHAR(255) NOT NULL DEFAULT '',
    token_hash      VARCHAR(255) NOT NULL UNIQUE,
    open_key        VARCHAR(255) NOT NULL,
    role_ids        MEDIUMTEXT NOT NULL,
    group_ids       MEDIUMTEXT NOT NULL,
    fields          MEDIUMTEXT NOT NULL,
    status          VARCHAR(16) NOT NULL,
    invited_by_type VARCHAR(255) NOT NULL,
    invited_by      VARCHAR(255) NOT NULL,
    mailed          BOOLEAN NOT NULL DEFAULT FALSE,
    user_id         VARCHAR(255) NOT NULL DEFAULT '',
    expires_at      BIGINT NOT NULL,
    created_at      BIGINT NOT NULL,
    updated_at      BIGINT NOT NULL,
    closed_at       BIGINT,
    delete_at       BIGINT NOT NULL,
    UNIQUE (tenant_id, open_key),
    INDEX idx_invitations_list (tenant_id, created_at, id),
    INDEX idx_invitations_delete (delete_at),
    INDEX idx_invitations_expiry (status, expires_at),
    FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
