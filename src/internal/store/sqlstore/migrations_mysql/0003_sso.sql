-- Single sign-on. It matches migration 0006 on PostgreSQL and SQLite, where the
-- columns are explained. Like every MySQL migration, it must be safe to run
-- again. MySQL has no ADD COLUMN IF NOT EXISTS, so Chabi ignores the error for
-- a column or index that already exists. Each ALTER TABLE must therefore make
-- only one change: a second one would be skipped along with the first.

ALTER TABLE tenants ADD COLUMN sso_application_id VARCHAR(255) NOT NULL DEFAULT '';

ALTER TABLE applications ADD COLUMN sso_enabled BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE sessions ADD COLUMN sso_session_id VARCHAR(255) NOT NULL DEFAULT '';

ALTER TABLE sessions ADD COLUMN auth_time BIGINT;

CREATE INDEX idx_sessions_sso ON sessions (sso_session_id);

CREATE TABLE IF NOT EXISTS sso_sessions (
    id VARCHAR(255) PRIMARY KEY,
    tenant_id VARCHAR(255) NOT NULL,
    user_id VARCHAR(255) NOT NULL,
    application_id VARCHAR(255) NOT NULL,
    token_hash VARCHAR(255) NOT NULL UNIQUE,
    security_stamp VARCHAR(255) NOT NULL,
    auth_time BIGINT NOT NULL,
    created_at BIGINT NOT NULL,
    last_used_at BIGINT NOT NULL,
    expires_at BIGINT NOT NULL,
    ended_at BIGINT,
    INDEX idx_sso_sessions_user (tenant_id, user_id),
    INDEX idx_sso_sessions_application (application_id),
    INDEX idx_sso_sessions_expires (expires_at),
    FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (application_id) REFERENCES applications (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
