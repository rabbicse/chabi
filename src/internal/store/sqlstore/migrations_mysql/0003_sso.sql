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
