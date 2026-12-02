-- Single sign-on. Servers on the previous version do not know these columns,
-- so each one needs a default or must allow null.

-- The application that holds the tenant's shared sign-ins. It is not a foreign
-- key, because applications already refer to tenants. IDs are never reused.
ALTER TABLE tenants ADD COLUMN sso_application_id TEXT NOT NULL DEFAULT '';

ALTER TABLE applications ADD COLUMN sso_enabled BOOLEAN NOT NULL DEFAULT FALSE;

-- The shared sign-in that opened the session. It is deliberately not a foreign
-- key: if the shared sign-in is missing, the session counts as ended.
ALTER TABLE sessions ADD COLUMN sso_session_id TEXT NOT NULL DEFAULT '';

-- Null means the creation time.
ALTER TABLE sessions ADD COLUMN auth_time BIGINT;

CREATE INDEX idx_sessions_sso ON sessions (sso_session_id);

-- Shared sign-ins. Only the SHA-256 hash of each token is stored.
CREATE TABLE sso_sessions (
    id             TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id        TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    token_hash     TEXT NOT NULL UNIQUE,
    security_stamp TEXT NOT NULL,
    auth_time      BIGINT NOT NULL,
    created_at     BIGINT NOT NULL,
    last_used_at   BIGINT NOT NULL,
    expires_at     BIGINT NOT NULL,
    ended_at       BIGINT
);
CREATE INDEX idx_sso_sessions_user ON sso_sessions (tenant_id, user_id);
CREATE INDEX idx_sso_sessions_application ON sso_sessions (application_id);
CREATE INDEX idx_sso_sessions_expires ON sso_sessions (expires_at);
