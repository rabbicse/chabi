-- OPAQUE password sign-in. These are new tables, so servers on the previous
-- version do not notice them.

-- The registration record of a user's password, at most one per user. The
-- record is stored as standard base64 text so that one file serves PostgreSQL
-- and SQLite.
CREATE TABLE opaque_records (
    user_id    TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    tenant_id  TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id         TEXT NOT NULL,
    suite      INTEGER NOT NULL,
    record     TEXT NOT NULL,
    created_at BIGINT NOT NULL
);

-- Sign-ins between their two steps. user_id and record_id are deliberately not
-- foreign keys: a fake sign-in has an empty record_id, and an empty user_id
-- too when the email has no account, and a login that outlives its user only
-- expires.
CREATE TABLE opaque_logins (
    id             TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id        TEXT NOT NULL,
    application_id TEXT NOT NULL,
    record_id      TEXT NOT NULL,
    state          TEXT NOT NULL,
    expires_at     BIGINT NOT NULL,
    used_at        BIGINT
);
CREATE INDEX idx_opaque_logins_expires ON opaque_logins (expires_at);
