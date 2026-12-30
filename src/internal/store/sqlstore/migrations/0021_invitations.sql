-- Invitations: one person can create an account with the token whose hash is in
-- token_hash. role_ids and group_ids are JSON lists of IDs, and fields a JSON
-- object of values by the ID of the user field, as users.fields is. open_key is
-- the address while the invitation is pending and its own ID once it is closed,
-- so that an address has one pending invitation in a tenant. invited_by and
-- user_id have no foreign key, because the record outlives both. Servers on the
-- previous version do not notice this table.
CREATE TABLE invitations (
    id              TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    email           TEXT NOT NULL,
    name            TEXT NOT NULL DEFAULT '',
    token_hash      TEXT NOT NULL UNIQUE,
    open_key        TEXT NOT NULL,
    role_ids        TEXT NOT NULL,
    group_ids       TEXT NOT NULL,
    fields          TEXT NOT NULL,
    status          TEXT NOT NULL,
    invited_by_type TEXT NOT NULL,
    invited_by      TEXT NOT NULL,
    mailed          BOOLEAN NOT NULL DEFAULT FALSE,
    user_id         TEXT NOT NULL DEFAULT '',
    expires_at      BIGINT NOT NULL,
    created_at      BIGINT NOT NULL,
    updated_at      BIGINT NOT NULL,
    closed_at       BIGINT,
    delete_at       BIGINT NOT NULL,
    UNIQUE (tenant_id, open_key)
);
CREATE INDEX idx_invitations_list ON invitations (tenant_id, created_at, id);
CREATE INDEX idx_invitations_delete ON invitations (delete_at);
CREATE INDEX idx_invitations_expiry ON invitations (status, expires_at);
