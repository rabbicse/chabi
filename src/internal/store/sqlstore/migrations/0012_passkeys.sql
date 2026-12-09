-- Passkeys, which sign a user in on their own. The new column has a default
-- and the table is new, so servers on the previous version do not notice them.

-- The user handle that a passkey registration offered, or '' for a challenge
-- that has none.
ALTER TABLE webauthn_challenges ADD COLUMN user_handle TEXT NOT NULL DEFAULT '';

-- A passkey belongs to a user, not to an MFA record. Binary fields are text, as
-- in 0008: credential_id and user_handle are base64url without padding, and
-- public_key and aaguid are standard base64. The same credential ID can exist
-- in two relying parties, but not twice in one, whichever tenant holds it.
CREATE TABLE passkeys (
    id              TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    rp_id           TEXT NOT NULL,
    credential_id   TEXT NOT NULL,
    public_key      TEXT NOT NULL,
    aaguid          TEXT NOT NULL,
    user_handle     TEXT NOT NULL,
    sign_count      BIGINT NOT NULL,
    transports      TEXT NOT NULL,
    backup_eligible BOOLEAN NOT NULL,
    backup_state    BOOLEAN NOT NULL,
    name            TEXT NOT NULL,
    created_at      BIGINT NOT NULL,
    last_used_at    BIGINT,
    UNIQUE (rp_id, credential_id)
);
CREATE INDEX idx_passkeys_user ON passkeys (tenant_id, user_id);
