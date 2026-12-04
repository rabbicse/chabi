-- WebAuthn security keys as a second factor. The new columns are nullable or
-- have a default, and the tables are new, so servers on the previous version
-- do not notice them.

-- The relying party of an application. WebAuthn is on only when both are set.
ALTER TABLE applications ADD COLUMN webauthn_rp_id TEXT NOT NULL DEFAULT '';
ALTER TABLE applications ADD COLUMN webauthn_origins TEXT;

-- A key belongs to one MFA record, so that it is deleted with it. user_mfa is
-- keyed by user_id; the id of a record is unique too, which a foreign key
-- needs.
CREATE UNIQUE INDEX idx_user_mfa_id ON user_mfa (id);

-- Binary fields are text: credential_id is base64url without padding, and
-- public_key and aaguid are standard base64, so that one file serves
-- PostgreSQL and SQLite. The same credential ID can exist in two relying
-- parties, but not twice in one, whichever tenant holds it.
CREATE TABLE webauthn_credentials (
    id              TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    mfa_id          TEXT NOT NULL REFERENCES user_mfa(id) ON DELETE CASCADE,
    rp_id           TEXT NOT NULL,
    credential_id   TEXT NOT NULL,
    public_key      TEXT NOT NULL,
    aaguid          TEXT NOT NULL,
    sign_count      BIGINT NOT NULL,
    transports      TEXT NOT NULL,
    backup_eligible BOOLEAN NOT NULL,
    backup_state    BOOLEAN NOT NULL,
    name            TEXT NOT NULL,
    created_at      BIGINT NOT NULL,
    last_used_at    BIGINT,
    UNIQUE (rp_id, credential_id)
);
CREATE INDEX idx_webauthn_credentials_user ON webauthn_credentials (tenant_id, user_id);

-- Challenges between their two steps. Everything but the tenant is
-- deliberately not a foreign key: a challenge lives five minutes and only
-- expires.
CREATE TABLE webauthn_challenges (
    id             TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id        TEXT NOT NULL,
    application_id TEXT NOT NULL,
    mfa_id         TEXT NOT NULL,
    kind           TEXT NOT NULL,
    challenge      TEXT NOT NULL,
    expires_at     BIGINT NOT NULL,
    used_at        BIGINT
);
CREATE INDEX idx_webauthn_challenges_expires ON webauthn_challenges (expires_at);
