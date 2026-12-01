-- Multi-factor authentication: one record per user. The TOTP secret is
-- encrypted, and recovery_hashes is a JSON list of keyed hashes. Every change
-- must match both id and version, which is what makes codes single use.

CREATE TABLE user_mfa (
    user_id         TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    tenant_id       TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    id              TEXT NOT NULL,
    version         BIGINT NOT NULL,
    totp_secret     TEXT NOT NULL,
    last_step       BIGINT NOT NULL,
    recovery_hashes TEXT NOT NULL,
    failures        BIGINT NOT NULL,
    locked_until    BIGINT,
    created_at      BIGINT NOT NULL,
    confirmed_at    BIGINT
)
