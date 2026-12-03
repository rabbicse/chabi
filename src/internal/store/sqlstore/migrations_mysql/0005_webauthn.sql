-- WebAuthn security keys as a second factor. It matches migration 0008 on
-- PostgreSQL and SQLite, where the tables are explained. Like every MySQL
-- migration, it must be safe to run again: each ALTER TABLE makes one change,
-- and the duplicate column and index errors are skipped.

ALTER TABLE applications ADD COLUMN webauthn_rp_id VARCHAR(255) NOT NULL DEFAULT '';

ALTER TABLE applications ADD COLUMN webauthn_origins MEDIUMTEXT NULL;

CREATE UNIQUE INDEX idx_user_mfa_id ON user_mfa (id);

-- rp_id and credential_id are ASCII so that their unique key fits in 3072
-- bytes (255 + 1364).
CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id VARCHAR(255) PRIMARY KEY,
    tenant_id VARCHAR(255) NOT NULL,
    user_id VARCHAR(255) NOT NULL,
    mfa_id VARCHAR(255) NOT NULL,
    rp_id VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    credential_id VARCHAR(1364) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    public_key MEDIUMTEXT NOT NULL,
    aaguid MEDIUMTEXT NOT NULL,
    sign_count BIGINT NOT NULL,
    transports MEDIUMTEXT NOT NULL,
    backup_eligible BOOLEAN NOT NULL,
    backup_state BOOLEAN NOT NULL,
    name MEDIUMTEXT NOT NULL,
    created_at BIGINT NOT NULL,
    last_used_at BIGINT,
    UNIQUE KEY idx_webauthn_credentials_rp_credential (rp_id, credential_id),
    INDEX idx_webauthn_credentials_user (tenant_id, user_id),
    FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (mfa_id) REFERENCES user_mfa (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS webauthn_challenges (
    id VARCHAR(255) PRIMARY KEY,
    tenant_id VARCHAR(255) NOT NULL,
    user_id VARCHAR(255) NOT NULL,
    application_id VARCHAR(255) NOT NULL,
    mfa_id VARCHAR(255) NOT NULL,
    kind VARCHAR(255) NOT NULL,
    challenge MEDIUMTEXT NOT NULL,
    expires_at BIGINT NOT NULL,
    used_at BIGINT,
    INDEX idx_webauthn_challenges_expires (expires_at),
    FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
