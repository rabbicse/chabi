-- Passkeys. It matches migration 0012 on PostgreSQL and SQLite, where the
-- column and the table are explained. Like every MySQL migration, it must be
-- safe to run again: the ALTER TABLE makes one change, and the duplicate column
-- error is skipped. The indexes are part of CREATE TABLE.

ALTER TABLE webauthn_challenges ADD COLUMN user_handle VARCHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL DEFAULT '';

-- rp_id and credential_id are ASCII so that their unique key fits in 3072
-- bytes (255 + 1364).
CREATE TABLE IF NOT EXISTS passkeys (
    id VARCHAR(255) PRIMARY KEY,
    tenant_id VARCHAR(255) NOT NULL,
    user_id VARCHAR(255) NOT NULL,
    rp_id VARCHAR(255) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    credential_id VARCHAR(1364) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
    public_key MEDIUMTEXT NOT NULL,
    aaguid MEDIUMTEXT NOT NULL,
    user_handle MEDIUMTEXT NOT NULL,
    sign_count BIGINT NOT NULL,
    transports MEDIUMTEXT NOT NULL,
    backup_eligible BOOLEAN NOT NULL,
    backup_state BOOLEAN NOT NULL,
    name MEDIUMTEXT NOT NULL,
    created_at BIGINT NOT NULL,
    last_used_at BIGINT,
    UNIQUE KEY idx_passkeys_rp_credential (rp_id, credential_id),
    INDEX idx_passkeys_user (tenant_id, user_id),
    FOREIGN KEY (tenant_id) REFERENCES tenants (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
