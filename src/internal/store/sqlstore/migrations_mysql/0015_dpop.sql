-- Sender-constrained tokens (DPoP). It matches migration 0018 on PostgreSQL
-- and SQLite. Like every MySQL migration, it must be safe to run again: each
-- ALTER TABLE makes one change, which the migration runner skips if the
-- column is there, and the table is created with its index only if it does
-- not exist.
ALTER TABLE applications ADD COLUMN require_dpop BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE refresh_tokens ADD COLUMN dpop_jkt VARCHAR(64) NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS dpop_proofs (
    id VARCHAR(64) PRIMARY KEY,
    expires_at BIGINT NOT NULL,
    INDEX idx_dpop_proofs_expires (expires_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
