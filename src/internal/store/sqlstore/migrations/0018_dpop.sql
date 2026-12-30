-- Sender-constrained tokens (DPoP). The two columns have defaults and the
-- table is new, so servers on the previous version do not notice them.
ALTER TABLE applications ADD COLUMN require_dpop BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE refresh_tokens ADD COLUMN dpop_jkt TEXT NOT NULL DEFAULT '';
CREATE TABLE dpop_proofs (
    id         TEXT PRIMARY KEY,
    expires_at BIGINT NOT NULL
);
CREATE INDEX idx_dpop_proofs_expires ON dpop_proofs (expires_at);
