-- Single-use mfa_tokens. It matches migration 0013 on PostgreSQL and SQLite,
-- where the column is explained. Like every MySQL migration, it must be safe
-- to run again: the ALTER TABLE makes one change, and the duplicate column
-- error is skipped.
ALTER TABLE user_mfa ADD COLUMN tokens_spent_through BIGINT NOT NULL DEFAULT 0;
