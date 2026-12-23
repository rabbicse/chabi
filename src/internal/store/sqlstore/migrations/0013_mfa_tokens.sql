-- Single-use mfa_tokens. An mfa_token whose number (its issue time in Unix
-- nanoseconds, or more) is at or below tokens_spent_through has been spent: a
-- second step with it succeeded. The column has a default, so servers on the
-- previous version do not notice it.
ALTER TABLE user_mfa ADD COLUMN tokens_spent_through BIGINT NOT NULL DEFAULT 0;
