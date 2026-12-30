-- Tenant policy and sign-in methods. It matches migration 0014 on PostgreSQL
-- and SQLite, where the columns are explained. Like every MySQL migration, it
-- must be safe to run again: each ALTER TABLE makes one change, and the
-- duplicate column error is skipped.
ALTER TABLE tenants ADD COLUMN mfa_required VARCHAR(16) NOT NULL DEFAULT 'off';
ALTER TABLE tenants ADD COLUMN password_min_length INT NOT NULL DEFAULT 0;
ALTER TABLE tenants ADD COLUMN max_failed_logins INT NOT NULL DEFAULT 0;
ALTER TABLE tenants ADD COLUMN lockout_seconds INT NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN auth_methods VARCHAR(255) NOT NULL DEFAULT '';
ALTER TABLE sso_sessions ADD COLUMN auth_methods VARCHAR(255) NOT NULL DEFAULT '';
