-- Who can create an account by themselves in a tenant. It matches migration
-- 0022 on PostgreSQL and SQLite, where the column is explained. Like every
-- MySQL migration, it must be safe to run again: the ALTER TABLE makes one
-- change, and the duplicate column error is skipped.
ALTER TABLE tenants ADD COLUMN sign_up VARCHAR(16) NOT NULL DEFAULT 'open';
