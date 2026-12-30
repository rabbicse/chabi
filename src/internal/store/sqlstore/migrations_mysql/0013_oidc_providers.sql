-- Generic OpenID Connect providers. It matches migration 0016 on PostgreSQL
-- and SQLite, where the columns are explained. Like every MySQL migration, it
-- must be safe to run again: each ALTER TABLE makes one change, and the
-- duplicate column error is skipped.
ALTER TABLE identity_providers ADD COLUMN issuer VARCHAR(255) NOT NULL DEFAULT '';
ALTER TABLE identity_providers ADD COLUMN scopes VARCHAR(2048) NOT NULL DEFAULT '[]';
ALTER TABLE identity_providers ADD COLUMN claim_mapping VARCHAR(512) NOT NULL DEFAULT '{}';
ALTER TABLE identity_providers ADD COLUMN trust_email_verified BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE identity_providers ADD COLUMN display_name VARCHAR(255) NOT NULL DEFAULT '';
ALTER TABLE external_identities ADD COLUMN issuer VARCHAR(255) NOT NULL DEFAULT '';
