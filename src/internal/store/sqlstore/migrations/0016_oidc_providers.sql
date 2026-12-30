-- Generic OpenID Connect providers. Identity providers get the issuer URL,
-- the scopes (a JSON list), the claim mapping (a JSON object), whether the
-- provider's email_verified is trusted and the display name. External
-- identities record the issuer they were linked at. All are empty for Google
-- and GitHub. Every column has a default, so servers on the previous version
-- do not notice them.
ALTER TABLE identity_providers ADD COLUMN issuer TEXT NOT NULL DEFAULT '';
ALTER TABLE identity_providers ADD COLUMN scopes TEXT NOT NULL DEFAULT '[]';
ALTER TABLE identity_providers ADD COLUMN claim_mapping TEXT NOT NULL DEFAULT '{}';
ALTER TABLE identity_providers ADD COLUMN trust_email_verified BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE identity_providers ADD COLUMN display_name TEXT NOT NULL DEFAULT '';
ALTER TABLE external_identities ADD COLUMN issuer TEXT NOT NULL DEFAULT '';
