-- Who can create an account by themselves in a tenant: 'open' (anyone) or
-- 'invited' (nobody). The column has a default, so servers on the previous
-- version do not notice it, and they do not follow it either.
ALTER TABLE tenants ADD COLUMN sign_up TEXT NOT NULL DEFAULT 'open';
