-- Tenant policy and sign-in methods. Tenants get four policy columns (who must
-- use a second factor, the minimum password length, the failed sign-in limit
-- and the lockout time), and sessions and shared sign-ins record how the user
-- signed in, as words joined by spaces. Every column has a default, so servers
-- on the previous version do not notice them.
ALTER TABLE tenants ADD COLUMN mfa_required TEXT NOT NULL DEFAULT 'off';
ALTER TABLE tenants ADD COLUMN password_min_length INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tenants ADD COLUMN max_failed_logins INTEGER NOT NULL DEFAULT 0;
ALTER TABLE tenants ADD COLUMN lockout_seconds INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN auth_methods TEXT NOT NULL DEFAULT '';
ALTER TABLE sso_sessions ADD COLUMN auth_methods TEXT NOT NULL DEFAULT '';
