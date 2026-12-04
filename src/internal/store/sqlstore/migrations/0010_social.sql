-- Social login. The tables are new, so servers on the previous version do not
-- notice them.

-- A tenant's configuration of one provider (google or github). client_secret
-- is sealed by the service, allowed_domains is a JSON list.
CREATE TABLE identity_providers (
    tenant_id       TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    provider        TEXT NOT NULL,
    client_id       TEXT NOT NULL,
    client_secret   TEXT NOT NULL,
    allowed_domains TEXT NOT NULL,
    enabled         BOOLEAN NOT NULL,
    allow_sign_up   BOOLEAN NOT NULL,
    created_at      BIGINT NOT NULL,
    updated_at      BIGINT NOT NULL,
    PRIMARY KEY (tenant_id, provider)
);

-- A user's account at a provider. subject is the provider's stable
-- identifier, never the email. An account belongs to one user of a tenant,
-- and a user has at most one account per provider.
CREATE TABLE external_identities (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider     TEXT NOT NULL,
    subject      TEXT NOT NULL,
    email        TEXT NOT NULL,
    created_at   BIGINT NOT NULL,
    last_used_at BIGINT,
    UNIQUE (tenant_id, provider, subject),
    UNIQUE (tenant_id, user_id, provider)
);

-- A sign-in or link in progress at a provider. Everything but the tenant is
-- deliberately not a foreign key: a login lives ten minutes and only
-- expires. verifier, nonce and authorize_request are sealed.
CREATE TABLE external_logins (
    id                TEXT PRIMARY KEY,
    tenant_id         TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    application_id    TEXT NOT NULL,
    provider          TEXT NOT NULL,
    redirect_uri      TEXT NOT NULL,
    verifier          TEXT NOT NULL,
    nonce             TEXT NOT NULL,
    link_user_id      TEXT NOT NULL,
    authorize_request TEXT NOT NULL,
    expires_at        BIGINT NOT NULL,
    used_at           BIGINT
);
CREATE INDEX idx_external_logins_expires ON external_logins (expires_at);
