-- Custom user fields. user_fields holds a tenant's declarations: options is a
-- JSON list of strings. users.fields is a JSON object of values by declaration
-- ID, and applications.token_fields a JSON list of declaration IDs. An ID whose
-- declaration is gone is ignored. Both columns have a default, so servers on
-- the previous version do not notice them.
CREATE TABLE user_fields (
    id                  TEXT PRIMARY KEY,
    tenant_id           TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    label               TEXT NOT NULL,
    type                TEXT NOT NULL,
    options             TEXT NOT NULL DEFAULT '[]',
    max_length          INTEGER NOT NULL DEFAULT 0,
    edit                TEXT NOT NULL,
    visible_to_user     BOOLEAN NOT NULL,
    required_at_sign_up BOOLEAN NOT NULL,
    created_at          BIGINT NOT NULL,
    updated_at          BIGINT NOT NULL,
    UNIQUE (tenant_id, name)
);
ALTER TABLE users ADD COLUMN fields TEXT NOT NULL DEFAULT '{}';
ALTER TABLE applications ADD COLUMN token_fields TEXT NOT NULL DEFAULT '[]';
