-- Custom user fields. It matches migration 0020 on PostgreSQL and SQLite, where
-- the table and the columns are explained. Like every MySQL migration, it must
-- be safe to run again, so each ALTER TABLE makes one change. MySQL cannot give
-- a text column a literal default, so users.fields is NULL for a user from
-- before it, or from a server on the previous version, which reads as no
-- values. Ten IDs of 36 characters take 391 bytes in token_fields.
CREATE TABLE IF NOT EXISTS user_fields (
    id                  VARCHAR(255) NOT NULL PRIMARY KEY,
    tenant_id           VARCHAR(255) NOT NULL,
    name                VARCHAR(40) NOT NULL,
    label               VARCHAR(320) NOT NULL,
    type                VARCHAR(16) NOT NULL,
    options             MEDIUMTEXT NOT NULL,
    max_length          INT NOT NULL,
    edit                VARCHAR(16) NOT NULL,
    visible_to_user     BOOLEAN NOT NULL,
    required_at_sign_up BOOLEAN NOT NULL,
    created_at          BIGINT NOT NULL,
    updated_at          BIGINT NOT NULL,
    UNIQUE (tenant_id, name),
    FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
ALTER TABLE users ADD COLUMN fields MEDIUMTEXT NULL;
ALTER TABLE applications ADD COLUMN token_fields VARCHAR(512) NOT NULL DEFAULT '[]';
