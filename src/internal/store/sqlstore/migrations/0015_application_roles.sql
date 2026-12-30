-- Roles of a confidential application, which give its client-credentials
-- tokens their permissions. It is a relation of its own beside user_roles.
-- Deleting the application or the role deletes the row. Servers on the
-- previous version do not notice the table.
CREATE TABLE application_roles (
    application_id TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    role_id        TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    created_at     BIGINT NOT NULL,
    PRIMARY KEY (application_id, role_id)
);
CREATE INDEX idx_application_roles_role ON application_roles (role_id);
