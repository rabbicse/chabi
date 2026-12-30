-- Roles of an application. It matches migration 0015 on PostgreSQL and SQLite,
-- where the table is explained. Like every MySQL migration, it must be safe to
-- run again: the one statement creates the table with its index and foreign
-- keys, only if the table does not exist.
CREATE TABLE IF NOT EXISTS application_roles (
    application_id VARCHAR(255) NOT NULL,
    role_id VARCHAR(255) NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (application_id, role_id),
    INDEX idx_application_roles_role (role_id),
    FOREIGN KEY (application_id) REFERENCES applications (id) ON DELETE CASCADE,
    FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;
