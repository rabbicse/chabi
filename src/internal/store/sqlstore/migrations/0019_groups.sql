-- Groups: named sets of users in one tenant who all have the group's roles.
-- The tables are called user_groups and so on because GROUPS is a reserved
-- word in MySQL. Deleting a group, a role or a user deletes the rows that name
-- it. Servers on the previous version do not notice these tables.
CREATE TABLE user_groups (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT NOT NULL,
    created_at  BIGINT NOT NULL,
    updated_at  BIGINT NOT NULL,
    UNIQUE (tenant_id, name)
);

CREATE TABLE user_group_roles (
    group_id   TEXT NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
    role_id    TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (group_id, role_id)
);
CREATE INDEX idx_user_group_roles_role ON user_group_roles (role_id);

CREATE TABLE user_group_members (
    group_id   TEXT NOT NULL REFERENCES user_groups(id) ON DELETE CASCADE,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (group_id, user_id)
);
CREATE INDEX idx_user_group_members_user ON user_group_members (user_id);
