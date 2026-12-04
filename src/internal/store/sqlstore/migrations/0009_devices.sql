-- Known devices. Servers on the previous version do not know these columns,
-- so each one has a default. Migration numbers need not be consecutive: the
-- runner applies, in name order, every file not yet in schema_migrations.

-- Whether the application's sign-ins use known devices. Off for every
-- application that exists, so their sign-ins behave as before.
ALTER TABLE applications ADD COLUMN track_devices BOOLEAN NOT NULL DEFAULT FALSE;

-- How many days a user may skip the MFA step on a remembered device. 0 is off.
ALTER TABLE tenants ADD COLUMN mfa_remember_days INTEGER NOT NULL DEFAULT 0;

-- The device the session was opened on, or ''. It is deliberately not a
-- foreign key: removing a device revokes its sessions instead of deleting
-- them, and the store checks the device when it creates a session.
ALTER TABLE sessions ADD COLUMN device_id TEXT NOT NULL DEFAULT '';

CREATE INDEX idx_sessions_device ON sessions (device_id);

-- Only the SHA-256 hash of each device token is stored. trusted_until is set
-- while the user may skip the MFA step on the device, and trust_stamp binds
-- that to the password and MFA setup it was granted under.
CREATE TABLE devices (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    token_hash    TEXT NOT NULL UNIQUE,
    created_at    BIGINT NOT NULL,
    last_seen_at  BIGINT NOT NULL,
    last_ip       TEXT NOT NULL,
    user_agent    TEXT NOT NULL,
    trusted_until BIGINT,
    trust_stamp   TEXT NOT NULL
);
CREATE INDEX idx_devices_user ON devices (tenant_id, user_id);
