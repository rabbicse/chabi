-- The product was renamed from Keyora to Chabi. The administrator permission
-- and role seeded into every tenant are renamed with it:
--   keyora:admin -> chabi:admin, keyora-admin -> chabi-admin.
--
-- Before this release the chabi: prefix was not reserved, so a tenant may have
-- created its own permission whose name starts with chabi:, or its own role
-- called chabi-admin. Left alone, such a permission named chabi:admin would
-- start granting administrator access, and such a role would take the place of
-- the protected built-in one. They are renamed out of the way first, keeping
-- their IDs, role assignments and grants. Names are compared case-insensitively,
-- as the reserved-prefix check does.

UPDATE permissions SET name = 'custom-' || name
 WHERE LOWER(name) LIKE 'chabi:%';

UPDATE roles SET name = 'custom-' || name
 WHERE LOWER(name) = 'chabi-admin';

UPDATE permissions SET name = 'chabi:admin'
 WHERE name = 'keyora:admin';

UPDATE roles SET name = 'chabi-admin'
 WHERE name = 'keyora-admin';
