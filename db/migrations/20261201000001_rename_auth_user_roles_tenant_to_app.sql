-- migrate:up
ALTER TABLE auth_user_roles RENAME COLUMN tenant_id TO app_id;

DROP INDEX IF EXISTS idx_auth_user_roles_lookup;
CREATE INDEX IF NOT EXISTS idx_auth_user_roles_lookup
    ON auth_user_roles (user_id, app_id);

-- migrate:down
DROP INDEX IF EXISTS idx_auth_user_roles_lookup;
ALTER TABLE auth_user_roles RENAME COLUMN app_id TO tenant_id;
CREATE INDEX IF NOT EXISTS idx_auth_user_roles_lookup
    ON auth_user_roles (user_id, tenant_id);
