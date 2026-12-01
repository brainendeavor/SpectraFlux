-- migrate:up
CREATE TABLE IF NOT EXISTS auth_users (
    id UUID PRIMARY KEY,
    app_id VARCHAR(255) NOT NULL DEFAULT '',
    email VARCHAR(320) NOT NULL,
    email_normalized VARCHAR(320) NOT NULL,
    password_hash TEXT,
    email_verified_at TIMESTAMPTZ,
    status VARCHAR(32) NOT NULL DEFAULT 'active',
    failed_login_count INT NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    password_changed_at TIMESTAMPTZ,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_auth_users_status CHECK (status IN ('active', 'invited', 'disabled'))
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_auth_users_app_email
    ON auth_users (app_id, email_normalized);

CREATE INDEX IF NOT EXISTS idx_auth_users_app_status
    ON auth_users (app_id, status);

-- migrate:down
DROP INDEX IF EXISTS idx_auth_users_app_status;
DROP INDEX IF EXISTS uq_auth_users_app_email;
DROP TABLE IF EXISTS auth_users;
