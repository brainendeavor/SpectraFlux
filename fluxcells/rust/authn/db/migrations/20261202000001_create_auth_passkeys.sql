-- migrate:up
CREATE TABLE IF NOT EXISTS auth_passkeys (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
    app_id VARCHAR(255) NOT NULL DEFAULT '',
    credential_id BYTEA NOT NULL,
    public_key_cose BYTEA NOT NULL,
    sign_count BIGINT NOT NULL DEFAULT 0,
    transports JSONB NOT NULL DEFAULT '[]'::jsonb,
    aaguid VARCHAR(64),
    device_name VARCHAR(255),
    backup_eligible BOOLEAN NOT NULL DEFAULT FALSE,
    backup_state BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_auth_passkeys_app_credential
    ON auth_passkeys (app_id, credential_id);

CREATE INDEX IF NOT EXISTS idx_auth_passkeys_user
    ON auth_passkeys (app_id, user_id);

-- migrate:down
DROP INDEX IF EXISTS idx_auth_passkeys_user;
DROP INDEX IF EXISTS uq_auth_passkeys_app_credential;
DROP TABLE IF EXISTS auth_passkeys;
