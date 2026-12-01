-- migrate:up
CREATE TABLE IF NOT EXISTS auth_signing_keys (
    kid VARCHAR(64) PRIMARY KEY,
    app_id VARCHAR(255) NOT NULL DEFAULT '',
    alg VARCHAR(16) NOT NULL,
    public_jwk JSONB NOT NULL,
    private_key_pem TEXT NOT NULL,
    status VARCHAR(16) NOT NULL DEFAULT 'active',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    CONSTRAINT chk_auth_signing_keys_alg CHECK (alg IN ('RS256', 'EdDSA')),
    CONSTRAINT chk_auth_signing_keys_status CHECK (status IN ('active', 'retiring', 'revoked'))
);

CREATE INDEX IF NOT EXISTS idx_auth_signing_keys_app_status
    ON auth_signing_keys (app_id, status);

-- migrate:down
DROP INDEX IF EXISTS idx_auth_signing_keys_app_status;
DROP TABLE IF EXISTS auth_signing_keys;
