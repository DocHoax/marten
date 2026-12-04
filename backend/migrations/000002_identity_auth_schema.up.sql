-- Sprint 2, Stage 2A: Identity and Authentication Schema Foundation

-- 1. identities table
CREATE TABLE IF NOT EXISTS identities (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    public_key BYTEA NOT NULL,
    display_name TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP NOT NULL,
    updated_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP NOT NULL,
    CONSTRAINT uq_identities_public_key UNIQUE (public_key),
    CONSTRAINT chk_public_key_length CHECK (octet_length(public_key) = 32)
);

CREATE INDEX idx_identities_public_key ON identities(public_key);

-- 2. registration_nonces table
CREATE TABLE IF NOT EXISTS registration_nonces (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    public_key BYTEA NOT NULL,
    nonce BYTEA NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used BOOLEAN DEFAULT FALSE NOT NULL,
    failed_attempts INTEGER DEFAULT 0 NOT NULL,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP NOT NULL,
    CONSTRAINT chk_nonce_pubkey_len CHECK (octet_length(public_key) = 32),
    CONSTRAINT chk_nonce_len CHECK (octet_length(nonce) = 32),
    CONSTRAINT chk_nonce_failed_attempts CHECK (failed_attempts >= 0 AND failed_attempts <= 3)
);

CREATE INDEX idx_registration_nonces_pubkey ON registration_nonces(public_key);
CREATE INDEX idx_registration_nonces_expires ON registration_nonces(expires_at) WHERE used = FALSE;

-- 3. challenges table
CREATE TABLE IF NOT EXISTS challenges (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    identity_id UUID NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    challenge_bytes BYTEA NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used BOOLEAN DEFAULT FALSE NOT NULL,
    failed_attempts INTEGER DEFAULT 0 NOT NULL,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP NOT NULL,
    CONSTRAINT chk_challenge_len CHECK (octet_length(challenge_bytes) = 32),
    CONSTRAINT chk_challenge_failed_attempts CHECK (failed_attempts >= 0 AND failed_attempts <= 3)
);

CREATE INDEX idx_challenges_identity ON challenges(identity_id);
CREATE INDEX idx_challenges_expires ON challenges(expires_at) WHERE used = FALSE;

-- 4. sessions table
CREATE TABLE IF NOT EXISTS sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    identity_id UUID NOT NULL REFERENCES identities(id) ON DELETE CASCADE,
    token_hash BYTEA NOT NULL,
    created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_sessions_token_hash UNIQUE (token_hash),
    CONSTRAINT chk_token_hash_len CHECK (octet_length(token_hash) = 32)
);

CREATE INDEX idx_sessions_identity ON sessions(identity_id);
CREATE INDEX idx_sessions_token_hash ON sessions(token_hash);
CREATE INDEX idx_sessions_expires ON sessions(expires_at);
