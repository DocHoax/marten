-- Sprint 2, Stage 2A: Identity and Authentication Schema Foundation (Down)

DROP INDEX IF EXISTS idx_sessions_expires;
DROP INDEX IF EXISTS idx_sessions_token_hash;
DROP INDEX IF EXISTS idx_sessions_identity;
DROP TABLE IF EXISTS sessions;

DROP INDEX IF EXISTS idx_challenges_expires;
DROP INDEX IF EXISTS idx_challenges_identity;
DROP TABLE IF EXISTS challenges;

DROP INDEX IF EXISTS idx_registration_nonces_expires;
DROP INDEX IF EXISTS idx_registration_nonces_pubkey;
DROP TABLE IF EXISTS registration_nonces;

DROP INDEX IF EXISTS idx_identities_public_key;
DROP TABLE IF EXISTS identities;
