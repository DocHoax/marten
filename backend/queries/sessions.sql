-- name: CreateSession :one
INSERT INTO sessions (identity_id, token_hash, expires_at)
VALUES ($1, $2, $3)
RETURNING id, identity_id, token_hash, created_at, expires_at;

-- name: GetSessionByTokenHash :one
SELECT id, identity_id, token_hash, created_at, expires_at
FROM sessions
WHERE token_hash = $1 AND expires_at > CURRENT_TIMESTAMP;

-- name: GetSessionsByIdentityId :many
SELECT id, identity_id, token_hash, created_at, expires_at
FROM sessions
WHERE identity_id = $1 AND expires_at > CURRENT_TIMESTAMP;

-- name: RevokeSessionByTokenHash :exec
DELETE FROM sessions
WHERE token_hash = $1;

-- name: RevokeSessionsByIdentityId :exec
DELETE FROM sessions
WHERE identity_id = $1;

-- name: CleanExpiredSessions :exec
DELETE FROM sessions
WHERE expires_at <= CURRENT_TIMESTAMP;
