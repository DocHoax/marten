-- name: CreateRegistrationNonce :one
INSERT INTO registration_nonces (public_key, nonce, expires_at)
VALUES ($1, $2, $3)
RETURNING id, public_key, nonce, expires_at, used, failed_attempts, created_at;

-- name: GetActiveRegistrationNonce :one
SELECT id, public_key, nonce, expires_at, used, failed_attempts, created_at
FROM registration_nonces
WHERE public_key = $1 AND used = FALSE AND failed_attempts < 3 AND expires_at > CURRENT_TIMESTAMP
ORDER BY created_at DESC
LIMIT 1;

-- name: LockRegistrationNonce :one
SELECT id, public_key, nonce, expires_at, used, failed_attempts, created_at
FROM registration_nonces
WHERE public_key = $1 AND used = FALSE AND failed_attempts < 3 AND expires_at > CURRENT_TIMESTAMP
ORDER BY created_at DESC
LIMIT 1
FOR UPDATE;

-- name: LockRegistrationNonceById :one
SELECT id, public_key, nonce, expires_at, used, failed_attempts, created_at
FROM registration_nonces
WHERE id = $1 AND public_key = $2 AND used = FALSE AND failed_attempts < 3 AND expires_at > CURRENT_TIMESTAMP
FOR UPDATE;

-- name: MarkRegistrationNonceUsed :execrows
UPDATE registration_nonces
SET used = TRUE
WHERE id = $1 AND used = FALSE AND failed_attempts < 3 AND expires_at > CURRENT_TIMESTAMP;

-- name: IncrementRegistrationNonceFailedAttempts :execrows
UPDATE registration_nonces
SET failed_attempts = failed_attempts + 1
WHERE id = $1 AND used = FALSE AND failed_attempts < 3 AND expires_at > CURRENT_TIMESTAMP;

-- name: LockoutRegistrationNonce :execrows
UPDATE registration_nonces
SET used = TRUE, failed_attempts = 3
WHERE id = $1 AND used = FALSE AND failed_attempts < 3 AND expires_at > CURRENT_TIMESTAMP;

-- name: CleanExpiredRegistrationNonces :exec
DELETE FROM registration_nonces
WHERE expires_at <= CURRENT_TIMESTAMP OR used = TRUE OR failed_attempts >= 3;
