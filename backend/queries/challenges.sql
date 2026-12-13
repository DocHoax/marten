-- name: CreateChallenge :one
INSERT INTO challenges (identity_id, challenge_bytes, expires_at)
VALUES ($1, $2, $3)
RETURNING id, identity_id, challenge_bytes, expires_at, used, failed_attempts, created_at;

-- name: GetChallengeById :one
SELECT id, identity_id, challenge_bytes, expires_at, used, failed_attempts, created_at
FROM challenges
WHERE id = $1;

-- name: LockChallenge :one
SELECT id, identity_id, challenge_bytes, expires_at, used, failed_attempts, created_at
FROM challenges
WHERE id = $1 AND used = FALSE AND failed_attempts < 3 AND expires_at > CURRENT_TIMESTAMP
FOR UPDATE;

-- name: MarkChallengeUsed :execrows
UPDATE challenges
SET used = TRUE
WHERE id = $1 AND used = FALSE AND failed_attempts < 3 AND expires_at > CURRENT_TIMESTAMP;

-- name: IncrementChallengeFailedAttempts :execrows
UPDATE challenges
SET failed_attempts = failed_attempts + 1
WHERE id = $1 AND used = FALSE AND failed_attempts < 3 AND expires_at > CURRENT_TIMESTAMP;

-- name: LockoutChallenge :execrows
UPDATE challenges
SET used = TRUE, failed_attempts = 3
WHERE id = $1 AND used = FALSE AND failed_attempts < 3 AND expires_at > CURRENT_TIMESTAMP;

-- name: CleanExpiredChallenges :exec
DELETE FROM challenges
WHERE expires_at <= CURRENT_TIMESTAMP OR used = TRUE OR failed_attempts >= 3;
