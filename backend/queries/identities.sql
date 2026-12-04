-- name: CreateIdentity :one
INSERT INTO identities (public_key, display_name)
VALUES ($1, $2)
RETURNING id, public_key, display_name, created_at, updated_at;

-- name: GetIdentityById :one
SELECT id, public_key, display_name, created_at, updated_at
FROM identities
WHERE id = $1;

-- name: GetIdentityByPublicKey :one
SELECT id, public_key, display_name, created_at, updated_at
FROM identities
WHERE public_key = $1;

-- name: GetIdentityPublicKeyExists :one
SELECT EXISTS(
    SELECT 1 FROM identities WHERE public_key = $1
);
