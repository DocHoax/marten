# ADR-009: Ed25519 Challenge-Response Authentication Protocol

## Status
Pending Review

## Context
Marten is a privacy-first pseudonymous platform requiring authentication without passwords or PII. Users hold Ed25519 keypairs generated client-side. The server must verify that a user controls the private key corresponding to a registered public key, without the private key ever being transmitted.

## Decision
Use a robust two-step challenge-response authentication protocol with a deterministic single-transaction isolation model:
1. Client requests a 32-byte cryptographically random challenge bound to their public key with a 60-second expiry (`POST /api/v1/auth/challenge`).
2. Client signs `challenge_bytes || "marten-auth-v1" || public_key_bytes` using their private key.
3. Client submits `POST /api/v1/auth/verify`.
4. The server executes a deterministic database transaction:
   - Locks the challenge row via `SELECT ... FOR UPDATE`.
   - Checks `used = false`, `expires_at > NOW()`, and `failed_attempts < 3`.
   - Verifies the Ed25519 signature *while the row is locked* using Go's `crypto/ed25519.Verify`.
   - **On Success**: Marks the challenge `used = true`, inserts the session token hash into the `sessions` table, and commits atomically.
   - **On Failure**: The challenge row is **not** marked `used = true` (preventing malicious challenge invalidation). Instead, `failed_attempts = failed_attempts + 1` is incremented and **committed within the same transaction**. If `failed_attempts` reaches 3, the transaction updates `used = true` to lock out the challenge. The transaction commits and returns `401 Unauthorized`.

### Purpose String Binding
The signed payload includes the explicit purpose string `"marten-auth-v1"`. This prevents cross-protocol signature reuse attacks where a signature generated for one protocol purpose could be replayed against another.

## Consequences
### Positive
- No password storage or PII required.
- Cryptographically strong proof of possession.
- Immune to replay attacks and challenge race conditions.
- Prevents malicious challenge invalidation via invalid signature submissions while bounding brute-force attempts.

### Negative / Trade-offs
- Losing the private key means permanent identity loss with no server-side recovery.
- Failed attempts increment a counter on the challenge row, requiring rate limiting to protect against brute-force attempts within the 60s TTL window.
