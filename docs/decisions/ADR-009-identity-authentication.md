# ADR-009: Ed25519 Challenge-Response Authentication Protocol

## Status
Pending Review

## Context
Marten is a privacy-first pseudonymous platform requiring authentication without passwords or PII. Users hold Ed25519 keypairs generated client-side. The server must verify that a user controls the private key corresponding to a registered public key, without the private key ever being transmitted.

## Decision
Use a robust two-step challenge-response authentication protocol with atomic database transaction locking:
1. Client requests a 32-byte cryptographically random challenge bound to their public key with a 60-second expiry (`POST /api/v1/auth/challenge`).
2. Client signs `challenge_bytes || "marten-auth-v1" || public_key_bytes` using their private key.
3. Client submits `POST /api/v1/auth/verify`.
4. The server executes an atomic database transaction: `SELECT ... FOR UPDATE` on the challenge row, checks `used = false` and `expires_at > NOW()`, and immediately marks `used = true`.
5. The server verifies the Ed25519 signature using Go's standard library `crypto/ed25519.Verify`.
6. On success, the server issues an opaque session token and sets a secure cookie.

### Purpose String Binding
The signed payload includes the explicit purpose string `"marten-auth-v1"`. This prevents cross-protocol signature reuse attacks where a signature generated for one protocol purpose could be replayed against another.

### Atomic Challenge Consumption & Invalidation Trade-off
Consuming the challenge (`used = true`) *before* signature verification within a locked transaction prevents concurrent replay attacks and timing race conditions. If an invalid signature is submitted, the challenge remains consumed. This design choice prevents brute-force / oracle attacks against challenge tokens at the cost of requiring the client to request a fresh challenge upon authentication failure.

## Consequences
### Positive
- No password storage or PII required.
- Cryptographically strong proof of possession.
- Immune to replay attacks and challenge race conditions.

### Negative / Trade-offs
- Losing the private key means permanent identity loss with no server-side recovery.
- Consuming challenges on invalid signature attempts requires clients to request a fresh challenge upon failure.
