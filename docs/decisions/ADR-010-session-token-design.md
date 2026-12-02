# ADR-010: Session Token Design and Security

## Status
Proposed

## Context
Marten needs a session management mechanism that links authenticated requests to a registered Ed25519 identity without exposing session identifiers to XSS or CSRF, and without storing plaintext session tokens in the database.

## Decision
1. **Token Generation:** Generate 32-byte cryptographically random tokens via `crypto/rand`.
2. **Database Storage:** Store only the `SHA-256` hash of the token (`sessions.token_hash`). Raw tokens are never persisted in PostgreSQL.
3. **Delivery:** Deliver tokens via `HttpOnly; SameSite=Strict` cookies.
4. **Revocation:** Support explicit server-side invalidation by deleting the session record on logout.

## Consequences
- **Positive:** Database compromise does not expose active session tokens; XSS cannot read cookies via JavaScript; CSRF is prevented by `SameSite=Strict`.
- **Negative:** Session state is centralized in the database (lookup required per authenticated request).
