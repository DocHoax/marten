# ADR-010: Opaque Session Token Design

## Status
Pending Review

## Context
After successful authentication, the server must maintain session state so the client does not need to sign every request. Sessions must be secure against network sniffing, CSRF, and database leakage, while acknowledging that active XSS can still issue authenticated requests via browser fetch capabilities.

## Decision
- Generate 32 cryptographically random bytes using `crypto/rand`, hex-encoded into a 64-character opaque token.
- Store only `SHA-256(token)` in the server-side `sessions` database table. Raw tokens are never persisted in the database.
- Issue cookies using the `__Host-` prefix (`__Host-marten_session`), enforcing `HttpOnly`, `Secure`, `SameSite=Strict`, and `Path=/`.
- Enforce an **absolute 24-hour expiration** (server-configurable). Sliding expiration is explicitly rejected to maintain strict session boundaries.
- Support multiple active sessions per identity (independent session records per device, allowing individual revocation).
- Revocation via `POST /api/v1/auth/logout` (deletes session row).
- CSRF protection relies primarily on `SameSite=Strict` and origin isolation over Tor v3 Onion Services, reinforced by `Origin` header validation on state-changing requests.

### XSS & Session Boundary Acknowledgment
While `HttpOnly` protects cookie confidentiality from direct JavaScript access via `document.cookie`, an active XSS vulnerability can still issue `fetch` requests carrying the authenticated session cookie. Cookie attributes mitigate cross-site risks but do not neutralize XSS.

### Database Compromise Mitigation
If the PostgreSQL database is compromised (e.g., via dump or SQL injection), an attacker obtains only `SHA-256` session hashes, not raw tokens. Due to the preimage resistance of SHA-256, these hashes cannot be reversed to valid session tokens.

## Consequences
### Positive
- High security against database token dumps.
- Strict session lifecycle bounded by absolute 24h expiration.
- Robust cookie attributes (`__Host-` prefix).

### Negative / Trade-offs
- Users must re-authenticate every 24 hours.
- Server-side session state requires database lookup per authenticated request.
- XSS remains a severe threat if browser security boundary is breached.
