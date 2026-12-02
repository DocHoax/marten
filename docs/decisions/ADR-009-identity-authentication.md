# ADR-009: Ed25519 Cryptographic Identities and Challenge-Response Authentication

## Status
Proposed

## Context
Marten requires a secure, privacy-first authentication system that operates over Tor v3 onion services without collecting PII (emails, passwords, phone numbers). The system must prevent unauthorized impersonation while ensuring private keys never leave the user's device.

## Decision
1. **Identities:** Use Ed25519 keypairs generated client-side. The 32-byte public key serves as the unique identifier.
2. **Authentication:** Implement a single-use, time-bound (60s) challenge-response protocol with server-side atomic challenge consumption and purpose string binding (`"marten-auth-v1"`).
3. **Sessions:** Use 32-byte cryptographically random session tokens with `SHA-256` hashing on the server and `HttpOnly; SameSite=Strict` cookies.
4. **Key Storage:** Store private keys encrypted at rest in IndexedDB using AES-256-GCM, derived via PBKDF2 from a user-supplied passphrase.

## Consequences
- **Positive:** Absolute user privacy; zero PII collection; immune to password database leaks; cryptographically provable authorship.
- **Negative:** Lost keys cannot be recovered by the server; users must manage their own key backups.
