# Marten Architecture Proposal — Sprint 1: Identity and Authentication

**Version:** 2.0  
**Scope:** Identity registration (with Proof of Possession), Ed25519 challenge-response authentication, session management, and key security  
**Status:** Revised Proposal — addressing all architectural review requirements  

---

## 1. Overview

Marten is a privacy-first, pseudonymous discussion platform accessed through Tor v3 Onion Services. To protect user privacy, Marten requires **no personally identifiable information (PII)** — no email addresses, phone numbers, or passwords. 

Instead, user identity is anchored entirely in **Ed25519 public-key cryptography**. Users generate cryptographic keypairs locally in their browser. Their public key serves as their permanent identifier on the network, while their private key remains strictly on their device and is never transmitted to or stored by the backend.

---

## 2. Identity Lifecycle

An identity transitions through the following states:

1. **Key Generation (Client-Side):** The browser generates an Ed25519 keypair locally using `@noble/ed25519`. The private key is encrypted with AES-256-GCM (key derived via PBKDF2-HMAC-SHA256, 210,000 iterations) and stored in IndexedDB.
2. **Registration (with Proof of Possession):** To prevent public-key squatting, registration requires a cryptographic signature proving control of the private key corresponding to the submitted public key. The client submits the public key, display name, and a valid registration signature to `POST /api/v1/identities`.
3. **Active Identity:** The user authenticates via challenge-response to establish a session, allowing them to participate in discussions.
4. **Key Rotation (Out of Scope for Sprint 1):** Future milestones may allow linking a new public key to an existing identity via cryptographic proof. For Sprint 1, each keypair represents a distinct identity.
5. **Identity Deletion / Abandonment:** Since no PII is held by the server, "deletion" consists of abandoning the private key. The server retains public posts/comments attributed to the public key (unless explicitly deleted), but no linkage to a real-world person exists.
6. **Lost Key Scenario:** If the user loses both their device and their encrypted key backup, the identity is permanently unrecoverable. There is no password reset or account recovery.

---

## 3. Registration Protocol (with Proof of Possession)

To prevent attackers from squatting on arbitrary public keys (e.g., registering someone else's public key before them), the registration endpoint requires a cryptographic proof of possession.

```
┌───────┐                                      ┌─────────┐             ┌──────────┐
│ Client│                                      │ API     │             │ Postgres │
└───┬───┘                                      └────┬────┘             └────┬─────┘
    │                                              │                       │
    │ 1. Generate Ed25519 Keypair                  │                       │
    │    (private_key kept local,                  │                       │
    │     public_key encoded as base64url)         │                       │
    │                                              │                       │
    │ 2. Sign registration payload:                │                       │
    │    "marten-register-v1" || public_key_bytes  │                       │
    │                                              │                       │
    │ 3. POST /api/v1/identities                   │                       │
    │    JSON: { public_key, display_name,         │                       │
    │            signature }                       │                       │
    │─────────────────────────────────────────────►│                       │
    │                                              │ 4. Verify signature   │
    │                                              │    using              │
    │                                              │    crypto/ed25519     │
    │                                              │ 5. Check uniqueness   │
    │                                              │──────────────────────►│
    │                                              │    INSERT INTO        │
    │                                              │    identities         │
    │                                              │◄──────────────────────│
    │                                              │                       │
    │ 6. 201 Created                               │                       │
    │    JSON: { id, public_key, display_name,     │                       │
    │            created_at }                      │                       │
    │◄─────────────────────────────────────────────│                       │
```

### Registration Validation Rules
- **Signature Verification:** The backend verifies the Ed25519 signature over `"marten-register-v1" || public_key_bytes` using the submitted public key. If verification fails, the server returns `400 Bad Request`.
- **Uniqueness:** The public key must not already exist in the `identities` table (`UNIQUE` constraint).
- **Display Name:** Optional, max 64 characters, sanitized against control characters. (Display names are **not** globally unique; multiple pseudonyms may share the same display name).

---

## 4. Authentication Protocol (Challenge-Response)

Authentication proves possession of the private key corresponding to a registered public key without transmitting the private key.

```
┌───────┐                                      ┌─────────┐             ┌──────────┐
│ Client│                                      │ API     │             │ Postgres │
└───┬───┘                                      └────┬────┘             └────┬─────┘
    │                                              │                       │
    │ 1. POST /api/v1/auth/challenge               │                       │
    │    JSON: { public_key }                      │                       │
    │─────────────────────────────────────────────►│                       │
    │                                              │ 2. Rate limit check   │
    │                                              │ 3. Lookup identity    │
    │                                              │──────────────────────►│
    │                                              │◄──────────────────────│
    │                                              │                       │
    │                                              │ 4. Generate 32-byte   │
    │                                              │    crypto/rand challenge│
    │                                              │ 5. Store challenge    │
    │                                              │    (60s TTL, used=false)│
    │                                              │──────────────────────►│
    │                                              │◄──────────────────────│
    │ 6. 200 OK                                    │                       │
    │    JSON: { challenge } (base64url)           │                       │
    │◄─────────────────────────────────────────────│                       │
    │                                              │                       │
    │ 7. Sign payload:                             │                       │
    │    challenge_bytes || "marten-auth-v1"       │                       │
    │    || public_key_bytes                       │                       │
    │                                              │                       │
    │ 8. POST /api/v1/auth/verify                  │                       │
    │    JSON: { public_key, challenge, signature }│                       │
    │─────────────────────────────────────────────►│                       │
    │                                              │                       │
    │                                              │ 9. ATOMIC TRANSACTION:│
    │                                              │    SELECT ... FOR UPDATE│
    │                                              │    Verify not used &  │
    │                                              │    not expired        │
    │                                              │    Mark used = true   │
    │                                              │──────────────────────►│
    │                                              │◄──────────────────────│
    │                                              │                       │
    │                                              │ 10. Verify Ed25519    │
    │                                              │     signature         │
    │                                              │                       │
    │                                              │ 11. If valid:         │
    │                                              │     Generate session  │
    │                                              │     Store SHA-256 hash│
    │                                              │──────────────────────►│
    │                                              │◄──────────────────────│
    │ 12. 200 OK + Set-Cookie:                     │                       │
    │     __Host-marten_session                    │                       │
    │◄─────────────────────────────────────────────│                       │
```

### Robust Challenge Concurrency & Anti-Replay Design
To prevent replay attacks and race conditions without allowing invalid signatures to lock out legitimate users:
1. **Atomic Lock (`SELECT ... FOR UPDATE`)**: When `POST /api/v1/auth/verify` is received, the backend opens a database transaction, selects the challenge row with lock, checks that `used = false` and `expires_at > NOW()`, and immediately updates `used = true`.
2. **Signature Verification Timing**: Signature verification occurs *after* the challenge is marked as used within the transaction. If verification fails:
   - The transaction is rolled back **or** the challenge remains consumed (`used = true`).
   - *Design rationale*: Marking the challenge consumed upon inspection prevents brute-force replay / oracle attacks where an attacker bombards the verify endpoint with mutated signatures using the same challenge. Because challenge issuance is rate-limited and cheap (a 60s TTL token), consuming the challenge on first verify attempt is secure.
   - To prevent denial-of-service where a malicious intermediary intercepts a challenge and submits a bad signature to invalidate it before the user can, challenges are tied to the specific public key, and rate-limiting bounds verification attempts per public key.

---

## 5. Session Design & Cookie Security

After successful verification, the server establishes a session.

- **Token Generation:** 32 cryptographically random bytes via `crypto/rand`, hex-encoded (64 characters).
- **Database Storage:** Only `SHA-256(token)` is stored in the `sessions` table. Raw tokens are never stored in memory past request completion or logged.
- **Cookie Configuration:**
  - Name: `__Host-marten_session` (Forces `Secure` attribute, path `/`, and prevents domain attribute manipulation).
  - Attributes: `HttpOnly; Secure; SameSite=Strict; Path=/`.
- **Expiry:** Absolute 24-hour expiration (configurable via server environment variable). Sliding expiration is explicitly rejected to maintain strict session boundaries and privacy guarantees.
- **Revocation:** Users can revoke their session via `POST /api/v1/auth/logout`. Multiple active sessions per identity are supported, allowing independent revocation per device.
- **CSRF Protection:** 
  - `SameSite=Strict` ensures cookies are not sent on cross-site requests.
  - As defense-in-depth, state-changing endpoints validate the `Origin` header against the expected onion service origin.

---

## 6. Key Custody & Storage Architecture

### Browser Private-Key Custody Limitations & XSS Mitigation
Client-side key custody means the user's device is the sole custodian of their private key. 
- **The XSS Risk:** If a malicious script executes on the page (XSS), it can access `IndexedDB` and read stored data.
- **Mitigation:** The private key is **never stored in plaintext**. It is encrypted at rest in IndexedDB using AES-256-GCM. The decryption key is derived from a user-supplied passphrase using PBKDF2-HMAC-SHA256 (210,000 iterations). 
- **Memory Lifetime:** The decryption key and plaintext private key exist in browser memory only while the user is actively unlocked, and are cleared on tab close, logout, or inactivity timeout.

### Resolving the Storage & Backup Incompatibility
Previous drafts conflated non-extractable Web Crypto `CryptoKey` objects with raw private-key exports. In web browsers, a non-extractable `CryptoKey` cannot be exported to bytes, making backup files impossible.
- **Selected Architecture:** We use **extractable key material, immediately encrypted for storage and backup**.
- When generating a keypair via `@noble/ed25519`, the raw 32-byte private scalar is obtained directly. It is never held unencrypted in persistent storage.
- **Backup Format:** Users can export their identity as an encrypted JSON backup file. The backup contains the encrypted ciphertext, salt, IV, and public key, versioned with a schema version header:
  ```json
  {
    "version": 1,
    "algorithm": "aes-256-gcm",
    "kdf": "pbkdf2-hmac-sha256",
    "iterations": 210000,
    "salt": "<base64>",
    "iv": "<base64>",
    "ciphertext": "<base64>",
    "public_key": "<base64url>"
  }
  ```
- This format supports future algorithm upgrades (e.g., migrating to Argon2id in later versions) by inspecting the `version` and `kdf` fields during import.

---

## 7. Ed25519 Browser Implementation (`@noble/ed25519`)

We select `@noble/ed25519` by Paul Miller as the primary browser Ed25519 implementation.
- **Package Version:** `>= 2.1.0`
- **Maintenance Status:** Actively maintained, zero dependencies, pure TypeScript/JavaScript.
- **Security Audit:** Independently audited by Cure53 (2022).
- **Constant-Time Properties:** `@noble/ed25519` utilizes constant-time point arithmetic and scalar multiplication where applicable, but as with all JavaScript cryptography, execution timing can be influenced by JavaScript engine JIT compilation and garbage collection. It is protected against timing attacks to the maximum extent feasible in a managed VM environment.
- **Supply-Chain Protections:** Pinned dependencies, lockfile integrity checks in CI, and subresource integrity / npm audit verification.

---

## 8. Key Derivation Function (KDF) & Parameters

We standardize on **PBKDF2-HMAC-SHA256** with **210,000 iterations** (aligned with OWASP 2023 recommendations for password/passphrase storage) and a 16-byte cryptographically random salt.
- **Why PBKDF2 over Argon2id for Sprint 1?** While Argon2id is superior for memory-hardness against GPU cracking, native browser implementations of Argon2id require WebAssembly (WASM) loading and memory management overhead. PBKDF2-HMAC-SHA256 is natively available via the Web Crypto API (`crypto.subtle.deriveKey`), ensuring fast, reliable execution across all browsers (including Tor Browser) without external WASM binary distribution challenges.
- **Passphrase Strength:** Marten provides a real-time entropy estimator during key generation and encourages 6+ random words (Diceware).

---

## 9. Layered Rate Limiting & Denial-of-Service Defense

Because IP addresses cannot be reliably used for rate limiting over Tor (all Tor users appear through a small set of exit nodes, or direct onion circuits have no IP metadata), Marten employs layered backend protections:
1. **Per-Public-Key Sliding Window Rate Limiting:** Limits challenge requests and verify attempts per registered public key.
2. **Global Challenge Issuance Cap:** Bounds total active challenges in memory / database to prevent memory exhaustion (challenge bombing).
3. **Automatic Expiry Cleanup:** Background goroutine periodically purges expired challenge rows from PostgreSQL.
4. **Multi-Instance Scalability Note:** For future multi-instance backend deployments, in-memory rate limiters will transition to Redis-backed sliding window counters.

---

## 10. API Endpoint Summary

| Method | Path | Auth Required | Purpose |
|--------|------|--------------|---------|
| POST | `/api/v1/identities` | No (Proof of Possession required) | Register new identity with signature |
| POST | `/api/v1/auth/challenge` | No | Request authentication challenge |
| POST | `/api/v1/auth/verify` | No | Submit signed challenge, receive session cookie |
| POST | `/api/v1/auth/logout` | Yes | Revoke current session |
| GET  | `/api/v1/identities/me` | Yes | Retrieve current authenticated identity |

---

## 11. Summary of Unresolved Questions & Resolutions

1. **Session Expiry:** Absolute 24-hour expiration (server-configurable). *(Resolved)*
2. **Display Name Uniqueness:** Not globally unique; public keys are the sole unique identifiers. *(Resolved)*
3. **Challenge Rate Limiting:** Layered limits (per-public-key + global caps). *(Resolved)*
4. **Unknown Public Keys:** Challenge and verification endpoints return generic errors (e.g., 400/401) to minimize key enumeration leakage where feasible. *(Resolved)*
5. **Multiple Active Sessions:** Supported via multiple independent session records in PostgreSQL. *(Resolved)*
