# Marten Architecture Proposal — Sprint 1: Identity and Authentication

**Version:** 3.0  
**Scope:** Identity registration (with Registration Nonce Proof of Possession), Ed25519 challenge-response authentication, session management, and key security  
**Status:** Pending Review — final security adjustments applied  

---

## 1. Overview

Marten is a privacy-first, pseudonymous discussion platform accessed through Tor v3 Onion Services. To protect user privacy, Marten requires **no personally identifiable information (PII)** — no email addresses, phone numbers, or passwords. 

Instead, user identity is anchored entirely in **Ed25519 public-key cryptography**. Users generate cryptographic keypairs locally in their browser. Their public key serves as their permanent identifier on the network, while their private key remains strictly on their device and is never transmitted to or stored by the backend.

---

## 2. Identity Lifecycle

An identity transitions through the following states:

1. **Key Generation (Client-Side):** The browser generates an Ed25519 keypair locally using `@noble/ed25519`. The private key is encrypted with AES-256-GCM (key derived via PBKDF2-HMAC-SHA256, 210,000 iterations) and stored in IndexedDB.
2. **Registration (with Nonce-Based Proof of Possession):** To prevent public-key squatting and replay attacks during registration, registration requires a two-step challenge-response protocol:
   - Client requests a registration nonce (`POST /api/v1/identities/nonce`).
   - Server generates a short-lived (60s), single-use random nonce.
   - Client signs a canonical payload containing the purpose, nonce, public key, and display name.
   - Client submits registration (`POST /api/v1/identities`).
3. **Active Identity:** The user authenticates via challenge-response to establish a session, allowing them to participate in discussions.
4. **Key Rotation (Out of Scope for Sprint 1):** Future milestones may allow linking a new public key to an existing identity via cryptographic proof. For Sprint 1, each keypair represents a distinct identity.
5. **Identity Deletion / Abandonment:** Since no PII is held by the server, "deletion" consists of abandoning the private key. The server retains public posts/comments attributed to the public key (unless explicitly deleted), but no linkage to a real-world person exists.
6. **Lost Key Scenario:** If the user loses both their device and their encrypted key backup, the identity is permanently unrecoverable. There is no password reset or account recovery.

---

## 3. Registration Protocol (Nonce-Based Proof of Possession)

To prevent replay attacks and squatting during registration:

```
┌───────┐                                      ┌─────────┐             ┌──────────┐
│ Client│                                      │ API     │             │ Postgres │
└───┬───┘                                      └────┬────┘             └────┬─────┘
    │                                              │                       │
    │ 1. POST /api/v1/identities/nonce             │                       │
    │    JSON: { public_key }                      │                       │
    │─────────────────────────────────────────────►│                       │
    │                                              │ 2. Generate 32-byte   │
    │                                              │    nonce (60s TTL)    │
    │                                              │──────────────────────►│
    │                                              │◄──────────────────────│
    │ 3. 200 OK                                    │                       │
    │    JSON: { nonce }                           │                       │
    │◄─────────────────────────────────────────────│                       │
    │                                              │                       │
    │ 4. Sign payload:                             │                       │
    │    "marten-register-v1" || nonce_bytes       │                       │
    │    || public_key_bytes || display_name       │                       │
    │                                              │                       │
    │ 5. POST /api/v1/identities                   │                       │
    │    JSON: { public_key, display_name,         │                       │
    │            nonce, signature }                │                       │
    │─────────────────────────────────────────────►│                       │
    │                                              │                       │
    │                                              │ 6. ATOMIC TRANSACTION:│
    │                                              │    SELECT ... FOR UPDATE│
    │                                              │    Verify nonce active│
    │                                              │    & mark used = true │
    │                                              │ 7. Verify Ed25519     │
    │                                              │    signature          │
    │                                              │ 8. Check uniqueness   │
    │                                              │──────────────────────►│
    │                                              │    INSERT INTO        │
    │                                              │    identities         │
    │                                              │◄──────────────────────│
    │ 9. 201 Created                               │                       │
    │    JSON: { id, public_key, display_name }    │                       │
    │◄─────────────────────────────────────────────│                       │
```

### Registration Validation Rules
- **Nonce Verification & Atomicity:** The registration nonce must be unused and unexpired. It is consumed atomically via `SELECT ... FOR UPDATE` to prevent replay.
- **Signature Verification:** The backend verifies the Ed25519 signature over `"marten-register-v1" || nonce_bytes || public_key_bytes || display_name_bytes` using the submitted public key. If verification fails, `400 Bad Request` is returned.
- **Uniqueness:** The public key must not already exist in the `identities` table (`UNIQUE` constraint).
- **Display Name:** Optional, max 64 characters, sanitized. (Display names are **not** globally unique).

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
    │ 6. 200 OK (or uniform dummy on 404)          │                       │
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

### Robust Challenge Concurrency & Invalidation Semantics
- **Atomic Consumption (`SELECT ... FOR UPDATE`)**: When `POST /api/v1/auth/verify` is received, the challenge row is locked and marked `used = true` inside a database transaction *before* signature verification.
- **Challenge Invalidation Behavior**: 
  - If a submitted signature is invalid, the challenge remains consumed (`used = true`).
  - *Design Trade-off Documented*: Consuming the challenge on any verify attempt (valid or invalid) prevents brute-force / oracle attacks where an attacker attempts to test multiple signatures against the same challenge. Because challenge issuance is rate-limited and cheap (60s TTL), consuming the challenge on first verify attempt is secure. 
  - If a malicious intermediary intercepts a challenge and submits a bad signature to invalidate it, the legitimate user simply requests a fresh challenge (`POST /api/v1/auth/challenge`). Rate-limiting per public key bounds failed-attempt rates and protects against denial of service.

### Anti-Enumeration Measures
To prevent attackers from using `POST /api/v1/auth/challenge` to harvest registered public keys:
- If an unknown public key is requested, the endpoint executes a dummy cryptographic challenge generation (or constant-time check) and returns a uniform response or generic 400 Bad Request with identical timing characteristics where practical, preventing key existence enumeration.

---

## 5. Session Design & Cookie Security

After successful verification, the server establishes a session.

- **Token Generation:** 32 cryptographically random bytes via `crypto/rand`, hex-encoded (64 characters).
- **Database Storage:** Only `SHA-256(token)` is stored in the `sessions` table. Raw tokens are never stored in memory past request completion or logged.
- **Cookie Configuration:**
  - Name: `__Host-marten_session` (Forces `Secure` attribute, path `/`, and prevents domain attribute manipulation).
  - Attributes: `HttpOnly; Secure; SameSite=Strict; Path=/`.
- **Expiry:** Absolute 24-hour expiration (configurable via server environment variable). Sliding expiration is explicitly rejected to maintain strict session boundaries and privacy guarantees.
- **Revocation:** Users can revoke their session via `POST /api/v1/auth/logout`. Multiple active sessions per identity are supported (each device holds an independent session record in the `sessions` table, allowing per-device revocation).
- **CSRF Protection:** 
  - `SameSite=Strict` ensures cookies are not sent on cross-site requests.
  - As defense-in-depth, state-changing endpoints validate the `Origin` header against the expected onion service origin.

---

## 6. Key Custody, XSS Risks & Storage Architecture

### Browser Private-Key Custody Limitations & XSS Reality
Client-side key custody means the user's device is the sole custodian of their private key. 
- **XSS Vulnerability:** Encrypted IndexedDB storage provides protection against passive data inspection or insecure storage, but **it is not complete protection against XSS**. If a malicious script executes on the page (XSS) while the user is unlocked, it can intercept signing operations, capture passphrases, or access decrypted key material in memory.
- **Memory Zeroization Limitations:** JavaScript (V8/SpiderMonkey) utilizes garbage collection and internal string/buffer copying. Consequently, JavaScript cannot guarantee secure zeroization of private-key material or passphrases in memory. Marten explicitly documents this limitation: client-side security assumes a trustworthy browser execution environment.

### Resolving the Storage & Backup Incompatibility
- **Selected Architecture:** Extractable key material, immediately encrypted at rest in IndexedDB using AES-256-GCM (key derived via PBKDF2-HMAC-SHA256, 210,000 iterations, 16-byte random salt, 12-byte IV).
- **Backup Format (Authenticated Metadata via AAD):** Users can export their identity as an encrypted JSON backup file. To protect backup metadata (preventing tampering with version, algorithm, KDF parameters, or public key), the backup structure is authenticated using **AES-GCM Additional Authenticated Data (AAD)**. The AAD string includes the version, algorithm, kdf parameters, iterations, and public key:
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
- PBKDF2 parameters (210,000 iterations) were benchmarked on representative mobile and desktop devices (executing in ~15-30ms, balancing brute-force resistance with responsive UI unlock). Argon2id via WASM was evaluated but rejected for Sprint 1 due to heavy WASM bundle distribution overhead and memory management complexity in Tor Browser environments.

---

## 7. Ed25519 Browser Implementation (`@noble/ed25519`)

We select `@noble/ed25519` by Paul Miller as the primary browser Ed25519 implementation.
- **Package Version:** `>= 2.1.0`
- **Maintenance Status:** Actively maintained, zero dependencies, pure TypeScript/JavaScript.
- **Security Audit:** Independently audited by Cure53 (2022).
- **Timing Behavior:** While `@noble/ed25519` utilizes constant-time point arithmetic where possible, execution timing in JavaScript managed runtimes can be influenced by JIT compilation and garbage collection. We do not claim absolute immunity to side-channel timing attacks in browser JavaScript.
- **Supply-Chain Protections:** Pinned dependencies, lockfile integrity checks in CI, and subresource integrity verification.

---

## 8. Layered Rate Limiting & Resource Bounds

Because IP addresses cannot be reliably used for rate limiting over Tor, Marten employs layered backend protections:
1. **Per-Public-Key Sliding Window Rate Limiting:** Enforced via in-memory sliding window counters (or Redis in multi-instance configurations) bounding challenge issuance and verification attempts per public key.
2. **Global Challenge Capacity Limits:** Bounds the total number of active, unexpired challenges stored in memory and PostgreSQL to prevent denial-of-service via challenge table bloat.
3. **Background Expiry Cleanup:** A dedicated Go background goroutine periodically deletes expired challenge rows from PostgreSQL.

---

## 9. API Endpoint Summary

| Method | Path | Auth Required | Purpose |
|--------|------|--------------|---------|
| POST | `/api/v1/identities/nonce` | No | Request short-lived registration nonce |
| POST | `/api/v1/identities` | No (Nonce POP required) | Register new identity with signature |
| POST | `/api/v1/auth/challenge` | No | Request authentication challenge (with anti-enumeration) |
| POST | `/api/v1/auth/verify` | No | Submit signed challenge (atomic TX), receive session cookie |
| POST | `/api/v1/auth/logout` | Yes | Revoke current device session |
| GET  | `/api/v1/identities/me` | Yes | Retrieve current authenticated identity |
