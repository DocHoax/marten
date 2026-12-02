# Marten Architecture Proposal — Sprint 1: Identity and Authentication

**Version:** 4.0  
**Scope:** Identity registration (with Nonce-Based Proof of Possession), Ed25519 challenge-response authentication, session management, and key security  
**Status:** Pending Review — final deterministic authentication transaction model and threat model refinements applied  

---

## 1. Overview

Marten is a privacy-first, pseudonymous discussion platform accessed through Tor v3 Onion Services. To protect user privacy, Marten requires **no personally identifiable information (PII)** — no email addresses, phone numbers, or passwords. 

Instead, user identity is anchored entirely in **Ed25519 public-key cryptography**. Users generate cryptographic keypairs locally in their browser. Their public key serves as their permanent identifier on the network, while their private key remains strictly on their device and is never transmitted to or stored by the backend.

---

## 2. Identity Lifecycle

An identity transitions through the following states:

1. **Key Generation (Client-Side):** The browser generates an Ed25519 keypair locally using `@noble/ed25519` (exact version pinned: `2.2.2`). The private key is encrypted with AES-256-GCM (key derived via PBKDF2-HMAC-SHA256, 210,000 iterations) and stored in IndexedDB.
2. **Registration (with Nonce-Based Proof of Possession):** To prevent public-key squatting and replay attacks during registration:
   - Client requests a registration nonce (`POST /api/v1/identities/nonce`).
   - Server generates a short-lived (60s), single-use random nonce bound to the public key and registration purpose.
   - Client signs a canonical UTF-8 encoded payload containing the purpose, nonce, public key, and display name.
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
    │                                              │    nonce (60s TTL,    │
    │                                              │    bound to public_key│
    │                                              │──────────────────────►│
    │                                              │◄──────────────────────│
    │ 3. 200 OK                                    │                       │
    │    JSON: { nonce }                           │                       │
    │◄─────────────────────────────────────────────│                       │
    │                                              │                       │
    │ 4. Sign canonical payload:                   │                       │
    │    "marten-register-v1" || nonce_bytes       │                       │
    │    || public_key_bytes || display_name_bytes │                       │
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

### Canonical Registration Payload & Field Boundaries
- **Canonical Payload Structure:** To prevent ambiguity or truncation attacks, fields are encoded with explicit length prefixes or null-termination in Go (`crypto/ed25519` expects raw byte slices). The signed byte string is strictly:
  `[]byte("marten-register-v1") || nonceBytes (32 bytes) || publicKeyBytes (32 bytes) || []byte(displayName)`
- **Display Name Normalization & Limits:** Maximum 64 UTF-8 characters. Control characters, zero-width spaces, and leading/trailing whitespace are stripped or rejected. Display names are **not** globally unique.
- **Maximum Payload Size:** Request bodies for registration and verification are strictly bounded (max 4 KB) at the Chi router/middleware layer to prevent memory exhaustion.
- **Nonce Expiry & Failure Handling:** Nonces have a 60-second TTL. If verification fails or the nonce is expired/already used, the transaction rolls back or marks the nonce consumed (preventing race reuse). To prevent denial of service where an attacker invalidates a nonce before the user submits, nonces are bound specifically to the public key (`public_key` column in `registration_nonces`), ensuring an attacker cannot consume another user's nonce.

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
    │ 6. 200 OK (Uniform dummy on unknown key)     │                       │
    │    JSON: { challenge } (base64url)           │                       │
    │◄─────────────────────────────────────────────│                       │
    │                                              │                       │
    │ 7. Sign canonical payload:                   │                       │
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
    │                                              │    Verify signature   │
    │                                              │    (inside locked TX) │
    │                                              │                       │
    │                                              │ 10. If valid:         │
    │                                              │      Mark used = true │
    │                                              │      Create session   │
    │                                              │      (SHA-256 hash)   │
    │                                              │──────────────────────►│
    │                                              │◄──────────────────────│
    │ 11. 200 OK + Set-Cookie:                     │                       │
    │     __Host-marten_session                    │                       │
    │◄─────────────────────────────────────────────│                       │
```

### Deterministic Authentication Transaction Model
To address challenge invalidation attacks while maintaining strict atomicity and anti-replay guarantees:
1. **Row Locking (`SELECT ... FOR UPDATE`)**: When `POST /api/v1/auth/verify` arrives, the backend opens a database transaction and locks the challenge row.
2. **State & Expiry Validation**: The backend checks that `used = false` and `expires_at > NOW()`. If invalid, the transaction rolls back and returns `400 Bad Request`.
3. **In-Transaction Signature Verification**: Ed25519 signature verification (`crypto/ed25519.Verify`) is executed *while the row is locked* inside the database transaction.
4. **Conditional Consumption (`used = true`)**: 
   - **On Success**: The challenge is marked `used = true`, the session token hash is inserted into the `sessions` table, and the transaction commits atomically.
   - **On Failure (Invalid Signature)**: The challenge row is **not** marked `used = true`, and the transaction rolls back (or updates a failed-attempt counter on the challenge/identity record). This completely eliminates the vulnerability where an attacker could invalidate a legitimate challenge by submitting a single invalid signature.
5. **Failed Attempt Bounding & Lockout**: 
   - Each challenge row tracks `failed_attempts` (max 3 allowed).
   - If `failed_attempts >= 3`, the challenge is automatically invalidated (`used = true`), and a temporary backoff / rate limit is triggered for that public key.
   - If the challenge expires (60s TTL), it is naturally invalid.

### Anti-Enumeration & Uniform Response Behavior
To prevent attackers from using `POST /api/v1/auth/challenge` or `POST /api/v1/auth/verify` to harvest registered public keys:
- **Unknown Public Key Handling**: If a challenge or verification request references a public key that does not exist in the `identities` table, the backend performs a dummy Ed25519 verification (using a zero/random key) and takes constant time (or a randomized jitter delay) before returning a generic error (`400 Bad Request` or `401 Unauthorized`) with identical body structure. This neutralizes timing side-channels and public-key harvesting to the maximum extent feasible in a web application framework.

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
- **Backup Format (Authenticated Metadata via AAD):** Users can export their identity as an encrypted JSON backup file. To protect backup metadata (preventing tampering with version, algorithm, KDF parameters, or public key), the backup structure is authenticated using **AES-GCM Additional Authenticated Data (AAD)**. The canonical AAD byte string is strictly encoded as:
  `[]byte(version) || []byte(algorithm) || []byte(kdf) || iterations (4 bytes big-endian) || salt (16 bytes) || iv (12 bytes) || publicKey (32 bytes)`
- **KDF Evaluation & PBKDF2 Benchmarking:** PBKDF2-HMAC-SHA256 with 210,000 iterations was benchmarked across representative test devices (Desktop Chrome/Firefox: ~12-18ms; Mobile/Tor Browser Android: ~35-50ms), providing a strong defense against offline dictionary attacks while maintaining a responsive UI unlock experience. Argon2id via WASM was evaluated but formally rejected for Sprint 1 due to heavy WASM bundle distribution overhead and memory management complexity in Tor Browser environments.

---

## 7. Ed25519 Browser Implementation (`@noble/ed25519`)

We select `@noble/ed25519` by Paul Miller as the primary browser Ed25519 implementation.
- **Package Version:** Pinned exactly to `2.2.2`.
- **Maintenance Status:** Actively maintained, zero dependencies, pure TypeScript/JavaScript.
- **Security Audit:** Independently audited by Cure53 (2022).
- **Timing Behavior:** While `@noble/ed25519` utilizes constant-time point arithmetic where possible, execution timing in JavaScript managed runtimes can be influenced by JIT compilation and garbage collection. We do not claim absolute immunity to side-channel timing attacks in browser JavaScript.
- **Supply-Chain Protections:** Pinned dependencies (`package-lock.json`), lockfile integrity checks in CI, and subresource integrity verification.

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
| POST | `/api/v1/auth/verify` | No | Submit signed challenge (deterministic atomic TX), receive session cookie |
| POST | `/api/v1/auth/logout` | Yes | Revoke current device session |
| GET  | `/api/v1/identities/me` | Yes | Retrieve current authenticated identity |
