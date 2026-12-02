# Threat Model: Identity and Authentication

## Overview
This threat model analyzes the security architecture of Marten's identity and authentication system (Sprint 1), covering private key management, registration nonce-based proof of possession, challenge-response authentication, session handling, and server-side data storage. Residual risks are honestly and explicitly documented without claiming complete elimination of attack vectors.

---

## 1. Trust Boundary Diagram

```
+-----------------------------------------------------------------------------------+
| USER DEVICE (Browser / Tor Browser)                                               |
|                                                                                   |
|  +--------------------+      +--------------------+      +---------------------+  |
|  | Web Client (React) | <--> | Passphrase         | <--> | IndexedDB           |  |
|  | (@noble/ed25519)   |      | (AES-256-GCM)      |      | (Encrypted Blob)    |  |
|  +--------------------+      +--------------------+      +---------------------+  |
+------------------------------------------|----------------------------------------+
                                           | Tor v3 Onion Routing (E2E Encrypted)
                                           v
+-----------------------------------------------------------------------------------+
| INFRASTRUCTURE / BACKEND                                                          |
|                                                                                   |
|  +-------------------------------------------------+                              |
|  | Nginx Reverse Proxy                             |                              |
|  +-------------------------------------------------+                              |
|                           |                                                       |
|                           v                                                       |
|  +-------------------------------------------------+                              |
|  | Go Backend API (Chi Router)                     |                              |
|  | - /api/v1/identities/nonce                      |                              |
|  | - /api/v1/identities (Nonce POP verification)   |                              |
|  | - /api/v1/auth/challenge (Anti-enumeration)     |                              |
|  | - /api/v1/auth/verify (Deterministic Atomic TX) |                              |
|  +-------------------------------------------------+                              |
|                           |                                                       |
|                           v                                                       |
|  +-------------------------------------------------+                              |
|  | PostgreSQL 17 Database                          |                              |
|  | - identities (public_key, display_name)         |                              |
|  | - registration_nonces (nonce, expires_at, used) |                              |
|  | - challenges (challenge_bytes, expires_at, used)|                              |
|  | - sessions (token_hash, identity_id)            |                              |
|  +-------------------------------------------------+                              |
+-----------------------------------------------------------------------------------+
```

---

## 2. Data Classification Table

| Data Item | Storage Location | Sensitivity | Mitigation / Protection |
|---|---|---|---|
| Ed25519 Private Key | Browser Memory (transient) / IndexedDB (encrypted) | **Critical** | Never transmitted; encrypted at rest with AES-256-GCM (PBKDF2-HMAC-SHA256, 210,000 iterations) |
| Passphrase | Memory (transient during unlock) | **Critical** | Never stored anywhere |
| Ed25519 Public Key | Browser + PostgreSQL `identities` table | **Public** | Intentionally public identifier |
| Registration Nonce | Browser memory + PostgreSQL `registration_nonces` table | **Low (Ephemeral)** | Single-use, 60s TTL, bound to public key, tracks `failed_attempts` |
| Registration Signature | Ephemeral during registration request | **Medium** | Verified against strict canonical binary payload (Unicode NFC normalized) |
| Auth Challenge | Browser memory + PostgreSQL `challenges` table | **Low (Ephemeral)** | Single-use, 60s TTL, bound to public key, consumed conditionally via deterministic atomic transaction (`failed_attempts < 3`) |
| Session Token (Raw) | Browser Cookie (`__Host-marten_session`, `HttpOnly`, `Secure`, `SameSite=Strict`) | **High** | Never stored on server; transmitted over `.onion` only |
| Session Token Hash | PostgreSQL `sessions` table (`token_hash`) | **Medium** | SHA-256 hash stored; raw token cannot be derived from DB dump |

---

## 3. Threat Analysis & Mitigations

### 3.1 Private Key Theft & Active XSS Exposure
- **Description**: An attacker attempts to acquire the user's Ed25519 private key.
- **Attack Vector**: Cross-Site Scripting (XSS), physical device access, malicious browser extensions, or compromised supply chain.
- **Impact**: Full compromise of the pseudonymous identity; attacker can sign messages and authenticate as the user.
- **Mitigations**:
  - Private keys are never stored in plaintext in `localStorage` or `IndexedDB`.
  - Keys are encrypted at rest using AES-256-GCM with a user-supplied passphrase (PBKDF2-HMAC-SHA256, 210,000 iterations).
  - Private key bytes reside in browser memory only during transient signing operations.
- **Residual Risk**: **High.** Encrypted storage provides protection against passive data inspection at rest and offline brute-forcing (dependent on passphrase strength), but **it does not protect against active XSS**. A malicious script executing while the user is unlocked can intercept signing operations or exfiltrate decrypted keys from memory. Client-side security assumes a trustworthy browser runtime.

### 3.2 Public-Key Registration Squatting & Replay (Nonce-Based POP)
- **Description**: An attacker registers a public key belonging to another user or replays a registration request.
- **Attack Vector**: API request to `POST /api/v1/identities` without proof of possession or via replayed signature.
- **Impact**: Unauthorized identity registration or squatting.
- **Mitigations**:
  - Registration requires a single-use registration nonce issued via `POST /api/v1/identities/nonce` (60s TTL, bound specifically to the target public key).
  - The client normalizes display names (Unicode NFC) and signs a strict canonical binary payload: `domain || nonce || public_key || display_name`.
  - The server atomically checks and consumes the nonce via `SELECT ... FOR UPDATE` and verifies the Ed25519 signature before inserting the identity.
- **Residual Risk**: Low. Nonces are bound to specific public keys, preventing an attacker from consuming another user's registration nonce. If signature verification fails, nonce consumption is rolled back (not permanently burned), while a separate bounded counter tracks `failed_attempts` (max 3 allowed) to limit brute-force attacks.

### 3.3 Replay Attacks & Challenge Verification Concurrency
- **Description**: An attacker intercepts a valid signed challenge or attempts concurrent reuse.
- **Attack Vector**: Network sniffing or race conditions.
- **Impact**: Unauthorized session creation or challenge manipulation.
- **Mitigations**:
  - Challenges are cryptographically random 32-byte values generated via `crypto/rand`.
  - Challenges have a strict 60-second expiration (`expires_at`).
  - **Deterministic Atomic Transaction**: Challenge verification locks the row (`SELECT ... FOR UPDATE`), verifies state, expiry, and signature inside the transaction, and marks `used = true` only upon successful verification. Failed signatures increment a `failed_attempts` counter (max 3 allowed) without premature consumption, protecting against brute-force while preventing malicious denial-of-service challenge invalidation.
- **Residual Risk**: Moderate. An active intermediary who intercepts a challenge could submit up to 3 invalid signatures to lock out the challenge (`failed_attempts >= 3`), forcing the legitimate user to request a fresh challenge. Rate limiting per public key bounds this risk.

### 3.4 Challenge Interception & Cross-Protocol Signature Reuse
- **Description**: An attacker tricks a user into signing a challenge intended for another purpose or network.
- **Attack Vector**: Malicious client or man-in-the-middle.
- **Impact**: Unauthorized authentication or impersonation.
- **Mitigations**:
  - Tor v3 Onion Services provide end-to-end transport encryption, preventing network sniffing.
  - The signed payload explicitly binds the challenge, public key, and purpose string (`"marten-auth-v1"`): `challenge_bytes || "marten-auth-v1" || public_key_bytes`.
- **Residual Risk**: Low.

### 3.5 Session Theft & Cookie Security
- **Description**: An attacker steals an active session token.
- **Attack Vector**: XSS, network interception, or CSRF.
- **Impact**: Impersonation of the active user session.
- **Mitigations**:
  - Session cookies use the `__Host-` prefix (`__Host-marten_session`), forcing `Secure`, `Path=/`, and disallowing `Domain` attribute manipulation.
  - Cookies are configured with `HttpOnly` and `SameSite=Strict`.
  - Raw session tokens are never stored in the database; only their SHA-256 hashes (`token_hash`) are persisted.
  - Transport is exclusively over Tor v3 Onion Services.
- **Residual Risk**: Moderate under active XSS. While `HttpOnly` prevents direct JavaScript cookie reading via `document.cookie`, an active XSS execution can issue `fetch` requests carrying the authenticated session cookie. `SameSite=Strict` and onion isolation mitigate cross-site risks, but XSS remains a severe threat.

### 3.6 Session Fixation
- **Description**: An attacker forces a user to authenticate using a pre-determined session token.
- **Attack Vector**: Setting cookie values prior to login.
- **Impact**: Attacker can hijack the post-authentication session.
- **Mitigations**:
  - Session tokens are generated entirely server-side using `crypto/rand` upon successful challenge verification. Pre-existing client cookies are ignored.
- **Residual Risk**: None.

### 3.7 CSRF (Cross-Site Request Forgery)
- **Description**: A malicious site forces an authenticated browser to make state-changing requests to Marten.
- **Attack Vector**: Cross-origin form submission or fetch.
- **Impact**: Unauthorized actions performed on behalf of the user.
- **Mitigations**:
  - `SameSite=Strict` cookie attribute ensures cookies are never sent on cross-site requests.
  - Marten operates exclusively on Tor v3 Onion Services, isolating origin contexts.
  - As defense-in-depth, state-changing endpoints validate the `Origin` header.
- **Residual Risk**: Low. While `SameSite=Strict` and `.onion` origin isolation provide robust defense, browser edge-cases or future proxy extensions could theoretically introduce cross-origin exposure; hence CSRF risk is bounded and mitigated rather than mathematically zero.

### 3.8 Brute Force, Enumeration & Denial of Service
- **Description**: An attacker attempts to guess session tokens, enumerate registered identities via challenge requests, or exhaust server resources via challenge bombing.
- **Attack Vector**: Automated endpoint scanning or high-frequency challenge requests.
- **Impact**: Resource exhaustion or account enumeration.
- **Mitigations**:
  - Session tokens are 32 random bytes (256 bits of entropy), making brute-force mathematically infeasible.
  - Challenge issuance endpoints implement anti-enumeration measures (uniform responses / dummy verification paths for unknown public keys).
  - Layered rate limiting (per-public-key limits + global challenge capacity caps) and background cleanup goroutines protect against challenge bombing.
- **Residual Risk**: Low, but distributed denial of service remains a general infrastructural challenge inherent to web services.

### 3.9 Database Compromise
- **Description**: An attacker gains read access to the PostgreSQL database.
- **Attack Vector**: SQL injection, server seizure, or credential leak.
- **Impact**: Exposure of stored records.
- **Mitigations**:
  - **No private keys are stored** in the database.
  - **No raw session tokens are stored** (only SHA-256 hashes).
  - Public keys and display names are public by nature.
- **Residual Risk**: Exposure of public keys and session hashes (which cannot be reversed to raw tokens).

### 3.10 Timing Side-Channels
- **Description**: An attacker measures signature verification response times to infer valid keys or signatures.
- **Attack Vector**: Statistical timing analysis.
- **Impact**: Cryptographic weakening.
- **Mitigations**:
  - Go's standard library `crypto/ed25519.Verify` utilizes constant-time comparison routines for signature verification.
  - Dummy verification paths mitigate timing leaks for unknown public keys.
- **Residual Risk**: Low. While constant-time primitives protect internal verification loops, application-layer branching and Tor network jitter mean micro-timing cannot be completely guaranteed against a highly privileged network adversary.

---

## 4. Security Assumptions
1. The user's local operating system and browser runtime are free from active malware, keyloggers, and memory scrapers.
2. The Tor network and Tor v3 Onion Service cryptography provide confidentiality and integrity in transit.
3. PostgreSQL access is strictly restricted to the internal backend application network.
