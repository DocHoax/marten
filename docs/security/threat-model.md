# Threat Model: Identity and Authentication

## Overview
This threat model analyzes the security architecture of Marten's identity and authentication system (Sprint 1), covering private key management, challenge-response authentication, session handling, and server-side data storage.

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
|  | - /api/v1/identities                            |                              |
|  | - /api/v1/auth/challenge                        |                              |
|  | - /api/v1/auth/verify (crypto/ed25519.Verify)   |                              |
|  +-------------------------------------------------+                              |
|                           |                                                       |
|                           v                                                       |
|  +-------------------------------------------------+                              |
|  | PostgreSQL 17 Database                          |                              |
|  | - identities (public_key, display_name)         |                              |
|  | - challenges (challenge_bytes, expires_at)      |                              |
|  | - sessions (token_hash, identity_id)            |                              |
|  +-------------------------------------------------+                              |
+-----------------------------------------------------------------------------------+
```

---

## 2. Data Classification Table

| Data Item | Storage Location | Sensitivity | Mitigation / Protection |
|---|---|---|---|
| Ed25519 Private Key | Browser Memory (transient) / IndexedDB (encrypted) | **Critical** | Never transmitted; encrypted at rest with AES-256-GCM (PBKDF2 key derivation) |
| Passphrase | Memory (transient during unlock) | **Critical** | Never stored anywhere |
| Ed25519 Public Key | Browser + PostgreSQL `identities` table | **Public** | Intentionally public identifier |
| Auth Challenge | Browser memory + PostgreSQL `challenges` table | **Low (Ephemeral)** | Single-use, 60s TTL, purged after use |
| Session Token (Raw) | Browser Cookie (`HttpOnly`) | **High** | Never stored on server; transmitted over `.onion` only |
| Session Token Hash | PostgreSQL `sessions` table (`token_hash`) | **Medium** | SHA-256 hash stored; raw token cannot be derived from DB dump |

---

## 3. Threat Analysis & Mitigations

### 3.1 Private Key Theft
- **Description**: An attacker attempts to acquire the user's Ed25519 private key.
- **Attack Vector**: Cross-Site Scripting (XSS), physical device access, malicious browser extensions, or compromised supply chain.
- **Impact**: Full compromise of the pseudonymous identity; attacker can sign messages and authenticate as the user.
- **Mitigations**:
  - Private keys are never stored in plaintext in `localStorage` or `IndexedDB`.
  - Keys are encrypted at rest using AES-256-GCM with a user-supplied passphrase (PBKDF2-HMAC-SHA256, 210,000 iterations).
  - Private key bytes reside in browser memory only during transient signing operations and are zeroed out where possible.
- **Residual Risk**: A sophisticated XSS attack executing while the user is actively unlocked can exfiltrate the decrypted private key from memory.

### 3.2 Replay Attacks
- **Description**: An attacker intercepts a valid signed challenge and replays it to obtain a session token.
- **Attack Vector**: Network sniffing or proxy interception.
- **Impact**: Unauthorized session creation.
- **Mitigations**:
  - Challenges are cryptographically random 32-byte values generated via `crypto/rand`.
  - Challenges have a strict 60-second expiration (`expires_at`).
  - **Atomic consumption**: The server marks `used = true` in the database *before* verifying the signature, preventing concurrent or replayed use.
- **Residual Risk**: Zero within the 60-second window if atomic marking succeeds; expired challenges are rejected.

### 3.3 Challenge Interception & Cross-Protocol Signature Reuse
- **Description**: An attacker tricks a user into signing a challenge intended for another purpose or network.
- **Attack Vector**: Malicious client or man-in-the-middle.
- **Impact**: Unauthorized authentication or impersonation.
- **Mitigations**:
  - Tor v3 Onion Services provide end-to-end transport encryption, preventing network sniffing.
  - The signed payload explicitly binds the challenge, public key, and purpose string (`"marten-auth-v1"`): `challenge_bytes || "marten-auth-v1" || public_key_bytes`.
- **Residual Risk**: Negligible.

### 3.4 Duplicate Identity Registration & Squatting
- **Description**: An attacker registers a public key belonging to another user, or registers duplicate entries.
- **Attack Vector**: API flooding or race conditions during registration.
- **Impact**: Denial of identity creation for legitimate owners.
- **Mitigations**:
  - The `public_key` column in the `identities` table enforces a unique constraint (`UNIQUE`).
  - First-registration-wins rule; subsequent registration attempts with the same public key return a conflict error.
- **Residual Risk**: None for existing keys; pre-registration squatting is possible if an attacker generates a keypair first, but possession of the private key is required to authenticate.

### 3.5 Session Theft
- **Description**: An attacker steals an active session token.
- **Attack Vector**: XSS or insecure transport.
- **Impact**: Impersonation of the active user session.
- **Mitigations**:
  - Session cookies are configured with `HttpOnly` (inaccessible to JavaScript XSS) and `SameSite=Strict`.
  - Raw session tokens are never stored in the database; only their SHA-256 hashes (`token_hash`) are persisted.
  - Transport is exclusively over Tor v3 Onion Services.
- **Residual Risk**: Advanced memory scraping or local proxy compromise.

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
- **Residual Risk**: None under standard modern browser enforcement of `SameSite=Strict`.

### 3.8 Brute Force & Enumeration
- **Description**: An attacker attempts to guess session tokens or enumerate registered identities.
- **Attack Vector**: Automated endpoint scanning.
- **Impact**: Account takeover or user enumeration.
- **Mitigations**:
  - Session tokens are 32 random bytes (256 bits of entropy), making brute-force mathematically infeasible ($2^{256}$ space).
  - Challenge issuance for unknown public keys returns generic errors or 404s without leaking sensitive metadata.
- **Residual Risk**: Resource exhaustion via challenge bombing (mitigated by short TTL and cleanup).

### 3.9 Database Compromise
- **Description**: An attacker gains read access to the PostgreSQL database.
- **Attack Vector**: SQL injection, server seizure, or credential leak.
- **Impact**: Exposure of stored records.
- **Mitigations**:
  - **No private keys are stored** in the database.
  - **No raw session tokens are stored** (only SHA-256 hashes).
  - Public keys and display names are public by nature.
- **Residual Risk**: Exposure of public keys and session hashes (which cannot be reversed to raw tokens).

### 3.10 Malicious or Compromised Client
- **Description**: The browser environment is fundamentally untrusted (compromised OS or malicious browser build).
- **Attack Vector**: Memory dumping or keylogger.
- **Impact**: Private key exfiltration.
- **Mitigations**:
  - A fully compromised client environment is an unmitigable threat in client-side cryptography. Marten documents this assumption clearly.
- **Residual Risk**: High if the underlying user device is compromised.

### 3.11 Timing Attacks
- **Description**: An attacker measures signature verification response times to infer valid keys or signatures.
- **Attack Vector**: Statistical timing analysis.
- **Impact**: Cryptographic weakening.
- **Mitigations**:
  - Go's standard library `crypto/ed25519.Verify` utilizes constant-time comparison routines for signature verification.
- **Residual Risk**: None.

---

## 4. Security Assumptions
1. The user's local operating system and browser runtime are free from active malware, keyloggers, and memory scrapers.
2. The Tor network and Tor v3 Onion Service cryptography provide confidentiality and integrity in transit.
3. PostgreSQL access is strictly restricted to the internal backend application network.
