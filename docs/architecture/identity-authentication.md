# Marten Architecture Proposal — Sprint 1: Identity and Authentication

**Version:** 1.0  
**Scope:** Identity registration, Ed25519 challenge-response authentication, session management  
**Status:** Proposal — pending review before Stage 2 implementation

---

## 1. Overview

Marten is a privacy-first, pseudonymous discussion platform accessed through Tor v3 Onion Services. To protect user privacy, Marten requires **no personally identifiable information (PII)** — no email addresses, phone numbers, or passwords. 

Instead, user identity is anchored entirely in **Ed25519 public-key cryptography**. Users generate cryptographic keypairs locally in their browser. Their public key serves as their permanent identifier on the network, while their private key remains strictly on their device and is never transmitted to or stored by the backend.

---

## 2. Identity Lifecycle

An identity transitions through the following states:

1. **Key Generation (Client-Side):** The browser generates an Ed25519 keypair locally using `@noble/ed25519` (or Web Crypto where supported). The private key is encrypted with AES-256-GCM using a user-supplied passphrase and stored in IndexedDB.
2. **Registration:** The client sends the public key and an optional display name to the backend (`POST /api/v1/identities`). The server records the public key and issues an identity ID.
3. **Active Identity:** The user authenticates via challenge-response to establish a session, allowing them to participate in discussions.
4. **Key Rotation (Out of Scope for Sprint 1):** Future milestones may allow linking a new public key to an existing identity via cryptographic proof. For Sprint 1, each keypair represents a distinct identity.
5. **Identity Deletion / Abandonment:** Since no PII is held by the server, "deletion" consists of abandoning the private key. The server retains public posts/comments attributed to the public key (unless explicitly deleted), but no linkage to a real-world person exists.
6. **Lost Key Scenario:** If the user loses both their device and their encrypted key backup, the identity is permanently unrecoverable. There is no password reset or account recovery.

---

## 3. Registration Protocol

```
┌───────┐                                      ┌─────────┐             ┌──────────┐
│ Client│                                      │ API     │             │ Postgres │
└───┬───┘                                      └────┬────┘             └────┬─────┘
    │                                              │                       │
    │ 1. Generate Ed25519 Keypair                  │                       │
    │    (private_key kept local,                  │                       │
    │     public_key encoded as base64url)         │                       │
    │                                              │                       │
    │ 2. POST /api/v1/identities                   │                       │
    │    JSON: { public_key, display_name }       │                       │
    │─────────────────────────────────────────────►│                       │
    │                                              │ 3. Validate key format│
    │                                              │    & uniqueness       │
    │                                              │──────────────────────►│
    │                                              │    INSERT INTO        │
    │                                              │    identities         │
    │                                              │◄──────────────────────│
    │                                              │                       │
    │ 4. 201 Created                               │                       │
    │    JSON: { id, public_key, display_name,     │                       │
    │            created_at }                      │                       │
    │◄─────────────────────────────────────────────│                       │
    │                                              │                       │
```

### Server Validation Rules
- **Public Key Format:** Must be exactly 32 bytes when decoded from base64url.
- **Uniqueness:** The public key must not already exist in the `identities` table (`UNIQUE` constraint).
- **Display Name:** Optional, max 64 characters, sanitized against control characters.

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
    │                                              │ 2. Lookup identity    │
    │                                              │──────────────────────►│
    │                                              │◄──────────────────────│
    │                                              │                       │
    │                                              │ 3. Generate 32-byte   │
    │                                              │    crypto/rand challenge│
    │                                              │ 4. Store challenge    │
    │                                              │    (60s TTL, used=false)│
    │                                              │──────────────────────►│
    │                                              │◄──────────────────────│
    │ 5. 200 OK                                    │                       │
    │    JSON: { challenge } (base64url)           │                       │
    │◄─────────────────────────────────────────────│                       │
    │                                              │                       │
    │ 6. Sign payload:                             │                       │
    │    challenge_bytes || "marten-auth-v1"       │                       │
    │    || public_key_bytes                       │                       │
    │                                              │                       │
    │ 7. POST /api/v1/auth/verify                  │                       │
    │    JSON: { public_key, challenge, signature }│                       │
    │─────────────────────────────────────────────►│                       │
    │                                              │                       │
    │                                              │ 8. ATOMIC OPERATION:  │
    │                                              │    UPDATE challenges  │
    │                                              │    SET used = true    │
    │                                              │    WHERE challenge = ?│
    │                                              │    AND used = false   │
    │                                              │    AND expires_at > NOW│
    │                                              │──────────────────────►│
    │                                              │◄──────────────────────│
    │                                              │   (If 0 rows updated: │
    │                                              │    reject as 401)     │
    │                                              │                       │
    │                                              │ 9. Verify Ed25519     │
    │                                              │    signature using    │
    │                                              │    crypto/ed25519     │
    │                                              │                       │
    │                                              │ 10. Generate 32-byte  │
    │                                              │     random token,     │
    │                                              │     store SHA-256 hash│
    │                                              │──────────────────────►│
    │                                              │◄──────────────────────│
    │ 11. 200 OK + Set-Cookie:                     │                       │
    │     marten_session=<token>; HttpOnly;        │                       │
    │     SameSite=Strict                          │                       │
    │◄─────────────────────────────────────────────│                       │
    │                                              │                       │
```

---

## 5. Session Design

- **Token Generation:** 32 cryptographically random bytes generated via `crypto/rand`, hex-encoded (64 characters).
- **Server Storage:** Only `SHA-256(token)` is stored in the `sessions` table. The raw token is never persisted server-side.
- **Cookie Attributes:** `HttpOnly; SameSite=Strict`. Note: `Secure` is omitted because Tor Browser treats `.onion` origins as secure contexts inherently, and omitting `Secure` avoids cookie rejection issues in certain Tor Browser configurations.
- **Expiry:** Absolute 24-hour expiration from creation time.
- **Revocation:** Deleting the session row from the database (e.g., on logout).
- **CSRF Protection:** `SameSite=Strict` completely prevents cross-site request forgery, as cookies are omitted from all cross-origin requests. Additionally, state-changing endpoints enforce `Content-Type: application/json`.

---

## 6. Purpose String Rationale

The signed payload includes a fixed purpose string: `"marten-auth-v1"`.

**Rationale:** Including a context-specific purpose string prevents **cross-protocol signature reuse attacks**. Without it, an attacker who obtains a signature intended for authentication could potentially replay it in another context (e.g., signing a post or vote) if the signing mechanisms overlap.

---

## 7. Public Key Encoding

- **Encoding Format:** Base64url (RFC 4648 Section 5, without padding).
- **Binary Length:** Exactly 32 bytes (raw Ed25519 public key).
- **Rationale:** Base64url is URL-safe, compact, avoids escaping issues in JSON payloads, and is natively supported by modern browsers (`btoa` / `Uint8Array` conversions) and Go (`encoding/base64`). No PEM headers are used for API payloads.

---

## 8. API Endpoint Summary

| Method | Path | Auth Required | Purpose |
|--------|------|--------------|---------|
| `POST` | `/api/v1/identities` | No | Register new public key and display name |
| `POST` | `/api/v1/auth/challenge` | No | Request 60-second authentication challenge |
| `POST` | `/api/v1/auth/verify` | No | Submit signed challenge, receive session cookie |
| `POST` | `/api/v1/auth/logout` | Yes | Revoke current session and clear cookie |
| `GET` | `/api/v1/identities/me` | Yes | Return current authenticated identity details |

---

## 9. Browser-Side Ed25519

- **Web Crypto API Status:** Ed25519 was added to the Web Crypto specification and is supported in Chrome 113+, Firefox 130+, and Safari 17+. However, Tor Browser (based on Firefox ESR) may lag behind on native Web Crypto Ed25519 support.
- **Selected Library:** `@noble/ed25519` (by Paul Miller).
- **Rationale:** Pure JavaScript, audited, zero dependencies, constant-time arithmetic, and guaranteed to work across all browsers including Tor Browser. It serves as the primary implementation for Sprint 1.

---

## 10. Private Key Storage & Backup

- **Storage:** Encrypted at rest in IndexedDB using AES-256-GCM. The encryption key is derived from a user-supplied passphrase using PBKDF2 (SHA-256, 100,000 iterations, 16-byte random salt).
- **Backup Flow:** Users can export an encrypted backup string (`base64(salt || nonce || ciphertext)`) to save on their device.
- **Recovery Flow:** Users import the backup string and enter their passphrase to restore the key into IndexedDB on a new device.

---

## 11. Compatibility Notes

- **Tor Browser / Onion Services:** `.onion` origins are treated as secure contexts by browsers, enabling secure cookie handling and cryptographic APIs without requiring TLS certificates.
- **Clock Drift:** Challenge TTL is 60 seconds. Server time is authoritative; client clock skew beyond a few seconds could cause authentication failures, mitigated by generous tolerance or client sync indicators if needed.

---

## 12. Unresolved Decisions Requiring Approval

1. **Session Expiry:** Absolute 24-hour expiry vs. sliding expiry. (Recommendation: Absolute 24h for enhanced privacy and clear revocation semantics).
2. **Display Name Uniqueness:** Should display names be globally unique? (Recommendation: No uniqueness constraint. Multiple users can share a display name; identity is uniquely determined by the public key).
3. **Rate Limiting:** How to limit challenge generation without IP-based tracking (which is ineffective over Tor). (Recommendation: Per-public-key rate limiting).
4. **Multiple Sessions:** Allow an identity to have multiple active sessions simultaneously across devices? (Recommendation: Yes, via multiple rows in the `sessions` table).
