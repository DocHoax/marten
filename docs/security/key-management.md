# Key Management Specification: Client-Side Ed25519 Custody & Storage

**Version:** 2.0  
**Scope:** Key generation, passphrase-encrypted storage, versioned backup/recovery, and multi-device revocation  

---

## 1. Overview

Marten identities are Ed25519 keypairs generated entirely client-side. The private key never leaves the browser. The server stores only the public key. This document specifies how private keys are generated, encrypted at rest, backed up, and recovered.

---

## 2. Key Generation

- **Algorithm:** Ed25519 (RFC 8032)
- **Library:** `@noble/ed25519` (v2.1.0+, audited by Cure53, zero-dependency, pure JS/TS).
- **Key Size:** 256-bit private scalar, 32-byte compressed public key.
- **Generation Method:** 32 cryptographically secure random bytes generated via `crypto.getRandomValues()` serve as the private scalar, from which the public key point is derived.

---

## 3. Key Storage Architecture & Resolving Incompatibilities

Previous architectural drafts incorrectly conflated non-extractable Web Crypto `CryptoKey` objects with portable key backups. In web browsers, a non-extractable `CryptoKey` cannot be exported to raw bytes, making local backup files impossible.

- **Selected Approach:** We use **extractable key material, immediately encrypted for storage and backup**.
- **Storage Location:** IndexedDB (client-side structured storage).
- **Encryption Scheme:**
  - **KDF:** PBKDF2-HMAC-SHA256 with **210,000 iterations** and a 16-byte random salt generated via `crypto.getRandomValues()`.
  - **Cipher:** AES-256-GCM with a 12-byte random IV.
  - **Passphrase:** Supplied by the user during identity creation. The passphrase is never stored; it is held in browser memory only during active unlock sessions and cleared immediately upon signing or timeout.

---

## 4. Versioned Backup and Recovery Format

Users can export their identity as an encrypted backup file (e.g., `.json`). The backup file is structured with explicit versioning and metadata to support future algorithm or KDF upgrades:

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

### Recovery Scenarios
- **With Backup File + Passphrase:** The user imports the file into Marten on a new device, enters their passphrase, and successfully restores access to their identity without re-registering.
- **Lost Passphrase or Lost Backup:** Irrecoverable. Marten provides no server-side recovery or password reset mechanism. All published content remains attributed to the public key, but ownership cannot be proven on new devices.

---

## 5. Multi-Device Sessions & Revocation

- **Multiple Devices:** Users can import their encrypted backup onto multiple devices using the same passphrase.
- **Independent Sessions:** Each device establishes its own session via challenge-response authentication. Sessions are tracked independently in the server's `sessions` table.
- **Revocation:** A user can revoke a specific session via `POST /api/v1/auth/logout`. Future milestones will add a dashboard showing all active device sessions with individual revocation buttons.

---

## 6. Comparison of Storage Alternatives

| Approach | XSS Resistance | Recoverability | Tor Browser Compat | Recommendation |
|---|---|---|---|---|
| `localStorage` plaintext | ❌ Vulnerable | ✅ | ✅ | **Never** |
| `IndexedDB` plaintext | ❌ Vulnerable | ✅ | ✅ | **Never** |
| Non-extractable CryptoKey (IndexedDB) | ✅ Device-bound | ❌ No backup | ✅ | **Rejected** (incompatible with portable backups) |
| **Passphrase-encrypted in IndexedDB** | ✅ With strong passphrase | ✅ Via versioned export | ✅ | **Selected** |
