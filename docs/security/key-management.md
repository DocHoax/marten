# Key Management Specification: Client-Side Ed25519 Custody & Storage

**Version:** 3.0  
**Scope:** Key generation, passphrase-encrypted storage (AES-256-GCM + PBKDF2), AAD-authenticated backups, and multi-device revocation  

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

- **Selected Approach:** Extractable key material, immediately encrypted at rest in IndexedDB using AES-256-GCM (key derived via PBKDF2-HMAC-SHA256, 210,000 iterations, 16-byte random salt, 12-byte IV).
- **Passphrase Handling:** Supplied by the user during identity creation. The passphrase is never stored; it is held in browser memory only during active unlock sessions and cleared immediately upon signing or timeout.

---

## 4. Versioned Backup and Recovery Format (with AES-GCM AAD)

Users can export their identity as an encrypted backup file (e.g., `.json`). To protect backup metadata (preventing tampering with version, algorithm, KDF parameters, or public key), the backup structure is authenticated using **AES-GCM Additional Authenticated Data (AAD)**. The AAD byte string includes the version, algorithm, kdf parameters, iterations, and public key:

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
- **Revocation:** A user can revoke a specific session via `POST /api/v1/auth/logout`. Each active device session has its own session token and record, enabling independent per-device revocation.

---

## 6. Comparison of Storage Alternatives

| Approach | XSS Resistance | Recoverability | Tor Browser Compat | Recommendation |
|---|---|---|---|---|
| `localStorage` plaintext | ❌ Vulnerable | ✅ | ✅ | **Never** |
| `IndexedDB` plaintext | ❌ Vulnerable | ✅ | ✅ | **Never** |
| Non-extractable CryptoKey (IndexedDB) | ✅ Device-bound | ❌ No backup | ✅ | **Rejected** (incompatible with portable backups) |
| **Passphrase-encrypted in IndexedDB** | ✅ With strong passphrase | ✅ Via AAD-authenticated export | ✅ | **Selected** |
