# Key Management Specification: Client-Side Ed25519 Custody & Storage

**Version:** 6.0  
**Scope:** Key generation, passphrase-encrypted storage (AES-256-GCM + PBKDF2), canonical AAD-authenticated backups, and multi-device revocation  

---

## 1. Overview

Marten identities are Ed25519 keypairs generated entirely client-side. The private key never leaves the browser. The server stores only the public key. This document specifies how private keys are generated, encrypted at rest, backed up, and recovered.

---

## 2. Key Generation

- **Algorithm:** Ed25519 (RFC 8032)
- **Library:** `@noble/ed25519` (Pinned exactly to version `2.2.2`, audited by Cure53, zero-dependency, pure JS/TS).
- **Key Size:** 256-bit private scalar, 32-byte compressed public key.
- **Generation Method:** 32 cryptographically random bytes generated via `crypto.getRandomValues()` serve as the private scalar, from which the public key point is derived.

---

## 3. Key Storage Architecture & XSS Limitations

- **Selected Approach:** Extractable key material, immediately encrypted at rest in IndexedDB using AES-256-GCM (key derived via PBKDF2-HMAC-SHA256, 210,000 iterations, 16-byte random salt, 12-byte IV).
- **Passphrase Handling:** Supplied by the user during identity creation. The passphrase is never stored; it is held in browser memory only during active unlock sessions and cleared immediately upon signing or timeout.
- **Critical Security Caveat (XSS):** Encrypted IndexedDB storage protects data at rest against passive disk inspection or unencrypted local storage dumps. **It does not prevent XSS.** A malicious script executing on the page can intercept signing operations or access decrypted keys in memory. Client-side key custody assumes a trustworthy browser runtime.

---

## 4. Versioned Backup and Recovery Format (with Canonical AAD)

Users can export their identity as an encrypted JSON backup file (e.g., `.json`). To protect backup metadata (preventing tampering with version, algorithm, KDF parameters, or public key), the backup structure is authenticated using **AES-GCM Additional Authenticated Data (AAD)**. 

### Canonical AAD Serialization Format
The AAD byte array passed to AES-GCM encryption and decryption is strictly serialized in a deterministic binary format:
1. `version`: `uint32` big-endian (4 bytes)
2. `algorithm`: UTF-8 string bytes of `"aes-256-gcm"` (11 bytes)
3. `kdf`: UTF-8 string bytes of `"pbkdf2-hmac-sha256"` (18 bytes)
4. `iterations`: `uint32` big-endian (4 bytes, value `210000`)
5. `salt`: raw bytes (16 bytes)
6. `iv`: raw bytes (12 bytes)
7. `public_key`: raw bytes (32 bytes)
Total AAD length: $4 + 11 + 18 + 4 + 16 + 12 + 32 = 97$ bytes. Any metadata modification causes AES-GCM decryption to fail immediately with an authentication tag mismatch.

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

| Approach | XSS Resistance | Protection at Rest | Recoverability | Tor Browser Compat | Recommendation |
|---|---|---|---|---|---|
| `localStorage` plaintext | ❌ Vulnerable | ❌ None | ✅ | ✅ | **Never** |
| `IndexedDB` plaintext | ❌ Vulnerable | ❌ None | ✅ | ✅ | **Never** |
| Non-extractable CryptoKey (IndexedDB) | ✅ Device-bound | ✅ Hardware-backed | ❌ No backup | ✅ | **Rejected** (incompatible with portable backups) |
| **Passphrase-encrypted in IndexedDB** | ❌ Vulnerable to active XSS | ✅ AES-256-GCM | ✅ Via AAD-authenticated export | ✅ | **Selected** |
