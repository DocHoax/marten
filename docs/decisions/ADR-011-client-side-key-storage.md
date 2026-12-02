# ADR-011: Client-Side Private Key Storage and Backup

## Status
Pending Review

## Context
The Ed25519 private key must never leave the browser. It must survive page reloads, be secure against passive inspection, and support portable encrypted backups across devices without relying on non-extractable Web Crypto keys that prevent backups.

## Decision
Store the private key in client-side IndexedDB encrypted with AES-256-GCM, using a key derived from a user-supplied passphrase:
- **Key Derivation:** PBKDF2-HMAC-SHA256, 210,000 iterations, 16-byte random salt.
- **Cipher:** AES-256-GCM with a 12-byte random IV.
- **Backup Format:** Versioned JSON export containing salt, IV, ciphertext, and public key, authenticated via canonical **AES-GCM Additional Authenticated Data (AAD)** (`{ version: 1, algorithm, kdf, iterations, salt, iv, ciphertext, public_key }`).
- **Passphrase Handling:** Never stored; held in memory only during active unlock sessions.

### Security Limitations & XSS Reality Acknowledged
Encrypted IndexedDB storage protects data at rest against passive disk inspection or unencrypted local storage dumps, but **it does not prevent XSS exfiltration**. Malicious JavaScript executing while the user is unlocked can intercept signing operations or access decrypted keys in memory.

## Consequences
### Positive
- Canonical AAD-authenticated backups prevent metadata tampering.
- Portable backups across devices.
- Versioned format allows future algorithm migrations.

### Negative / Trade-offs
- Weak passphrases leave encrypted blobs vulnerable to offline dictionary attacks.
- XSS remains a fundamental risk if browser security boundary is breached.
