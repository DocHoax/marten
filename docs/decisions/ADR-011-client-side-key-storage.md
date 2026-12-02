# ADR-011: Client-Side Private Key Storage and Backup

## Status
Approved

## Context
The Ed25519 private key must never leave the browser. It must survive page reloads, be secure against XSS exfiltration, and support portable encrypted backups across devices without relying on non-extractable Web Crypto keys that prevent backups.

## Decision
Store the private key in client-side IndexedDB encrypted with AES-256-GCM, using a key derived from a user-supplied passphrase:
- **Key Derivation:** PBKDF2-HMAC-SHA256, 210,000 iterations, 16-byte random salt.
- **Cipher:** AES-256-GCM with a 12-byte random IV.
- **Backup Format:** Versioned JSON export containing salt, IV, ciphertext, and public key (`{ version: 1, algorithm, kdf, iterations, salt, iv, ciphertext, public_key }`).
- **Passphrase Handling:** Never stored; held in memory only during active unlock sessions.

### Alternatives Considered
- **Plaintext `localStorage` / `IndexedDB`:** Rejected due to immediate vulnerability to XSS exfiltration.
- **Non-extractable Web Crypto `CryptoKey` in IndexedDB:** Rejected because non-extractable keys cannot be exported to bytes, rendering user-managed backup files impossible.

## Consequences
### Positive
- XSS resistance: an attacker reading IndexedDB obtains only encrypted ciphertext.
- Portable backups: users can back up and restore their identity across devices.
- Versioned backup format allows future algorithm upgrades (e.g., Argon2id).

### Negative / Trade-offs
- Weak passphrases leave encrypted blobs vulnerable to offline dictionary attacks.
- Lost passphrases or backup files mean permanent, unrecoverable identity loss.
