# ADR-011: Client-Side Key Storage and Passphrase Encryption

## Status
Proposed

## Context
Marten requires private keys to remain client-side. Storing plaintext private keys in browser storage (`localStorage` or unencrypted `IndexedDB`) exposes them entirely to XSS attacks.

## Decision
1. **Storage Location:** Use browser `IndexedDB`.
2. **Encryption at Rest:** Encrypt private keys using AES-256-GCM.
3. **Key Derivation:** Derive the AES-256 encryption key from a user-supplied passphrase using PBKDF2 with HMAC-SHA256 (100,000 iterations, 16-byte random salt).
4. **Backup/Recovery:** Provide an encrypted export/import format (`base64(salt || nonce || ciphertext)`) allowing users to back up their keys securely.

## Consequences
- **Positive:** XSS cannot immediately read plaintext keys; users can back up and restore their identities across devices.
- **Negative:** Users who forget their passphrase and lose their backup cannot recover their identity.
