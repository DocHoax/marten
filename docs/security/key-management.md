# Marten Key Management — Sprint 1: Ed25519 Identity Keys

**Version:** 1.0  
**Scope:** Client-side key generation, storage, backup, and recovery for Ed25519 identities  
**Status:** Proposal — pending review before Stage 2 implementation

---

## Overview

Marten users establish pseudonymous identities using Ed25519 public-key cryptography. Private keys are generated client-side and are never transmitted to or stored by the backend. This document specifies how keys are generated, stored, backed up, and recovered in the browser environment.

The design prioritizes privacy (no server-side key custody) and security (keys encrypted at rest) over convenience. Lost keys are unrecoverable by design.

---

## Key Generation

Keys are generated entirely within the user's browser using the Web Crypto API where supported, with a fallback to `@noble/ed25519`.

### Primary Path: Web Crypto API

```typescript
const keyPair = await crypto.subtle.generateKey(
  {
    name: "Ed25519",
    namedCurve: "Ed25519",
  },
  true, // extractable = false by default for Ed25519 in most browsers
  ["sign", "verify"]
);
```

**Requirements:**
- `extractable: false` (default in Chrome/Firefox for Ed25519) prevents JavaScript from accessing the raw private key bytes.
- Key handle is opaque to JavaScript; only signing operations are exposed via `crypto.subtle.sign`.

### Fallback Path: @noble/ed25519

Where Web Crypto Ed25519 is unavailable (older browsers), `@noble/ed25519` provides a pure JavaScript implementation:

```typescript
import { ed25519 } from "@noble/ed25519";

const privateKey = ed25519.utils.randomPrivateKey();
const publicKey = ed25519.getPublicKey(privateKey);
```

**Why noble:**
- Zero dependencies
- Audited implementation (https://paulmillr.com/posts/noble-secp256k1-fast/)
- Constant-time arithmetic to prevent timing side-channels
- Actively maintained

### Compatibility Matrix

| Browser | Version | Web Crypto Ed25519 | Fallback |
|---------|---------|-------------------|----------|
| Chrome | 113+ | ✅ Native | `@noble/ed25519` |
| Firefox | 130+ | ✅ Native | `@noble/ed25519` |
| Safari | 17+ | ✅ Native | `@noble/ed25519` |
| Tor Browser (Firefox ESR) | 14+ | ❌ Not yet | `@noble/ed25519` |

For Sprint 1, the application should use `@noble/ed25519` universally to ensure compatibility with Tor Browser, which does not yet expose native Ed25519 in `crypto.subtle`.

---

## Key Storage

Private keys are never stored in plaintext. All storage uses authenticated encryption.

### Primary Storage: IndexedDB with AES-256-GCM

```typescript
interface EncryptedKeyBlob {
  salt: Uint8Array;      // 16 bytes
  nonce: Uint8Array;     // 12 bytes
  ciphertext: Uint8Array; // variable
}

async function storeKey(
  privateKey: Uint8Array,
  passphrase: string
): Promise<void> {
  // 1. Generate random salt (16 bytes) and nonce (12 bytes)
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const nonce = crypto.getRandomValues(new Uint8Array(12));

  // 2. Derive encryption key from passphrase using PBKDF2
  const encKey = await deriveEncryptionKey(passphrase, salt);

  // 3. Encrypt private key with AES-256-GCM
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: nonce },
    encKey,
    privateKey
  );

  // 4. Store in IndexedDB
  const blob = {
    salt: Array.from(salt),
    nonce: Array.from(nonce),
    ciphertext: Array.from(new Uint8Array(ciphertext)),
  };
  await indexedDB.put("marten-keys", blob, "identity-key");
}

async function deriveEncryptionKey(
  passphrase: string,
  salt: Uint8Array
): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"]
  );

  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: salt,
      iterations: 100000,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false, // Not extractable
    ["encrypt", "decrypt"]
  );
}
```

### What is NOT stored

- **Plaintext private keys:** Never stored anywhere.
- **`localStorage` or `sessionStorage`:** These have no encryption and are accessible to any JavaScript on the page; they are not used for key storage.
- **Server-side:** Private keys are never transmitted to the backend.

### What IS stored

- Encrypted key blob (salt || nonce || ciphertext) in IndexedDB
- Public key (raw 32 bytes, base64url-encoded) in IndexedDB and sent to the server
- Display name (user-chosen, stored on server)

---

## Key Backup

Since keys exist only client-side and are not recoverable from the server, users must manually back up their keys.

### Export Format

The exported backup file contains:

```
base64(
  salt (16 bytes) ||
  nonce (12 bytes) ||
  ciphertext (variable, AES-256-GCM output)
)
```

This is a single portable string. No PEM wrapper, no additional metadata.

### Export Flow

1. User navigates to "Export Identity Key" in the UI.
2. UI prompts for the passphrase (re-entry for confirmation).
3. UI retrieves the encrypted blob from IndexedDB.
4. UI converts `salt || nonce || ciphertext` to base64.
5. User downloads a file named `marten-identity-backup.txt`.

### Import Flow

1. User navigates to "Import Identity Key" in the UI.
2. User selects the backup file or pastes the base64 string.
3. UI prompts for the passphrase.
4. UI parses base64 to extract salt, nonce, ciphertext.
5. UI decrypts using `deriveEncryptionKey(passphrase, salt)` and `AES-GCM`.
6. On success, stores the decrypted key in IndexedDB.

### Backup Security

- The backup file is encrypted with the user's passphrase. Knowing the file without the passphrase yields no access.
- The passphrase is never stored anywhere.
- Users must remember the passphrase; there is no recovery mechanism.

---

## Key Recovery

### Recovery Scenarios

| Scenario | Recoverable? | Mechanism |
|----------|-------------|-----------|
| Device lost, backup file available | ✅ Yes | Import backup file + passphrase |
| Device lost, no backup | ❌ No | Identity is lost forever |
| Passphrase forgotten, backup available | ❌ No | Passphrase cannot be recovered |
| Backup file corrupted | ❌ No | No server-side copy exists |

### Honest Disclosure to Users

The UI must display explicit warnings before key generation:

```
⚠️ IMPORTANT: Your private key cannot be recovered.

- If you lose your private key, your identity is lost forever.
- There is no account recovery or password reset.
- Back up your key to a safe location.
- Never share your private key with anyone.
```

### Recovery Workflow

```typescript
async function importKey(
  backupString: string,
  passphrase: string
): Promise<Uint8Array> {
  // 1. Decode base64
  const data = base64ToUint8Array(backupString);
  const salt = data.slice(0, 16);
  const nonce = data.slice(16, 28);
  const ciphertext = data.slice(28);

  // 2. Derive encryption key
  const encKey = await deriveEncryptionKey(passphrase, salt);

  // 3. Decrypt
  const decrypted = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: nonce },
    encKey,
    ciphertext
  );

  return new Uint8Array(decrypted);
}
```

---

## Key Rotation

**Status: Out of Scope for Sprint 1**

Key rotation (changing the public key associated with an identity) is a future feature. Sprint 1 authenticates users with their initial keypair only.

Future considerations:
- Rotation requires the user to sign a rotation message with the old key.
- The server must verify the signature and update the public key mapping.
- Session tokens must be invalidated on rotation.
- Display name and reputation should ideally transfer to the new key.

---

## Lost Key Scenarios

When a user loses their private key:

1. **The identity is unrecoverable.** The server has no way to verify ownership without the private key.
2. **The pseudonym cannot be reassigned.** Even if the user generates a new keypair, it is a different identity with no connection to the old one.
3. **The user must start fresh.** They can generate a new keypair and register a new identity.

This is by design. A privacy-first platform with no central authority cannot offer key recovery without introducing a trusted party, which would compromise the privacy model.

---

## Multi-Device Use

Keys are not automatically synchronized between devices. To use the same identity on multiple devices:

1. Export the key from Device A (backup file + passphrase).
2. Transfer the backup file securely to Device B.
3. Import the key on Device B using the passphrase.

### Rationale

Automatic cloud sync would require a key storage service, introducing:
- A trust dependency on a third party
- A recovery mechanism that could be abused
- Metadata about which identities belong to the same user

The manual export/import approach maintains privacy (no cross-device correlation) and avoids infrastructure complexity.

---

## Technical Specifications

| Parameter | Value | Rationale |
|-----------|-------|-----------|
| Key type | Ed25519 | Per ADR-002; modern elliptic-curve signature algorithm |
| Private key size | 32 bytes (256 bits) | Standard Ed25519 private key |
| Public key size | 32 bytes (256 bits) | Standard Ed25519 public key |
| Encryption algorithm | AES-256-GCM | Authenticated encryption; 256-bit key |
| Key derivation function | PBKDF2-HMAC-SHA256 | Well-audited KDF |
| PBKDF2 iterations | 100,000 minimum | OWASP recommendation for 2024; balances UX and security |
| Salt size | 16 bytes (128 bits) | Prevents rainbow table attacks |
| Nonce size | 12 bytes (96 bits) | GCM standard; prevents nonce collision |
| Backup format | `base64(salt \|\| nonce \|\| ciphertext)` | Single portable string, no PEM wrapper |

---

## Browser Compatibility

### Web Crypto Ed25519 Support

| Environment | Web Crypto Ed25519 | Notes |
|-------------|-------------------|-------|
| Chrome 113+ | ✅ Native | Full support |
| Firefox 130+ | ✅ Native | Full support |
| Safari 17+ | ✅ Native | Full support |
| Tor Browser 14+ (Firefox ESR) | ❌ Not yet | Use `@noble/ed25519` |
| Older browsers | ❌ | Use `@noble/ed25519` |

### Recommendation for Sprint 1

Use `@noble/ed25519` universally as the primary implementation. This ensures compatibility with Tor Browser and older browsers without feature detection complexity.

Web Crypto Ed25519 can be used as a performance optimization where available, but the application must function correctly without it.

---

## Security Warnings (UI Text)

The following warnings must be displayed to users at key generation time:

```
🚨 PRIVATE KEY WARNING

1. Your private key is stored encrypted on this device only.
2. There is no server-side backup. If you lose this device and have
   no backup, your identity CANNOT be recovered.
3. Back up your key to a secure location (encrypted USB, encrypted
   cloud storage, etc.).
4. Never share your private key with anyone, including this application.
5. Marten support will NEVER ask for your private key.
```

The user must acknowledge these warnings before proceeding with key generation.

---

## Open Questions for Review

1. **Passphrase minimum complexity:** Should the UI enforce a minimum passphrase length or complexity? Recommendation: minimum 8 characters, no complexity requirements (user choice).

2. **Export file format:** Is a simple text file (base64 string) acceptable, or should a JSON wrapper be used for future extensibility? Recommendation: JSON wrapper for cleaner parsing and potential future fields.

3. **Key export confirmation:** Should the UI require a second passphrase entry to confirm the backup, or is a single entry sufficient? Recommendation: single entry to reduce friction; incorrect passphrase will simply fail to decrypt.