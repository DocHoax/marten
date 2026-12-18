# Marten Sprint 2D: Client-Side Identity and Authentication Integration — Implementation Specification

**Version:** 1.0  
**Status:** Architecture Reconciliation & Implementation Specification  
**Target Branch:** `docs/sprint-2d-architecture-reconciliation`  

---

## 1. Scope and Non-Goals

### Scope
- Authoritative specification for client-side cryptographic identity management in the React/Vite/TypeScript frontend.
- Definition of browser-based Ed25519 keypair generation, passphrase-encrypted IndexedDB storage (AES-256-GCM + PBKDF2), and AAD-authenticated backups.
- Reconciliation of backend REST API contracts for registration, authentication, session management, and CSRF/Origin validation.
- Definition of 6 sequential, verifiable Sprint 2D implementation stages.

### Non-Goals
- Implementation of frontend code or UI components (this is a specification and documentation task only).
- Modification of backend runtime behavior, database schemas, or migrations.
- Introduction of new cryptographic algorithms or dependencies.

---

## 2. Architecture Overview
Marten's frontend architecture separates cryptographic primitives and secure storage from application UI components.
- **Crypto Layer (`src/crypto/`)**: Wraps `@noble/ed25519` (v2.2.2) and Web Crypto API (`crypto.subtle`) for AES-256-GCM encryption/decryption, PBKDF2 key derivation, and canonical binary payload serialization.
- **Storage Layer (`src/services/storage.ts`)**: Manages encrypted IndexedDB persistence and AAD-authenticated backup export/import.
- **Service Layer (`src/services/auth.ts`, `src/services/api.ts`)**: Communicates with backend REST endpoints using fetch with credentials (`credentials: 'include'`) and Origin headers.

---

## 3. Verified Backend API Contracts

| Method | Endpoint | Request Body | Response Body | Status Codes |
|---|---|---|---|---|
| POST | `/api/v1/identities/nonce` | `{"public_key": "hex(32B)"}` | `{"nonce": "hex", "nonce_id": "uuid", "expires_in": 60}` | 200, 400, 403 |
| POST | `/api/v1/identities` | `{"public_key": "hex", "display_name": "str", "nonce_id": "uuid", "signature": "hex(64B)"}` | `{"id": "uuid", "public_key": "hex", "display_name": "str"}` | 201, 400, 403 |
| POST | `/api/v1/auth/challenge` | `{"public_key": "hex(32B)"}` | `{"challenge": "hex", "challenge_id": "uuid", "expires_in": 60}` | 200, 400, 403 |
| POST | `/api/v1/auth/session` | `{"public_key": "hex", "challenge_id": "uuid", "signature": "hex(64B)"}` | `{"session_id": "uuid", "identity_id": "uuid", "expires_at": "timestamp"}` + Cookie `__Host-marten_session` | 200, 401, 403 |
| GET | `/api/v1/auth/session` | None (Cookie auth) | `{"session_id": "uuid", "identity_id": "uuid", "public_key": "hex", "display_name": "str", "expires_at": "timestamp"}` | 200, 401 |
| DELETE | `/api/v1/auth/session` | None (Cookie auth) | None | 204, 401, 403, 500 |
| DELETE | `/api/v1/auth/sessions/{id}` | None (Cookie auth, URL param) | None | 204, 400, 401, 403, 500 |

---

## 4. Cryptographic Contracts & Payload Serialization

### Registration Canonical Payload (`marten-register-v1`)
- **Layout**:
  1. `domain_len`: `uint8` (1 byte, value `18`)
  2. `domain`: UTF-8 bytes of `"marten-register-v1"` (18 bytes)
  3. `nonce`: raw bytes (`nonce_bytes`, 32 bytes)
  4. `public_key`: raw bytes (`public_key_bytes`, 32 bytes)
  5. `display_name_len`: `uint16` big-endian (2 bytes)
  6. `display_name`: UTF-8 bytes of NFC-normalized display name

### Authentication Canonical Payload (`marten-auth-v1`)
- **Layout**:
  1. `challenge`: raw bytes (`challenge_bytes`, 32 bytes)
  2. `domain`: UTF-8 bytes of `"marten-auth-v1"` (14 bytes)
  3. `public_key`: raw bytes (`public_key_bytes`, 32 bytes)

---

## 5. Key Management & AAD-Authenticated Backups

### Version 1 Canonical AAD Serialization Specification
To protect backup metadata against tampering, AES-GCM encryption/decryption uses a 97-byte binary Additional Authenticated Data (AAD) layout:
1. `version`: `uint32` big-endian (4 bytes, value `0x00000001`)
2. `algorithm`: UTF-8 string bytes of `"aes-256-gcm"` (11 bytes)
3. `kdf`: UTF-8 string bytes of `"pbkdf2-hmac-sha256"` (18 bytes)
4. `iterations`: `uint32` big-endian (4 bytes, value `210000`)
5. `salt`: raw bytes (16 bytes)
6. `iv`: raw bytes (12 bytes)
7. `public_key`: raw bytes (32 bytes)
- **Total length**: $4 + 11 + 18 + 4 + 16 + 12 + 32 = 97$ bytes.
- **Exclusion**: Ciphertext is strictly excluded from AAD.

---

## 6. Sprint 2D Implementation Stages

- **2D.1**: Client cryptographic foundation (`@noble/ed25519` v2.2.2, payload serialization, golden vector validation).
- **2D.2**: Encrypted IndexedDB identity vault (Web Crypto AES-GCM + PBKDF2 210k iterations, AAD backup import/export).
- **2D.3**: Registration workflow (Nonce acquisition, NFC display-name validation, Ed25519 signing, registration submission).
- **2D.4**: Authentication & session management (Challenge acquisition, challenge signing, session cookie handling, session status, logout, revocation).
- **2D.5**: Identity & authentication user interface (Create identity modal, passphrase unlock, account settings).
- **2D.6**: End-to-end security testing, browser validation, and hardening.

---

## 7. Unresolved Decisions & Risks
- **XSS Vulnerability**: Documented limitation — client-side key custody and IndexedDB encryption protect data at rest, but active XSS can issue requests while the vault is unlocked.
- **Memory Zeroization**: JavaScript runtimes do not guarantee secure memory zeroization; passphrases and private keys may linger in V8 garbage collection heaps.
