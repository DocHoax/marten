# Marten Identity & Authentication API Specification

## Overview
Marten provides a privacy-first, pseudonymous REST API over HTTP with JSON payloads, request ID tracing, Chi routing, and strict Origin validation. All cryptographic operations are anchored in Ed25519 public-key cryptography.

## Base URL
`/api/v1`

---

## Endpoints

### 1. Request Registration Nonce
- **Method & Path**: `POST /api/v1/identities/nonce`
- **Auth Required**: No
- **Origin Validation**: Required (`CORS_ORIGIN`)
- **Request JSON**:
  ```json
  {
    "public_key": "<hex-encoded 32-byte Ed25519 public key>"
  }
  ```
- **Response JSON (200 OK)**:
  ```json
  {
    "nonce": "<hex-encoded 32-byte random nonce>",
    "nonce_id": "<UUID string reference>",
    "expires_in": 60
  }
  ```

---

### 2. Register Identity (with Nonce Proof-of-Possession)
- **Method & Path**: `POST /api/v1/identities`
- **Auth Required**: No (Nonce POP required)
- **Origin Validation**: Required (`CORS_ORIGIN`)
- **Request JSON**:
  ```json
  {
    "public_key": "<hex-encoded 32-byte Ed25519 public key>",
    "display_name": "<NFC-normalized UTF-8 display name, max 64 chars/bytes>",
    "nonce_id": "<UUID string from nonce response>",
    "signature": "<hex-encoded 64-byte Ed25519 signature over canonical registration payload>"
  }
  ```
- **Response JSON (201 Created)**:
  ```json
  {
    "id": "<UUID string>",
    "public_key": "<hex-encoded 32-byte public key>",
    "display_name": "<display name>"
  }
  ```

---

### 3. Request Authentication Challenge
- **Method & Path**: `POST /api/v1/auth/challenge`
- **Auth Required**: No
- **Origin Validation**: Required (`CORS_ORIGIN`)
- **Request JSON**:
  ```json
  {
    "public_key": "<hex-encoded 32-byte Ed25519 public key>"
  }
  ```
- **Response JSON (200 OK)**:
  ```json
  {
    "challenge": "<hex-encoded 32-byte random challenge>",
    "challenge_id": "<UUID string reference>",
    "expires_in": 60
  }
  ```

---

### 4. Verify Challenge and Create Session
- **Method & Path**: `POST /api/v1/auth/session`
- **Auth Required**: No
- **Origin Validation**: Required (`CORS_ORIGIN`)
- **Request JSON**:
  ```json
  {
    "public_key": "<hex-encoded 32-byte Ed25519 public key>",
    "challenge_id": "<UUID string from challenge response>",
    "signature": "<hex-encoded 64-byte Ed25519 signature over canonical auth payload>"
  }
  ```
- **Response JSON (200 OK)**:
  ```json
  {
    "session_id": "<UUID string>",
    "identity_id": "<UUID string>",
    "expires_at": "<ISO-8601 timestamp>"
  }
  ```
- **Set-Cookie Header**:
  - Name: `__Host-marten_session`
  - Value: `<hex-encoded 32-byte random session token>`
  - Attributes: `HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=86400` (No Domain attribute)

---

### 5. Get Current Authenticated Session
- **Method & Path**: `GET /api/v1/auth/session`
- **Auth Required**: Yes (`__Host-marten_session` cookie)
- **Response JSON (200 OK)**:
  ```json
  {
    "session_id": "<UUID string>",
    "identity_id": "<UUID string>",
    "public_key": "<hex-encoded 32-byte public key>",
    "display_name": "<display name>",
    "expires_at": "<ISO-8601 timestamp>"
  }
  ```

---

### 6. Revoke Current Session (Logout)
- **Method & Path**: `DELETE /api/v1/auth/session`
- **Auth Required**: Yes (`__Host-marten_session` cookie)
- **Origin Validation**: Required (`CORS_ORIGIN`)
- **Response Status**: `204 No Content`
- **Cookie Action**: Clears `__Host-marten_session` cookie (`Max-Age=-1`).

---

### 7. Revoke Individual Session by ID
- **Method & Path**: `DELETE /api/v1/auth/sessions/{id}`
- **Auth Required**: Yes (`__Host-marten_session` cookie)
- **Origin Validation**: Required (`CORS_ORIGIN`)
- **Response Status**: `204 No Content`
- **Security Check**: Enforces server-side ownership check.

---

## Error Response Format
All API error responses return JSON:
```json
{
  "error": "<descriptive message>",
  "code": "<snake_case_error_code>"
}
```
