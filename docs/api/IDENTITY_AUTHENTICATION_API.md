# Marten Identity & Authentication API Specification

## Overview
Marten provides a privacy-first, pseudonymous REST API over HTTP with JSON payloads, request ID tracing, Chi routing, and strict Origin validation. All cryptographic operations are anchored in Ed25519 public-key cryptography.

## Base URL
`/api/v1`

---

## Endpoints Summary Table

| Method | Endpoint | Success Status | Error Status Codes | Auth Required | Origin Validation |
|---|---|---|---|---|---|
| POST | `/api/v1/identities/nonce` | 200 OK | 400 Bad Request, 403 Forbidden | No | Yes |
| POST | `/api/v1/identities` | 201 Created | 400 Bad Request, 403 Forbidden | No | Yes |
| POST | `/api/v1/auth/challenge` | 200 OK | 400 Bad Request, 403 Forbidden | No | Yes |
| POST | `/api/v1/auth/session` | 200 OK | 401 Unauthorized, 403 Forbidden | No | Yes |
| GET | `/api/v1/auth/session` | 200 OK | 401 Unauthorized | Yes | No (Safe Method) |
| DELETE | `/api/v1/auth/session` | 204 No Content | 401 Unauthorized, 403 Forbidden, 500 Internal Server Error | Yes | Yes |
| DELETE | `/api/v1/auth/sessions/{id}` | 204 No Content | 400 Bad Request, 401 Unauthorized, 403 Forbidden, 500 Internal Server Error | Yes | Yes |

---

## Detailed Endpoint Specifications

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
- **Status Codes**: `200 OK`, `400 Bad Request` (invalid public key encoding), `403 Forbidden` (missing or invalid Origin header).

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
- **Status Codes**: `201 Created`, `400 Bad Request` (invalid encoding, signature verification failure, expired/reused nonce, invalid display name, duplicate public key), `403 Forbidden`.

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
- **Status Codes**: `200 OK`, `400 Bad Request` (invalid public key, anti-enumeration generic failure for unknown keys), `403 Forbidden`.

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
- **Status Codes**: `200 OK`, `401 Unauthorized` (authentication failed, invalid signature, expired/reused challenge, locked out), `403 Forbidden`.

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
- **Status Codes**: `200 OK`, `401 Unauthorized` (missing cookie, invalid token hash, expired or revoked session).

---

### 6. Revoke Current Session (Logout)
- **Method & Path**: `DELETE /api/v1/auth/session`
- **Auth Required**: Yes (`__Host-marten_session` cookie)
- **Origin Validation**: Required (`CORS_ORIGIN`)
- **Response Status**: `204 No Content`
- **Cookie Action**: Clears `__Host-marten_session` cookie (`Max-Age=-1`).
- **Status Codes**: `204 No Content`, `401 Unauthorized`, `403 Forbidden`, `500 Internal Server Error` (revocation failure).

---

### 7. Revoke Individual Session by ID
- **Method & Path**: `DELETE /api/v1/auth/sessions/{id}`
- **Auth Required**: Yes (`__Host-marten_session` cookie)
- **Origin Validation**: Required (`CORS_ORIGIN`)
- **Response Status**: `204 No Content`
- **Security Check**: Enforces server-side ownership check (caller can only revoke sessions belonging to their own `identity_id`).
- **Status Codes**: `204 No Content`, `400 Bad Request` (missing session ID), `401 Unauthorized`, `403 Forbidden`, `500 Internal Server Error` (session not found or ownership mismatch).

---

## Error Response Format
All API error responses return JSON:
```json
{
  "error": "<descriptive message>",
  "code": "<snake_case_error_code>"
}
```
