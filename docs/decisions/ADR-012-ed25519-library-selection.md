# ADR-012: Ed25519 Library Selection for Browser Clients

## Status
Proposed

## Context
Web Crypto API support for Ed25519 is uneven across browsers and browser versions (especially Tor Browser / Firefox ESR). Marten needs a reliable, audited, and compatible Ed25519 implementation for browser-based key generation and signing.

## Decision
Use `@noble/ed25519` (by Paul Miller) as the primary browser-side Ed25519 library for Sprint 1.

## Consequences
- **Positive:** Guaranteed compatibility across all modern browsers and Tor Browser; zero dependencies; audited; constant-time implementation.
- **Negative:** Relies on a third-party npm package rather than built-in browser APIs (mitigated by lockfile integrity hashes).
