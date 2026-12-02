# Architecture Decision Record: Cryptographic Identities

## Status
Accepted

## Context
Marten is a privacy-first, pseudonymous discussion platform. Users require secure cryptographic identities without centralized account registration or email/password collection.

## Decision
Use Ed25519 digital signatures for cryptographic identities and client-side key generation and signing. Private keys never leave the client.

## Consequences
- True pseudonymous participation without PII.
- Cryptographically verifiable authorship.
- Zero server-side password storage risk.
