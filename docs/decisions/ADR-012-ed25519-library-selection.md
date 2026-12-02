# ADR-012: Browser Ed25519 Library Selection (`@noble/ed25519`)

## Status
Pending Review

## Context
Ed25519 key generation, signing, and verification must be performed in the browser. We require a robust, audited JavaScript Ed25519 library compatible across all modern browsers and Tor Browser instances.

## Decision
Use `@noble/ed25519` by Paul Miller (pinned exactly to version `2.2.2`) as the primary browser Ed25519 implementation.

### Rationale
- Pure JavaScript/TypeScript, zero dependencies, lightweight (~4KB minified+gzipped).
- Independently audited by Cure53 (2022).
- Broad compatibility across all modern browsers and Tor Browser instances.

### Implementation Limitations & Timing Caveats
While `@noble/ed25519` utilizes constant-time point arithmetic where possible, execution timing in JavaScript managed runtimes can be influenced by JIT compilation, garbage collection, and browser process sharing. We explicitly acknowledge that absolute immunity to side-channel timing attacks cannot be guaranteed in browser JavaScript.

## Consequences
### Positive
- Reliable cross-browser compatibility including Tor Browser.
- Audited implementation reducing custom crypto risk.

### Negative / Trade-offs
- Pure JS cryptography is subject to VM runtime timing variations.
- Relies on supply-chain integrity (mitigated by exact version pinning and lockfile integrity checks in CI).
