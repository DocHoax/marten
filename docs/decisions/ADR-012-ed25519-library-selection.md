# ADR-012: Browser Ed25519 Library Selection (`@noble/ed25519`)

## Status
Pending Review

## Context
Ed25519 key generation, signing, and verification must be performed in the browser. We require a robust, audited JavaScript Ed25519 library compatible across all modern browsers and Tor Browser instances.

## Decision
Use `@noble/ed25519` by Paul Miller as the primary browser Ed25519 implementation.

### Rationale
- Pure JavaScript/TypeScript, zero dependencies, lightweight (~4KB minified+gzipped).
- Independently audited by Cure53 (2022).
- Broad compatibility across all modern browsers and Tor Browser instances.

### Implementation Limitations
While `@noble/ed25519` utilizes constant-time point arithmetic where possible, JavaScript execution in a managed VM environment cannot guarantee absolute immunity to JIT compilation or garbage collection timing variations. This limitation is explicitly acknowledged.

## Consequences
### Positive
- Reliable cross-browser compatibility including Tor Browser.
- Audited implementation reducing custom crypto risk.

### Negative / Trade-offs
- Pure JS cryptography is subject to VM runtime timing variations.
- Relies on supply-chain integrity (mitigated by lockfile pinning and CI checks).
