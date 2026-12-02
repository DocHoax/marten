# ADR-012: Browser Ed25519 Library Selection (`@noble/ed25519`)

## Status
Approved

## Context
Ed25519 key generation, signing, and verification must be performed in the browser. While native Web Crypto Ed25519 support exists in modern browsers, browser support across older Tor Browser versions (Firefox ESR-based) can lag. We require a robust, audited JavaScript Ed25519 library.

## Decision
Use `@noble/ed25519` by Paul Miller as the primary browser Ed25519 implementation.

### Rationale
- Pure JavaScript/TypeScript, zero dependencies, lightweight (~4KB minified+gzipped).
- Independently audited by Cure53 (2022).
- Broad compatibility across all modern browsers and Tor Browser instances.
- Standardized API for signing and verifying Ed25519 signatures interoperable with Go's `crypto/ed25519`.

### Implementation Caveat
While `@noble/ed25519` utilizes constant-time point arithmetic where possible, JavaScript execution in a managed VM environment cannot guarantee absolute immunity to JIT compilation or garbage collection timing variations. This limitation is explicitly acknowledged.

## Consequences
### Positive
- Reliable cross-browser compatibility including Tor Browser.
- Audited implementation reducing custom crypto risk.

### Negative / Trade-offs
- Pure JS cryptography is slightly slower than native Web Crypto (though negligible for infrequent challenge signing).
- Relies on supply-chain integrity (mitigated by lockfile pinning and CI checks).
