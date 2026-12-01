# Threat Model

## Overview
Marten's threat model assumes active network adversaries, traffic analysis attempts, server seizure risks, and malicious intermediaries.

## Mitigations
- **Tor v3 Onion Services**: Protects server location and user network metadata.
- **Client-Side Cryptography**: Ed25519 identity keys remain on client devices; servers never hold private keys.
- **End-to-End Encryption**: Signal Protocol secures direct private messaging against server inspection.
- **Data Minimization**: Absence of PII collection minimizes impact in event of data compromise.
