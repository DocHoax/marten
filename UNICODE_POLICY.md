# Unicode Policy Provenance & Implementation Specification

## Overview
Marten enforces a display-name policy across both Go (`backend/internal/identity/crypto.go`) and TypeScript (`frontend/src/crypto.ts`) using **explicitly maintained category ranges and helper functions** rather than full runtime dynamic Unicode database tables. We do not claim complete Unicode category coverage or identical behavior across all Unicode versions.

## Explicitly Maintained Category Ranges & Rules
- **Normalization:** 
  - **Go:** `golang.org/x/text/unicode/norm.NFC`
  - **TypeScript / JavaScript:** `String.prototype.normalize('NFC')`
- **Control and Format Categories (`Cc`, `Cf`):**
  - `Cc` (Control characters): Explicitly checked for `0x00–0x1F` and `0x7F–0x9F`.
  - `Cf` (Format characters): Explicitly maintained range checks covering soft hyphen (`U+00AD`), Arabic formatting controls (`U+0600–U+0605`, `U+061C`, `U+06DD`, `U+070F`), zero-width joiners/non-joiners, and directional formatting controls (`U+202A–U+202E`, `U+2066–U+2069`).
- **Variation Selectors & Marks (`Mn` / Nonspacing Mark):**
  - Variation selectors and combining marks (such as selector blocks or variant selectors) are generally categorized as `Mn` (Nonspacing Mark) rather than `Cf`. They are checked and rejected where they violate display-name security or visual spoofing policies.
- **Separators (`Zs`):**
  - Restricted strictly to ASCII space (`U+0020`). Non-ASCII space separators (such as non-breaking space `U+00A0`, en space `U+2002`, ideographic space `U+3000`) are explicitly rejected to prevent whitespace spoofing.
- **Surrogate Code Points:** 
  - `U+D800–U+DFFF` are strictly rejected in TypeScript (where ECMAScript strings operate on 16-bit code units permitting isolated surrogate halves). In Go, valid UTF-8 strings cannot natively encode raw UTF-16 surrogate halves without replacement characters (), so the explicit surrogate loop is unnecessary and removed; JavaScript retains dedicated runtime tests for unpaired surrogates.
- **Length Limits:** Maximum 64 Unicode runes AND maximum 64 UTF-8 bytes (enforced simultaneously).
- **Boundaries:** Display names cannot begin or end with whitespace or control/format characters.

## Runtime Differences & Limitations of Manually Maintained Ranges
1. **Manually Maintained Ranges vs. Full Unicode Tables:** Because categories `Cc`, `Cf`, and `Zs` are checked via explicit range helper functions rather than full compiled Unicode specification databases, newly introduced Unicode code points in later Unicode versions will not be automatically recognized unless manual helper ranges are updated.
2. **String Encoding & Normalization:** Go strings store UTF-8 bytes and use `golang.org/x/text/unicode/norm.NFC`, whereas JavaScript strings store UTF-16 code units and use `String.prototype.normalize('NFC')`. While both implement identical NFC normalization rules and boundary constraints, minor discrepancies can exist in edge-case normalization of unassigned or future code points across distinct ECMAScript and Go runtime versions.
3. **Parity Enforcement:** Both Go and TypeScript consume the identical test vector suite (`tests/shared_crypto_vectors.json`), guaranteeing identical validation outcomes across tested adversarial vectors, boundary lengths, and whitespace rules.
