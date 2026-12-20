# Unicode Policy Provenance & Implementation Specification

## Overview
Marten enforces a strict, robust display-name policy across both Go (`backend/internal/identity/crypto.go`) and TypeScript (`frontend/src/crypto.ts`) to prevent spoofing, injection, control-character abuse, bidirectional text attacks, and normalization mismatches.

## Unicode Version & Category Sources
- **Unicode Version:** Unicode 15.0+ (matching standard Go `unicode` package tables and ECMAScript runtime string handling).
- **Normalization:** 
  - **Go:** `golang.org/x/text/unicode/norm.NFC`
  - **TypeScript / JavaScript:** `String.prototype.normalize('NFC')`
- **Category Ranges & Validation Rules:**
  - **General Categories:**
    - `Cc` (Control characters): `0x00–0x1F`, `0x7F–0x9F`.
    - `Cf` (Format characters): Includes soft hyphen (`U+00AD`), Arabic formatting characters (`U+0600–U+0605`, `U+061C`, `U+06DD`, `U+070F`), zero-width joiners/non-joiners, directional formatting controls (`U+202A–U+202E`, `U+2066–U+2069`), and variation selectors.
    - `Zs` (Separators, Space): Restricted to ASCII space (`U+0020`); non-ASCII space separators (such as non-breaking space `U+00A0`, en space `U+2002`, ideographic space `U+3000`) are explicitly rejected to prevent whitespace spoofing.
  - **Surrogate Code Points:** `U+D800–U+DFFF` are strictly rejected (unpaired surrogates or invalid UTF-16/UTF-8 representability).
  - **Length Limits:** Maximum 64 Unicode runes and maximum 64 UTF-8 bytes.
  - **Boundaries:** Display names cannot begin or end with whitespace or control/format characters.

## Known Runtime Differences & Limitations
1. **String Representation:** Go strings are raw byte slices containing UTF-8 encoded text, whereas JavaScript strings are sequences of 16-bit UTF-16 code units. Both implementations check for unpaired surrogates and enforce identical NFC and byte/rune boundary restrictions.
2. **Category Parity:** Both implementations consume the identical test vector suite (`tests/shared_crypto_vectors.json`) covering valid precomposed forms, NFC rejections, zero-width spaces, directional marks, control characters, format characters, whitespace boundaries, empty strings, and supplementary-plane emojis.
