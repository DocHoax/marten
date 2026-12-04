// Marten Validation Conformance Tests
// Tests the JavaScript/TypeScript reference implementation

// Unicode category helpers (copied from identity-authentication.md)
function isWhitespace(cp) {
    // Unicode 15.0 IsSpace category - exactly matches Go's unicode.IsSpace
    // Includes U+0020 (SPACE), ASCII whitespace (U+0009-U+000D), and Unicode whitespace
    return (
        cp === 0x0020 ||  // Space (U+0020)
        cp === 0x09 || cp === 0x0A || cp === 0x0B || cp === 0x0C || cp === 0x0D ||
        cp === 0x0085 || cp === 0x00A0 || cp === 0x1680 ||
        (cp >= 0x2000 && cp <= 0x200A) ||
        cp === 0x2028 || cp === 0x2029 ||
        cp === 0x202F || cp === 0x205F || cp === 0x3000
    );
}

function isZs(cp) {
    return (
        cp === 0x0020 || cp === 0x00A0 || cp === 0x1680 ||
        (cp >= 0x2000 && cp <= 0x200A) ||
        cp === 0x202F || cp === 0x205F || cp === 0x3000
    );
}

function isControl(cp) {
    return (cp >= 0x00 && cp <= 0x1F) || (cp >= 0x7F && cp <= 0x9F);
}

function isCc(cp) {
    return (cp <= 0x1F) || (cp >= 0x7F && cp <= 0x9F);
}

function isCf(cp) {
    // Unicode 15.0 Cf (Format) category - exactly matches Go's unicode.Cf
    // Source: Go src/unicode/tables.go (Go 1.21+, Unicode 14.0+ Cf ranges)
    return (
        cp === 0x00AD ||        // Soft Hyphen
        // Arabic formatting (Unicode 14.0+ adds U+0890-U+0891)
        (cp >= 0x0600 && cp <= 0x0605) || cp === 0x061C || cp === 0x06DD || cp === 0x070F ||
        (cp >= 0x0890 && cp <= 0x0891) ||
        // Syriac
        cp === 0x08E2 ||
        // Mongolian
        cp === 0x180E ||
        // Kaithi number signs
        cp === 0x110BD ||
        cp === 0x110CD ||
        // Common Cf characters
        (cp >= 0x200B && cp <= 0x200F) ||   // Zero-width chars
        (cp >= 0x202A && cp <= 0x202E) ||   // Directional formatting
        (cp >= 0x2060 && cp <= 0x2064) ||   // Word joiner, invisible math
        cp === 0x2066 || cp === 0x2067 || cp === 0x2068 || cp === 0x2069 ||
        (cp >= 0x206A && cp <= 0x206F) ||   // Deprecated format characters (U+206A-U+206F)
        // BOM
        cp === 0xFEFF ||
        // Interlinear annotation anchors
        (cp >= 0xFFF9 && cp <= 0xFFFB) ||
        // Egyptian hieroglyphs (Unicode 14.0+ extends to U+1343F)
        (cp >= 0x13430 && cp <= 0x1343F) ||
        // Shorthand controls
        (cp >= 0x1BCA0 && cp <= 0x1BCA3) ||
        // Musical symbols
        (cp >= 0x1D173 && cp <= 0x1D17A) ||
        // Variation selector / language tags
        cp === 0xE0001 ||
        (cp >= 0xE0020 && cp <= 0xE007F)
    );
}

function isValidUTF8(str) {
    const len = str.length;
    for (let i = 0; i < len; i++) {
        const cp = str.charCodeAt(i);
        if (cp >= 0xD800 && cp <= 0xDBFF) {
            if (i + 1 >= len) {
                return false; // Lone high surrogate at end
            }
            const nextCp = str.charCodeAt(i + 1);
            if (nextCp < 0xDC00 || nextCp > 0xDFFF) {
                return false; // Not followed by low surrogate
            }
            i++; // Skip low surrogate - validated as part of pair
        } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
            return false; // Lone low surrogate
        }
    }
    return true;
}

function validateDisplayName(displayName) {
    if (!isValidUTF8(displayName)) {
        return { isValid: false, error: "display name must be valid UTF-8" };
    }

    const normalized = displayName.normalize('NFC');
    if (normalized !== displayName) {
        return { isValid: false, error: "display name must be NFC normalized" };
    }

    const runes = [...normalized];
    const runeCount = runes.length;

    if (runeCount > 64 || new TextEncoder().encode(normalized).length > 64) {
        return { isValid: false, error: "display name exceeds 64 characters or bytes" };
    }

    if (runeCount > 0) {
        const first = runes[0].codePointAt(0);
        const last = runes[runeCount - 1].codePointAt(0);

        if (isWhitespace(first) || isZs(first) || isControl(first)) {
            return { isValid: false, error: "display name cannot begin with whitespace or control characters" };
        }
        if (isWhitespace(last) || isZs(last) || isControl(last)) {
            return { isValid: false, error: "display name cannot end with whitespace or control characters" };
        }
    }

    for (const char of runes) {
        const cp = char.codePointAt(0);

        if (isControl(cp) || isCc(cp) || isCf(cp)) {
            return { isValid: false, error: "display name contains forbidden control or format characters" };
        }

        if (isZs(cp) && cp !== 0x0020) {
            return { isValid: false, error: "display name contains forbidden non-ASCII separator whitespace" };
        }

        if (
            cp === 0x200B || cp === 0x200C || cp === 0x200D || cp === 0xFEFF ||
            cp === 0x200E || cp === 0x200F || cp === 0x202A || cp === 0x202B ||
            cp === 0x202C || cp === 0x202D || cp === 0x202E || cp === 0x2066 ||
            cp === 0x2067 || cp === 0x2068 || cp === 0x2069
        ) {
            return { isValid: false, error: "display name contains forbidden zero-width or directional formatting characters" };
        }

        if (cp === 0x09 || cp === 0x0A || cp === 0x0D || cp === 0x0B || cp === 0x0C) {
            return { isValid: false, error: "display name contains forbidden whitespace characters" };
        }
    }

    return { isValid: true, normalizedName: normalized };
}

// Test vectors
const testVectors = [
    { name: "empty", input: "", expected: true },
    { name: "ascii", input: "Alice", expected: true },
    { name: "internal_space", input: "Alice Smith", expected: true },
    { name: "leading_whitespace", input: " Alice ", expected: false },
    { name: "trailing_whitespace", input: "Alice ", expected: false },
    { name: "nbsp_internal", input: "Alice Smith", expected: false },
    { name: "ideographic_space", input: "Alice　", expected: false },
    { name: "tab", input: "Alice\tSmith", expected: false },
    { name: "lf_newline", input: "Alice\nSmith", expected: false },
    { name: "zwsp", input: "Alice​bob", expected: false },
    { name: "lone_low_surrogate", input: "Alice\uDC00", expected: false },
    { name: "high_surrogate_alone", input: "\uD800", expected: false },
    { name: "low_surrogate_alone", input: "\uDC00", expected: false },
    { name: "valid_pair", input: "😀", expected: true }, // 😀
    { name: "supplementary_plane", input: "𝐀", expected: true }, // 𝐀
    { name: "max_code_points", input: "A".repeat(64), expected: true },
    { name: "over_max_code_points", input: "A".repeat(65), expected: false },
    { name: "max_bytes", input: "A".repeat(64), expected: true },
    { name: "over_max_bytes", input: "A".repeat(65), expected: false },
    { name: "composed_nfc", input: "é", expected: true },
    { name: "decomposed_no_nfc", input: "é", expected: false },
    { name: "control_u0009", input: "\tAlice", expected: false },
    { name: "control_cf", input: "​Alice", expected: false },
    { name: "zero_width_zb", input: "‌Alice", expected: false },
    { name: "directional_fm", input: "‍Alice", expected: false },
    { name: "bom", input: "﻿Alice", expected: false },
    { name: "cjk_ideographs", input: "日本語", expected: true },
    { name: "leading_nel", input: "\u0085Alice", expected: false },
    { name: "trailing_nel", input: "Alice\u0085", expected: false },
    { name: "leading_ls", input: " Alice", expected: false },
    { name: "trailing_ls", input: "Alice ", expected: false },
    { name: "leading_ps", input: " Alice", expected: false },
    { name: "trailing_ps", input: "Alice ", expected: false },
    { name: "internal_tab", input: "A\u0009B", expected: false },
    { name: "internal_newline", input: "A\u000A B", expected: false },
    { name: "cf_u206a", input: "A\u206AB", expected: false },
    { name: "cf_u206b", input: "A\u206BB", expected: false },
    { name: "cf_u206c", input: "A\u206CB", expected: false },
    { name: "cf_u206d", input: "A\u206DB", expected: false },
    { name: "cf_u206e", input: "A\u206EB", expected: false },
    { name: "cf_u206f", input: "A\u206FB", expected: false },
    { name: "leading_nbsp", input: " Alice", expected: false },
    { name: "trailing_nbsp", input: "Alice ", expected: false },
    { name: "leading_ogham", input: " Alice", expected: false },
    { name: "trailing_ogham", input: "Alice ", expected: false },
    { name: "leading_enquad", input: " Alice", expected: false },
    { name: "trailing_hair", input: "Alice ", expected: false },
    { name: "leading_nnsp", input: " Alice", expected: false },
    { name: "trailing_nnsp", input: "Alice ", expected: false },
    { name: "leading_mmath", input: " Alice", expected: false },
    { name: "trailing_mmath", input: "Alice ", expected: false },
    { name: "leading_ideographic", input: "　Alice", expected: false },
    { name: "trailing_ideographic", input: "Alice　", expected: false },
];

function runTests() {
    let passed = 0;
    let failed = 0;

    console.log("Running validation conformance tests...\n");

    for (const vector of testVectors) {
        const result = validateDisplayName(vector.input);
        const actual = result.isValid;
        const match = actual === vector.expected;

        if (match) {
            passed++;
            console.log(`✅ PASS: ${vector.name}`);
        } else {
            failed++;
            console.log(`❌ FAIL: ${vector.name}`);
            console.log(`   Input: "${vector.input}" (length: ${vector.input.length}, codepoints: ${[...vector.input].length})`);
            console.log(`   Expected: ${vector.expected ? 'valid' : 'invalid'}`);
            console.log(`   Actual: ${actual ? 'valid' : 'invalid'}`);
            if (result.error) console.log(`   Error: ${result.error}`);
        }
    }

    console.log(`\n--- Results: ${passed} passed, ${failed} failed ---`);
    return failed === 0;
}

const success = runTests();
process.exit(success ? 0 : 1);