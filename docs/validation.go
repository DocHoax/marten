package main

import (
	"fmt"
	"os"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// validateDisplayName validates a display name against the Marten policy.
// Mirrors the JavaScript/TypeScript reference implementation exactly for
// cross-platform consistency. All category decisions use explicit hardcoded
// Unicode 15.0 code-point ranges so results are deterministic regardless of
// the Go toolchain's Unicode version.
func validateDisplayName(displayName string) (isValid bool, err error) {
	// Check raw bytes for invalid UTF-8, including lone surrogate code points
	// (U+D800-U+DFFF) which are not valid Unicode scalar values. Go's `range`
	// over a string converts invalid sequences to U+FFFD, so we must inspect
	// bytes directly to catch surrogates before they are masked.
	if !utf8.ValidString(displayName) {
		return false, fmt.Errorf("display name must be valid UTF-8")
	}
	if norm.NFC.String(displayName) != displayName {
		return false, fmt.Errorf("display name must be NFC normalized")
	}
	runes := []rune(displayName)
	runeCount := len(runes)

	// Dual length bounds: max 64 code points, max 64 bytes UTF-8
	nameBytes := []byte(displayName)
	if runeCount > 64 || len(nameBytes) > 64 {
		return false, fmt.Errorf("display name exceeds 64 characters or bytes")
	}

	if runeCount > 0 {
		first := runes[0]
		last := runes[runeCount-1]
		if isWhitespace(first) || isZs(first) || isControl(first) {
			return false, fmt.Errorf("display name cannot begin with whitespace or control characters")
		}
		if isWhitespace(last) || isZs(last) || isControl(last) {
			return false, fmt.Errorf("display name cannot end with whitespace or control characters")
		}
	}

	for _, r := range runes {
		// Reject lone surrogates (U+D800-U+DFFF): not valid Unicode scalar
		// values. Go's JSON unmarshaling preserves lone surrogate escapes
		// (\uD800, \uDC00) as actual rune values, so we must check explicitly.
		if r >= 0xD800 && r <= 0xDFFF {
			return false, fmt.Errorf("display name contains invalid surrogate code point")
		}
		if isControl(r) || isCc(r) || isCf(r) {
			return false, fmt.Errorf("display name contains forbidden control or format characters")
		}
		if isZs(r) && r != ' ' {
			return false, fmt.Errorf("display name contains forbidden non-ASCII separator whitespace")
		}
		if isForbiddenZeroWidthOrDirectional(r) {
			return false, fmt.Errorf("display name contains forbidden zero-width or directional formatting characters")
		}
		if r == '\t' || r == '\n' || r == '\r' || r == '\v' || r == '\f' {
			return false, fmt.Errorf("display name contains forbidden whitespace characters")
		}
	}
	return true, nil
}

// isWhitespace implements Unicode 15.0 IsSpace deterministically.
// Explicit list matches the JavaScript isWhitespace() helper exactly:
// U+0020, U+0009-U+000D, U+0085, U+00A0, U+1680, U+2000-U+200A,
// U+2028, U+2029, U+202F, U+205F, U+3000.
func isWhitespace(cp rune) bool {
	return cp == 0x0020 || // Space (U+0020)
		cp == 0x09 || cp == 0x0A || cp == 0x0B || cp == 0x0C || cp == 0x0D || // tab, LF, VT, FF, CR
		cp == 0x0085 || cp == 0x00A0 || cp == 0x1680 ||
		(cp >= 0x2000 && cp <= 0x200A) ||
		cp == 0x2028 || cp == 0x2029 ||
		cp == 0x202F || cp == 0x205F || cp == 0x3000
}

// isZs implements Unicode 15.0 Zs (Space Separator) deterministically.
// Explicit list matches the JavaScript isZs() helper exactly:
// U+0020, U+00A0, U+1680, U+2000-U+200A, U+202F, U+205F, U+3000.
func isZs(cp rune) bool {
	return cp == 0x0020 || cp == 0x00A0 || cp == 0x1680 ||
		(cp >= 0x2000 && cp <= 0x200A) ||
		cp == 0x202F || cp == 0x205F || cp == 0x3000
}

// isControl implements Unicode 15.0 Cc (Control) deterministically.
// Ranges U+0000-U+001F and U+007F-U+009F.
func isControl(cp rune) bool {
	return (cp >= 0x00 && cp <= 0x1F) || (cp >= 0x7F && cp <= 0x9F)
}

// isCc implements Unicode 15.0 Cc (Control) deterministically.
// Same ranges as isControl: U+0000-U+001F and U+007F-U+009F.
func isCc(cp rune) bool {
	return (cp <= 0x1F) || (cp >= 0x7F && cp <= 0x9F)
}

// isCf implements Unicode 15.0 Cf (Format) deterministically.
// Explicit list matches the JavaScript isCf() helper exactly and is derived
// from Go src/unicode/tables.go (Unicode 14.0+ Cf ranges).
func isCf(cp rune) bool {
	return cp == 0x00AD ||        // Soft Hyphen
		// Arabic formatting (Unicode 14.0+ adds U+0890-U+0891)
		(cp >= 0x0600 && cp <= 0x0605) || cp == 0x061C || cp == 0x06DD || cp == 0x070F ||
		(cp >= 0x0890 && cp <= 0x0891) ||
		// Syriac
		cp == 0x08E2 ||
		// Mongolian
		cp == 0x180E ||
		// Kaithi number signs
		cp == 0x110BD ||
		cp == 0x110CD ||
		// Common Cf characters
		(cp >= 0x200B && cp <= 0x200F) ||   // Zero-width chars
		(cp >= 0x202A && cp <= 0x202E) ||   // Directional formatting
		(cp >= 0x2060 && cp <= 0x2064) ||   // Word joiner, invisible math
		cp == 0x2066 || cp == 0x2067 || cp == 0x2068 || cp == 0x2069 ||
		(cp >= 0x206A && cp <= 0x206F) ||   // Deprecated format characters (U+206A-U+206F)
		// BOM
		cp == 0xFEFF ||
		// Interlinear annotation anchors
		(cp >= 0xFFF9 && cp <= 0xFFFB) ||
		// Egyptian hieroglyphs (Unicode 14.0+ extends to U+1343F)
		(cp >= 0x13430 && cp <= 0x1343F) ||
		// Shorthand controls
		(cp >= 0x1BCA0 && cp <= 0x1BCA3) ||
		// Musical symbols
		(cp >= 0x1D173 && cp <= 0x1D17A) ||
		// Variation selector / language tags
		cp == 0xE0001 ||
		(cp >= 0xE0020 && cp <= 0xE007F)
}

// isForbiddenZeroWidthOrDirectional reports whether the rune is one of the
// explicitly listed zero-width / directional formatting characters.
func isForbiddenZeroWidthOrDirectional(r rune) bool {
	return r == 0x200B || // Zero-width space
		r == 0x200C || // Zero-width non-joiner
		r == 0x200D || // Zero-width joiner
		r == 0xFEFF || // BOM / zero-width no-break space
		r == 0x200E || // Left-to-right mark
		r == 0x200F || // Right-to-left mark
		r == 0x202A || // Left-to-right embedding
		r == 0x202B || // Right-to-left embedding
		r == 0x202C || // Pop directional formatting
		r == 0x202D || // Left-to-right override
		r == 0x202E || // Right-to-left override
		r == 0x2066 || // Left-to-right isolate
		r == 0x2067 || // Right-to-left isolate
		r == 0x2068 || // First strong isolate
		r == 0x2069    // Pop directional isolate
}

func main() {
	// Standalone usage: validate a single display name passed as argument.
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: go run validation.go <display-name>")
		os.Exit(2)
	}
	ok, err := validateDisplayName(os.Args[1])
	if err != nil {
		fmt.Printf("INVALID: %s\n", err)
		os.Exit(1)
	}
	if ok {
		fmt.Printf("VALID\n")
	} else {
		fmt.Printf("INVALID\n")
	}
}
