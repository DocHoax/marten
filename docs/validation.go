package main

import (
	"fmt"
	"os"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// validateDisplayName validates a display name against the Marten policy.
// Mirrors the JavaScript/TypeScript reference implementation exactly for
// cross-platform consistency.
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
		if isWhitespace(first) || isZs(first) || unicode.IsControl(first) {
			return false, fmt.Errorf("display name cannot begin with whitespace or control characters")
		}
		if isWhitespace(last) || isZs(last) || unicode.IsControl(last) {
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
		if unicode.IsControl(r) || unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			return false, fmt.Errorf("display name contains forbidden control or format characters")
		}
		if unicode.Is(unicode.Zs, r) && r != ' ' {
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

// isWhitespace matches Go's unicode.IsSpace exactly.
func isWhitespace(cp rune) bool {
	return unicode.IsSpace(cp)
}

// isZs matches Go's unicode.Zs exactly.
func isZs(cp rune) bool {
	return unicode.Is(unicode.Zs, cp)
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
