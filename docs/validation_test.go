package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type testVector struct {
	Name     string `json:"name"`
	Input    string `json:"input"`
	Expected bool   `json:"expected"`
}

func loadTestVectors() []testVector {
	path := filepath.Join("..", "test", "validation-vectors.json")
	data, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	var vectors []testVector
	if err := json.Unmarshal(data, &vectors); err != nil {
		panic(err)
	}
	return vectors
}

// ---------------------------------------------------------------------------
// Independent expected category tables.
//
// These tables define the project's explicit Unicode 15.0 category policy.
// They are written as standalone range data, NOT derived from calling the
// production helper functions (isWhitespace, isZs, isControl, isCc, isCf).
// This makes them independent of the implementation under test.
//
// Source of ranges: Unicode 15.0 DerivedGeneralCategory.txt, as reflected in
// Go src/unicode/tables.go (Unicode 14.0+ Cf ranges). The ranges below are the
// exact code points the project policy accepts as members of each category.
//
// NOTE: This is the project's explicit policy statement. It is not generated
// from the Unicode consortium's official data files directly. Maintaining a
// fully independent Unicode 15.0 dataset from the UCD is outside the scope of
// this reference-validation task; the tables below encode the same ranges that
// both the Go and JavaScript reference implementations hardcode.
// ---------------------------------------------------------------------------

// categoryRange is an inclusive [lo, hi] code-point range.
type categoryRange struct {
	lo, hi rune
}

// inRanges reports whether cp falls within any of the given ranges.
func inRanges(cp rune, ranges []categoryRange) bool {
	for _, r := range ranges {
		if cp >= r.lo && cp <= r.hi {
			return true
		}
	}
	return false
}

// expectedWhitespaceRanges is the Unicode 15.0 IsSpace category, explicitly
// enumerated. Must match both Go isWhitespace() and JavaScript isWhitespace().
var expectedWhitespaceRanges = []categoryRange{
	{0x0009, 0x000D}, // tab, LF, VT, FF, CR
	{0x0020, 0x0020}, // Space
	{0x0085, 0x0085}, // Next Line (NEL)
	{0x00A0, 0x00A0}, // No-Break Space
	{0x1680, 0x1680}, // Ogham Space Mark
	{0x2000, 0x200A}, // En Quad through Hair Space
	{0x2028, 0x2029}, // Line Separator, Paragraph Separator
	{0x202F, 0x202F}, // Narrow No-Break Space
	{0x205F, 0x205F}, // Medium Mathematical Space
	{0x3000, 0x3000}, // Ideographic Space
}

// expectedZsRanges is the Unicode 15.0 Zs (Space Separator) category, explicitly
// enumerated. Must match both Go isZs() and JavaScript isZs().
var expectedZsRanges = []categoryRange{
	{0x0020, 0x0020}, // Space
	{0x00A0, 0x00A0}, // No-Break Space
	{0x1680, 0x1680}, // Ogham Space Mark
	{0x2000, 0x200A}, // En Quad through Hair Space
	{0x202F, 0x202F}, // Narrow No-Break Space
	{0x205F, 0x205F}, // Medium Mathematical Space
	{0x3000, 0x3000}, // Ideographic Space
}

// expectedCcRanges is the Unicode 15.0 Cc (Control) category, explicitly
// enumerated. Must match both Go isCc() and JavaScript isCc().
var expectedCcRanges = []categoryRange{
	{0x0000, 0x001F},
	{0x007F, 0x009F},
}

// expectedCfRanges is the Unicode 15.0 Cf (Format) category, explicitly
// enumerated. Must match both Go isCf() and JavaScript isCf().
var expectedCfRanges = []categoryRange{
	{0x00AD, 0x00AD},   // Soft Hyphen
	{0x0600, 0x0605},   // Arabic formatting
	{0x061C, 0x061C},   // Arabic Letter Mark
	{0x06DD, 0x06DD},   // Arabic End of Ayah
	{0x070F, 0x070F},   // Syriac Abbreviation Mark
	{0x0890, 0x0891},   // Arabic Pound/Piastre Mark Above (Unicode 14.0+)
	{0x08E2, 0x08E2},   // Arabic Disputed End of Ayah
	{0x180E, 0x180E},   // Mongolian Vowel Separator
	{0x110BD, 0x110BD}, // Kaithi Number Sign
	{0x110CD, 0x110CD}, // Kaithi Number Sign Above
	{0x200B, 0x200F},   // Zero-width chars + Bidi marks
	{0x202A, 0x202E},   // Directional formatting
	{0x2060, 0x2064},   // Word joiner, invisible math
	{0x2066, 0x2069},   // LRI, RLI, FSI, PDI
	{0x206A, 0x206F},   // Deprecated format characters
	{0xFEFF, 0xFEFF},   // BOM
	{0xFFF9, 0xFFFB},   // Interlinear annotation anchors
	{0x13430, 0x1343F}, // Egyptian hieroglyphs (Unicode 14.0+)
	{0x1BCA0, 0x1BCA3}, // Shorthand format controls
	{0x1D173, 0x1D17A}, // Musical symbol controls
	{0xE0001, 0xE0001}, // Variation selector
	{0xE0020, 0xE007F}, // Tags
}

// countRanges returns the total number of individual code points covered by
// the given ranges (excluding surrogates).
func countRanges(ranges []categoryRange) int {
	total := 0
	for _, r := range ranges {
		for cp := r.lo; cp <= r.hi; cp++ {
			if cp >= 0xD800 && cp <= 0xDFFF {
				continue
			}
			total++
		}
	}
	return total
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

func TestValidationVectors(t *testing.T) {
	vectors := loadTestVectors()
	t.Logf("Running %d shared test vectors", len(vectors))
	for _, v := range vectors {
		t.Run(v.Name, func(t *testing.T) {
			ok, err := validateDisplayName(v.Input)
			if err != nil {
				ok = false
			}
			if ok != v.Expected {
				t.Errorf("validateDisplayName(%q) = %v, want %v", v.Input, ok, v.Expected)
			}
		})
	}
}

func TestU206aThroughU206fAreCf(t *testing.T) {
	// These code points MUST be in the Cf category per the deterministic policy
	for cp := rune(0x206A); cp <= 0x206F; cp++ {
		if !isCf(cp) {
			t.Errorf("U+%04X should be Cf but is not", cp)
		}
	}
}

func TestU2065IsNotCf(t *testing.T) {
	// U+2065 is NOT Cf per the deterministic policy
	if isCf(0x2065) {
		t.Errorf("U+2065 should NOT be Cf but is")
	}
}

func TestU13440IsNotCf(t *testing.T) {
	// U+13440 is NOT Cf per the deterministic policy (only through U+1343F)
	if isCf(0x13440) {
		t.Errorf("U+13440 should NOT be Cf but is")
	}
}

func TestCfExhaustive(t *testing.T) {
	// Exhaustive check: every non-surrogate code point is classified Cf or
	// not-Cf by isCf(), compared against the independent expectedCfRanges table.
	// This is NOT tautological — expectedCfRanges is written as standalone data,
	// not derived from isCf().
	total := 0
	mismatches := 0
	cfCount := 0
	for cp := rune(0); cp <= 0x10FFFF; cp++ {
		if cp >= 0xD800 && cp <= 0xDFFF {
			continue
		}
		total++
		expected := inRanges(cp, expectedCfRanges)
		actual := isCf(cp)
		if expected {
			cfCount++
		}
		if expected != actual {
			mismatches++
			if mismatches <= 10 {
				t.Errorf("U+%04X: Cf expected=%v actual=%v", cp, expected, actual)
			}
		}
	}
	t.Logf("Cf exhaustive: checked %d code points, %d are Cf, %d mismatches",
		total, cfCount, mismatches)
	if mismatches > 0 {
		t.Errorf("Cf exhaustive: %d mismatches between isCf() and expectedCfRanges", mismatches)
	}
}

func TestWhitespaceExhaustive(t *testing.T) {
	// Exhaustive check: every non-surrogate code point is classified whitespace
	// or not-whitespace by isWhitespace(), compared against the independent
	// expectedWhitespaceRanges table.
	total := 0
	mismatches := 0
	wsCount := 0
	for cp := rune(0); cp <= 0x10FFFF; cp++ {
		if cp >= 0xD800 && cp <= 0xDFFF {
			continue
		}
		total++
		expected := inRanges(cp, expectedWhitespaceRanges)
		actual := isWhitespace(cp)
		if expected {
			wsCount++
		}
		if expected != actual {
			mismatches++
			if mismatches <= 10 {
				t.Errorf("U+%04X: whitespace expected=%v actual=%v", cp, expected, actual)
			}
		}
	}
	t.Logf("Whitespace exhaustive: checked %d code points, %d are whitespace, %d mismatches",
		total, wsCount, mismatches)
	if mismatches > 0 {
		t.Errorf("Whitespace exhaustive: %d mismatches between isWhitespace() and expectedWhitespaceRanges", mismatches)
	}
}

func TestZsExhaustive(t *testing.T) {
	// Exhaustive check: every non-surrogate code point is classified Zs or
	// not-Zs by isZs(), compared against the independent expectedZsRanges table.
	total := 0
	mismatches := 0
	zsCount := 0
	for cp := rune(0); cp <= 0x10FFFF; cp++ {
		if cp >= 0xD800 && cp <= 0xDFFF {
			continue
		}
		total++
		expected := inRanges(cp, expectedZsRanges)
		actual := isZs(cp)
		if expected {
			zsCount++
		}
		if expected != actual {
			mismatches++
			if mismatches <= 10 {
				t.Errorf("U+%04X: Zs expected=%v actual=%v", cp, expected, actual)
			}
		}
	}
	t.Logf("Zs exhaustive: checked %d code points, %d are Zs, %d mismatches",
		total, zsCount, mismatches)
	if mismatches > 0 {
		t.Errorf("Zs exhaustive: %d mismatches between isZs() and expectedZsRanges", mismatches)
	}
}

func TestCcExhaustive(t *testing.T) {
	// Exhaustive check: every non-surrogate code point is classified Cc or
	// not-Cc by isCc(), compared against the independent expectedCcRanges table.
	total := 0
	mismatches := 0
	ccCount := 0
	for cp := rune(0); cp <= 0x10FFFF; cp++ {
		if cp >= 0xD800 && cp <= 0xDFFF {
			continue
		}
		total++
		expected := inRanges(cp, expectedCcRanges)
		actual := isCc(cp)
		if expected {
			ccCount++
		}
		if expected != actual {
			mismatches++
			if mismatches <= 10 {
				t.Errorf("U+%04X: Cc expected=%v actual=%v", cp, expected, actual)
			}
		}
	}
	t.Logf("Cc exhaustive: checked %d code points, %d are Cc, %d mismatches",
		total, ccCount, mismatches)
	if mismatches > 0 {
		t.Errorf("Cc exhaustive: %d mismatches between isCc() and expectedCcRanges", mismatches)
	}
}

func TestControlExhaustive(t *testing.T) {
	// Exhaustive check: every non-surrogate code point is classified Control or
	// not-Control by isControl(), compared against the independent expectedCcRanges
	// table (Control == Cc in Unicode 15.0).
	total := 0
	mismatches := 0
	controlCount := 0
	for cp := rune(0); cp <= 0x10FFFF; cp++ {
		if cp >= 0xD800 && cp <= 0xDFFF {
			continue
		}
		total++
		expected := inRanges(cp, expectedCcRanges)
		actual := isControl(cp)
		if expected {
			controlCount++
		}
		if expected != actual {
			mismatches++
			if mismatches <= 10 {
				t.Errorf("U+%04X: Control expected=%v actual=%v", cp, expected, actual)
			}
		}
	}
	t.Logf("Control exhaustive: checked %d code points, %d are Control, %d mismatches",
		total, controlCount, mismatches)
	if mismatches > 0 {
		t.Errorf("Control exhaustive: %d mismatches between isControl() and expectedCcRanges", mismatches)
	}
}

func TestCategoryRangeCounts(t *testing.T) {
	// Document the expected number of code points in each category, as defined
	// by the independent tables. These are the counts the production helpers
	// must match.
	cfExpected := countRanges(expectedCfRanges)
	wsExpected := countRanges(expectedWhitespaceRanges)
	zsExpected := countRanges(expectedZsRanges)
	ccExpected := countRanges(expectedCcRanges)

	t.Logf("Expected category counts: Cf=%d Whitespace=%d Zs=%d Cc=%d",
		cfExpected, wsExpected, zsExpected, ccExpected)

	if cfExpected != 170 {
		t.Errorf("expected Cf range count = 170, got %d", cfExpected)
	}
	if wsExpected != 25 {
		t.Errorf("expected Whitespace range count = 25, got %d", wsExpected)
	}
	if zsExpected != 17 {
		t.Errorf("expected Zs range count = 17, got %d", zsExpected)
	}
	if ccExpected != 65 {
		t.Errorf("expected Cc range count = 65, got %d", ccExpected)
	}
}
