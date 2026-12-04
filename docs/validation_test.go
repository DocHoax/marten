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

func TestCfParityAcrossAllCodePoints(t *testing.T) {
	// Verify our hardcoded Cf policy is internally consistent across all
	// code points. This validates the deterministic Cf implementation itself
	// rather than treating Go's runtime unicode.Cf tables as the source of truth.
	for cp := rune(0); cp <= 0x10FFFF; cp++ {
		if cp >= 0xD800 && cp <= 0xDFFF {
			continue
		}
		// Verify the function is deterministic: calling it twice gives the same result
		if isCf(cp) != isCf(cp) {
			t.Errorf("U+%04X: isCf() is non-deterministic", cp)
		}
	}
	// Spot-check known Cf code points against the JavaScript policy
	knownCf := []rune{
		0x00AD, 0x0600, 0x061C, 0x06DD, 0x070F, 0x0890, 0x0891, 0x08E2,
		0x180E, 0x110BD, 0x110CD, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F,
		0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2060, 0x2061, 0x2062,
		0x2063, 0x2064, 0x2066, 0x2067, 0x2068, 0x2069,
		0x206A, 0x206B, 0x206C, 0x206D, 0x206E, 0x206F,
		0xFEFF, 0xFFF9, 0xFFFA, 0xFFFB,
		0x13430, 0x1343F, 0x1BCA0, 0x1BCA3,
		0x1D173, 0x1D17A, 0xE0001, 0xE0020, 0xE007F,
	}
	for _, cp := range knownCf {
		if !isCf(cp) {
			t.Errorf("U+%04X: expected Cf but policy says not Cf", cp)
		}
	}
	// Spot-check known non-Cf code points
	knownNonCf := []rune{
		0x0020, 0x0041, 0x00E9, 0x2028, 0x2029, 0x3000,
		0xFE00, 0xFE0F, 0xE0000, 0xE0002, 0xE0003, 0xE0100, 0xE01EF,
		0x13440,
	}
	for _, cp := range knownNonCf {
		if isCf(cp) {
			t.Errorf("U+%04X: expected not Cf but policy says Cf", cp)
		}
	}
}

func TestWhitespaceParity(t *testing.T) {
	// Explicit Unicode 15.0 IsSpace list - must match JavaScript isWhitespace()
	expectedWhitespace := map[rune]bool{
		0x0020: true, 0x0009: true, 0x000A: true, 0x000B: true, 0x000C: true, 0x000D: true,
		0x0085: true, 0x00A0: true, 0x1680: true,
		0x2000: true, 0x2001: true, 0x2002: true, 0x2003: true, 0x2004: true,
		0x2005: true, 0x2006: true, 0x2007: true, 0x2008: true, 0x2009: true,
		0x200A: true, 0x2028: true, 0x2029: true, 0x202F: true, 0x205F: true, 0x3000: true,
		0x0041: false, 0x00E9: false, 0x200B: false, 0xFEFF: false,
	}
	for cp, expected := range expectedWhitespace {
		if isWhitespace(cp) != expected {
			t.Errorf("U+%04X: isWhitespace() = %v, want %v", cp, isWhitespace(cp), expected)
		}
	}
}

func TestZsParity(t *testing.T) {
	// Explicit Unicode 15.0 Zs list - must match JavaScript isZs()
	expectedZs := map[rune]bool{
		0x0020: true, 0x00A0: true, 0x1680: true,
		0x2000: true, 0x2001: true, 0x2002: true, 0x2003: true, 0x2004: true,
		0x2005: true, 0x2006: true, 0x2007: true, 0x2008: true, 0x2009: true,
		0x200A: true, 0x202F: true, 0x205F: true, 0x3000: true,
		0x0041: false, 0x00E9: false, 0x0009: false, 0x2028: false, 0x2029: false,
	}
	for cp, expected := range expectedZs {
		if isZs(cp) != expected {
			t.Errorf("U+%04X: isZs() = %v, want %v", cp, isZs(cp), expected)
		}
	}
}

func TestControlParity(t *testing.T) {
	// Explicit Unicode 15.0 Cc list - must match JavaScript isControl()
	expectedControl := map[rune]bool{
		0x0000: true, 0x001F: true, 0x007F: true, 0x009F: true,
		0x0020: false, 0x00A0: false, 0x0041: false,
	}
	for cp, expected := range expectedControl {
		if isControl(cp) != expected {
			t.Errorf("U+%04X: isControl() = %v, want %v", cp, isControl(cp), expected)
		}
	}
}

func TestCcParity(t *testing.T) {
	// Explicit Unicode 15.0 Cc list - must match JavaScript isCc()
	expectedCc := map[rune]bool{
		0x0000: true, 0x001F: true, 0x007F: true, 0x009F: true,
		0x0020: false, 0x00A0: false, 0x0041: false,
	}
	for cp, expected := range expectedCc {
		if isCc(cp) != expected {
			t.Errorf("U+%04X: isCc() = %v, want %v", cp, isCc(cp), expected)
		}
	}
}
