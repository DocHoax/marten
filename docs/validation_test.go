package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"unicode"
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
	// These code points MUST be in the Cf category per Go's unicode.Cf
	for cp := rune(0x206A); cp <= 0x206F; cp++ {
		if !unicodeIsCf(cp) {
			t.Errorf("U+%04X should be Cf but is not", cp)
		}
	}
}

func TestU2065IsNotCf(t *testing.T) {
	// U+2065 is NOT Cf per Go's unicode.Cf
	if unicodeIsCf(0x2065) {
		t.Errorf("U+2065 should NOT be Cf but is")
	}
}

func TestU13440IsNotCf(t *testing.T) {
	// U+13440 is NOT Cf per Go's unicode.Cf (only through U+1343F)
	if unicodeIsCf(0x13440) {
		t.Errorf("U+13440 should NOT be Cf but is")
	}
}

func unicodeIsCf(cp rune) bool {
	return unicode.Is(unicode.Cf, cp)
}

func TestCfParityAcrossAllCodePoints(t *testing.T) {
	// Verify our hardcoded Cf list matches Go's unicode.Cf for all code points.
	// This catches any future divergence between the two implementations.
	for cp := rune(0); cp <= 0x10FFFF; cp++ {
		if cp >= 0xD800 && cp <= 0xDFFF {
			continue
		}
		goCf := unicode.Is(unicode.Cf, cp)
		jsCf := hardcodedIsCf(cp)
		if goCf != jsCf {
			t.Errorf("U+%04X: Go Cf=%v, JS Cf=%v", cp, goCf, jsCf)
		}
	}
}

func hardcodedIsCf(cp rune) bool {
	// This mirrors the JavaScript isCf() implementation exactly.
	return cp == 0x00AD ||
		(cp >= 0x0600 && cp <= 0x0605) || cp == 0x061C || cp == 0x06DD || cp == 0x070F ||
		(cp >= 0x0890 && cp <= 0x0891) ||
		cp == 0x08E2 || cp == 0x180E || cp == 0x110BD || cp == 0x110CD ||
		(cp >= 0x200B && cp <= 0x200F) ||
		(cp >= 0x202A && cp <= 0x202E) ||
		(cp >= 0x2060 && cp <= 0x2064) ||
		cp == 0x2066 || cp == 0x2067 || cp == 0x2068 || cp == 0x2069 ||
		(cp >= 0x206A && cp <= 0x206F) ||
		cp == 0xFEFF ||
		(cp >= 0xFFF9 && cp <= 0xFFFB) ||
		(cp >= 0x13430 && cp <= 0x1343F) ||
		(cp >= 0x1BCA0 && cp <= 0x1BCA3) ||
		(cp >= 0x1D173 && cp <= 0x1D17A) ||
		cp == 0xE0001 ||
		(cp >= 0xE0020 && cp <= 0xE007F)
}
