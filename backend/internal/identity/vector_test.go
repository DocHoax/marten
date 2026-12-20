package identity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

type AdversarialUnicodeVector struct {
	Name          string `json:"name"`
	Input         string `json:"input"`
	Valid         bool   `json:"valid"`
	ErrorCategory string `json:"error_category"`
}

// SharedCryptoVectors defines the structure of tests/shared_crypto_vectors.json
type SharedCryptoVectors struct {
	SharedVectors struct {
		FixedNonceHex             string                     `json:"fixed_nonce_hex"`
		FixedPubKeyHex            string                     `json:"fixed_pub_key_hex"`
		DisplayName               string                     `json:"display_name"`
		DisplayNameAlice2         string                     `json:"display_name_alice2"`
		ExpectedRegHex            string                     `json:"expected_reg_hex"`
		ExpectedAlice2Hex         string                     `json:"expected_alice2_hex"`
		ExpectedAuthHex           string                     `json:"expected_auth_hex"`
		InteropSeedHex            string                     `json:"interop_seed_hex"`
		InteropPubKeyHex          string                     `json:"interop_pub_key_hex"`
		InteropRegSigHex          string                     `json:"interop_reg_sig_hex"`
		InteropAuthSigHex         string                     `json:"interop_auth_sig_hex"`
		AdversarialUnicodeVectors []AdversarialUnicodeVector `json:"adversarial_unicode_vectors"`
	} `json:"shared_vectors"`
}

func loadSharedVectors(t *testing.T) SharedCryptoVectors {
	_, filename, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatalf("failed to get caller info")
	}
	repoRoot := filepath.Join(filepath.Dir(filename), "..", "..", "..")
	vectorPath := filepath.Join(repoRoot, "tests", "shared_crypto_vectors.json")

	data, err := os.ReadFile(vectorPath)
	if err != nil {
		fallbackPaths := []string{
			filepath.Join("..", "..", "..", "tests", "shared_crypto_vectors.json"),
			filepath.Join("..", "tests", "shared_crypto_vectors.json"),
			"tests/shared_crypto_vectors.json",
		}
		for _, fp := range fallbackPaths {
			data, err = os.ReadFile(fp)
			if err == nil {
				break
			}
		}
		if err != nil {
			t.Fatalf("failed to read shared_crypto_vectors.json: %v", err)
		}
	}

	var vectors SharedCryptoVectors
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatalf("failed to parse shared_crypto_vectors.json: %v", err)
	}
	return vectors
}

func TestSharedCryptoVectors_ConsumptionAndInterop(t *testing.T) {
	vectors := loadSharedVectors(t)
	sv := vectors.SharedVectors

	// 1. Decode fixed vectors from JSON fixture
	fixedNonce, err := hex.DecodeString(sv.FixedNonceHex)
	if err != nil {
		t.Fatalf("invalid fixed_nonce_hex: %v", err)
	}
	fixedPubKey, err := hex.DecodeString(sv.FixedPubKeyHex)
	if err != nil {
		t.Fatalf("invalid fixed_pub_key_hex: %v", err)
	}

	// 2. Consume fixture values for registration serialization assertion
	regPayload, err := SerializeRegistrationPayload(fixedNonce, fixedPubKey, sv.DisplayName)
	if err != nil {
		t.Fatalf("SerializeRegistrationPayload failed: %v", err)
	}
	expectedRegBytes, err := hex.DecodeString(sv.ExpectedRegHex)
	if err != nil {
		t.Fatalf("invalid expected_reg_hex: %v", err)
	}
	if !bytes.Equal(regPayload, expectedRegBytes) {
		t.Errorf("Go fixture mismatch for registration payload:\ngot:  %x\nwant: %x", regPayload, expectedRegBytes)
	}

	// 3. Consume fixture values for Alice2 registration serialization assertion
	regAlice2Payload, err := SerializeRegistrationPayload(fixedNonce, fixedPubKey, sv.DisplayNameAlice2)
	if err != nil {
		t.Fatalf("SerializeRegistrationPayload for Alice2 failed: %v", err)
	}
	expectedAlice2Bytes, err := hex.DecodeString(sv.ExpectedAlice2Hex)
	if err != nil {
		t.Fatalf("invalid expected_alice2_hex: %v", err)
	}
	if !bytes.Equal(regAlice2Payload, expectedAlice2Bytes) {
		t.Errorf("Go fixture mismatch for Alice2 registration payload:\ngot:  %x\nwant: %x", regAlice2Payload, expectedAlice2Bytes)
	}

	// 4. Consume fixture values for authentication serialization assertion
	authPayload, err := SerializeAuthPayload(fixedNonce, fixedPubKey)
	if err != nil {
		t.Fatalf("SerializeAuthPayload failed: %v", err)
	}
	expectedAuthBytes, err := hex.DecodeString(sv.ExpectedAuthHex)
	if err != nil {
		t.Fatalf("invalid expected_auth_hex: %v", err)
	}
	if !bytes.Equal(authPayload, expectedAuthBytes) {
		t.Errorf("Go fixture mismatch for authentication payload:\ngot:  %x\nwant: %x", authPayload, expectedAuthBytes)
	}

	// 5. Demonstrate actual bidirectional signature exchange and interoperability with TypeScript fixture
	interopSeed, err := hex.DecodeString(sv.InteropSeedHex)
	if err != nil {
		t.Fatalf("invalid interop_seed_hex: %v", err)
	}
	interopPubKeyExpected, err := hex.DecodeString(sv.InteropPubKeyHex)
	if err != nil {
		t.Fatalf("invalid interop_pub_key_hex: %v", err)
	}

	privKey := ed25519.NewKeyFromSeed(interopSeed)
	pubKeyDerived := privKey.Public().(ed25519.PublicKey)

	if !bytes.Equal(pubKeyDerived, interopPubKeyExpected) {
		t.Errorf("interop public key derivation mismatch:\ngot:  %x\nwant: %x", pubKeyDerived, interopPubKeyExpected)
	}

	tsRegPayload, err := SerializeRegistrationPayload(fixedNonce, pubKeyDerived, sv.DisplayName)
	if err != nil {
		t.Fatalf("failed to serialize TS interop reg payload: %v", err)
	}
	interopRegSig, err := hex.DecodeString(sv.InteropRegSigHex)
	if err != nil {
		t.Fatalf("invalid interop_reg_sig_hex: %v", err)
	}

	validRegSig, err := VerifyRegistrationSignature(pubKeyDerived, fixedNonce, sv.DisplayName, interopRegSig)
	if err != nil || !validRegSig {
		t.Errorf("Go failed to verify TypeScript-generated registration signature: valid=%v, err=%v", validRegSig, err)
	}

	tsAuthPayload, err := SerializeAuthPayload(fixedNonce, pubKeyDerived)
	if err != nil {
		t.Fatalf("failed to serialize TS interop auth payload: %v", err)
	}
	interopAuthSig, err := hex.DecodeString(sv.InteropAuthSigHex)
	if err != nil {
		t.Fatalf("invalid interop_auth_sig_hex: %v", err)
	}

	validAuthSig, err := VerifyAuthSignature(pubKeyDerived, fixedNonce, interopAuthSig)
	if err != nil || !validAuthSig {
		t.Errorf("Go failed to verify TypeScript-generated authentication signature: valid=%v, err=%v", validAuthSig, err)
	}

	// Go-generated signatures verified in Go & ready for TS verification
	goRegSig := ed25519.Sign(privKey, tsRegPayload)
	validGoReg, err := VerifyRegistrationSignature(pubKeyDerived, fixedNonce, sv.DisplayName, goRegSig)
	if err != nil || !validGoReg {
		t.Errorf("Go failed to verify its own registration signature: valid=%v, err=%v", validGoReg, err)
	}

	goAuthSig := ed25519.Sign(privKey, tsAuthPayload)
	validGoAuth, err := VerifyAuthSignature(pubKeyDerived, fixedNonce, goAuthSig)
	if err != nil || !validGoAuth {
		t.Errorf("Go failed to verify its own authentication signature: valid=%v, err=%v", validGoAuth, err)
	}

	// Negative tests
	modifiedRegSig := make([]byte, len(interopRegSig))
	copy(modifiedRegSig, interopRegSig)
	modifiedRegSig[0] ^= 0xFF
	validModReg, _ := VerifyRegistrationSignature(pubKeyDerived, fixedNonce, sv.DisplayName, modifiedRegSig)
	if validModReg {
		t.Errorf("security flaw: Go accepted modified TypeScript registration signature")
	}

	modifiedAuthSig := make([]byte, len(interopAuthSig))
	copy(modifiedAuthSig, interopAuthSig)
	modifiedAuthSig[0] ^= 0xFF
	validModAuth, _ := VerifyAuthSignature(pubKeyDerived, fixedNonce, modifiedAuthSig)
	if validModAuth {
		t.Errorf("security flaw: Go accepted modified TypeScript authentication signature")
	}

	validCrossDomain, _ := VerifyAuthSignature(pubKeyDerived, fixedNonce, interopRegSig)
	if validCrossDomain {
		t.Errorf("security flaw: Go accepted registration signature as authentication signature (cross-domain failure)")
	}
}

func TestSharedCryptoVectors_AdversarialUnicode(t *testing.T) {
	vectors := loadSharedVectors(t)
	for _, vec := range vectors.SharedVectors.AdversarialUnicodeVectors {
		t.Run(vec.Name, func(t *testing.T) {
			valid, err := ValidateDisplayName(vec.Input)
			if vec.Valid {
				if err != nil || !valid {
					t.Errorf("expected vector %q (input: %q) to be valid, but got valid=%v, err=%v", vec.Name, vec.Input, valid, err)
				}
			} else {
				if err == nil && valid {
					t.Errorf("expected vector %q (input: %q) to be rejected by display name policy, but it passed", vec.Name, vec.Input)
				}
			}
		})
	}
}
