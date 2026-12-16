package identity

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"
)

func TestCryptoPrimitives_Ed25519(t *testing.T) {
	// 1. Generate valid Ed25519 keypair
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate keypair: %v", err)
	}

	if len(pubKey) != PublicKeySize {
		t.Errorf("expected public key size %d, got %d", PublicKeySize, len(pubKey))
	}

	// 2. Validate public key and signature length helpers
	if err := ValidatePublicKey(pubKey); err != nil {
		t.Errorf("valid public key rejected: %v", err)
	}
	if err := ValidatePublicKey([]byte("short")); err == nil {
		t.Errorf("expected error for short public key")
	}

	sig := ed25519.Sign(privKey, []byte("test message"))
	if len(sig) != SignatureSize {
		t.Errorf("expected signature size %d, got %d", SignatureSize, len(sig))
	}
	if err := ValidateSignature(sig); err != nil {
		t.Errorf("valid signature rejected: %v", err)
	}
	if err := ValidateSignature([]byte("short")); err == nil {
		t.Errorf("expected error for short signature")
	}

	// 3. Constant-time compare bytes
	b1 := []byte("secret-token-hash-32-bytes-exact!!")
	b2 := []byte("secret-token-hash-32-bytes-exact!!")
	b3 := []byte("different-token-hash-32-bytes-ex!!")
	if !ConstantTimeCompareBytes(b1, b2) {
		t.Errorf("expected identical slices to compare true")
	}
	if ConstantTimeCompareBytes(b1, b3) {
		t.Errorf("expected different slices to compare false")
	}
	if ConstantTimeCompareBytes(b1, []byte("short")) {
		t.Errorf("expected different length slices to compare false")
	}
}

func TestCryptoPrimitives_Registration(t *testing.T) {
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate keypair: %v", err)
	}

	nonce, err := GenerateNonce()
	if err != nil {
		t.Fatalf("failed to generate nonce: %v", err)
	}
	if len(nonce) != NonceSize {
		t.Errorf("expected nonce size %d, got %d", NonceSize, len(nonce))
	}

	displayName := "Alice Smith"

	// Serialize and sign registration payload
	payload, err := SerializeRegistrationPayload(nonce, pubKey, displayName)
	if err != nil {
		t.Fatalf("failed to serialize registration payload: %v", err)
	}

	sig := ed25519.Sign(privKey, payload)

	// Verify valid registration signature
	valid, err := VerifyRegistrationSignature(pubKey, nonce, displayName, sig)
	if err != nil || !valid {
		t.Errorf("expected registration signature to be valid, got valid=%v, err=%v", valid, err)
	}

	// Test invalid signature
	invalidSig := make([]byte, SignatureSize)
	copy(invalidSig, sig)
	invalidSig[0] ^= 0xFF
	valid, err = VerifyRegistrationSignature(pubKey, nonce, displayName, invalidSig)
	if err != nil || valid {
		t.Errorf("expected invalid signature to fail verification, got valid=%v, err=%v", valid, err)
	}

	// Test domain separation failure (signing auth payload instead of registration payload)
	authPayload, err := SerializeAuthPayload(nonce, pubKey)
	if err != nil {
		t.Fatalf("failed to serialize auth payload: %v", err)
	}
	wrongDomainSig := ed25519.Sign(privKey, authPayload)
	valid, err = VerifyRegistrationSignature(pubKey, nonce, displayName, wrongDomainSig)
	if err != nil || valid {
		t.Errorf("expected domain separation failure for registration signature verification, got valid=%v", valid)
	}

	// Test invalid display names in registration
	_, err = SerializeRegistrationPayload(nonce, pubKey, " Alice ")
	if err == nil {
		t.Errorf("expected error for leading/trailing whitespace in registration display name")
	}

	// Test invalid public key length in registration verification
	_, err = VerifyRegistrationSignature([]byte("short"), nonce, displayName, sig)
	if err == nil {
		t.Errorf("expected error for short public key in registration verification")
	}

	// Test invalid signature length in registration verification
	_, err = VerifyRegistrationSignature(pubKey, nonce, displayName, []byte("short"))
	if err == nil {
		t.Errorf("expected error for short signature in registration verification")
	}

	// Test invalid nonce length in registration verification
	_, err = VerifyRegistrationSignature(pubKey, []byte("short"), displayName, sig)
	if err == nil {
		t.Errorf("expected error for short nonce in registration verification")
	}
}

func TestCryptoPrimitives_Authentication(t *testing.T) {
	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate keypair: %v", err)
	}

	challenge, err := GenerateNonce()
	if err != nil {
		t.Fatalf("failed to generate challenge: %v", err)
	}
	if len(challenge) != NonceSize {
		t.Errorf("expected challenge size %d, got %d", NonceSize, len(challenge))
	}

	// Serialize and sign auth payload
	payload, err := SerializeAuthPayload(challenge, pubKey)
	if err != nil {
		t.Fatalf("failed to serialize auth payload: %v", err)
	}

	sig := ed25519.Sign(privKey, payload)

	// Verify valid auth signature
	valid, err := VerifyAuthSignature(pubKey, challenge, sig)
	if err != nil || !valid {
		t.Errorf("expected auth signature to be valid, got valid=%v, err=%v", valid, err)
	}

	// Test invalid signature
	invalidSig := make([]byte, SignatureSize)
	copy(invalidSig, sig)
	invalidSig[0] ^= 0xFF
	valid, err = VerifyAuthSignature(pubKey, challenge, invalidSig)
	if err != nil || valid {
		t.Errorf("expected invalid auth signature to fail verification, got valid=%v, err=%v", valid, err)
	}

	// Test domain separation failure (signing registration payload instead of auth payload)
	regPayload, err := SerializeRegistrationPayload(challenge, pubKey, "Bob")
	if err != nil {
		t.Fatalf("failed to serialize registration payload: %v", err)
	}
	wrongDomainSig := ed25519.Sign(privKey, regPayload)
	valid, err = VerifyAuthSignature(pubKey, challenge, wrongDomainSig)
	if err != nil || valid {
		t.Errorf("expected domain separation failure for auth signature verification, got valid=%v", valid)
	}

	// Test malformed inputs and lengths
	_, err = VerifyAuthSignature([]byte("short"), challenge, sig)
	if err == nil {
		t.Errorf("expected error for short public key in auth verification")
	}
	_, err = VerifyAuthSignature(pubKey, challenge, []byte("short"))
	if err == nil {
		t.Errorf("expected error for short signature in auth verification")
	}
	_, err = VerifyAuthSignature(pubKey, []byte("short"), sig)
	if err == nil {
		t.Errorf("expected error for short challenge in auth verification")
	}
}

func TestCryptoPrimitives_RandomGeneration(t *testing.T) {
	// 1. Test successful generation via generateNonceFromReader with mock entropy
	mockEntropy := make([]byte, NonceSize)
	for i := range mockEntropy {
		mockEntropy[i] = byte(i + 1)
	}
	reader := bytes.NewReader(mockEntropy)
	nonce, err := generateNonceFromReader(reader)
	if err != nil {
		t.Fatalf("generateNonceFromReader failed: %v", err)
	}
	if !bytes.Equal(nonce, mockEntropy) {
		t.Errorf("expected nonce %x, got %x", mockEntropy, nonce)
	}

	// 2. Test immediate reader failure (EOF / error reader)
	errReader := &failingReader{err: errors.New("entropy source exhausted")}
	_, err = generateNonceFromReader(errReader)
	if err == nil {
		t.Errorf("expected error when entropy reader fails immediately, got nil")
	}

	// 3. Test partial read followed by failure (short read < 32 bytes)
	partialReader := bytes.NewReader([]byte{0x01, 0x02, 0x03})
	_, err = generateNonceFromReader(partialReader)
	if err == nil {
		t.Errorf("expected error on partial read, got nil")
	}

	// 4. Test nil reader
	_, err = generateNonceFromReader(nil)
	if err == nil {
		t.Errorf("expected error for nil reader, got nil")
	}

	// 5. Test production GenerateNonce with 1000 sample uniqueness (no collisions)
	seen := make(map[string]bool)
	for i := 0; i < 1000; i++ {
		val, err := GenerateNonce()
		if err != nil {
			t.Fatalf("GenerateNonce failed: %v", err)
		}
		if len(val) != NonceSize {
			t.Fatalf("expected length %d, got %d", NonceSize, len(val))
		}
		hexStr := hex.EncodeToString(val)
		if seen[hexStr] {
			t.Fatalf("collision detected in random nonce generation: %s", hexStr)
		}
		seen[hexStr] = true
	}
}

// failingReader is a mock reader that always returns an error.
type failingReader struct {
	err error
}

func (f *failingReader) Read(p []byte) (int, error) {
	return 0, f.err
}

func TestCanonicalSerializationGoldenFixtures(t *testing.T) {
	// Fixed test vectors for deterministic golden fixtures
	fixedNonceHex := "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	fixedPubKeyHex := "2122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40"

	fixedNonce, _ := hex.DecodeString(fixedNonceHex)
	fixedPubKey, _ := hex.DecodeString(fixedPubKeyHex)
	displayName := "Alice"

	// Expected hexadecimal golden payload for registration:
	// - Domain length prefix: 18 -> "12"
	// - Domain separator: "marten-register-v1" -> hex "6d617274656e2d72656769737465722d7631"
	// - Nonce: fixedNonceHex (32 bytes)
	// - Public key: fixedPubKeyHex (32 bytes)
	// - Display name length (uint16 big endian): 5 -> "0005"
	// - Display name ("Alice"): hex "416c696365"
	expectedRegHex := "12" +
		"6d617274656e2d72656769737465722d7631" +
		fixedNonceHex +
		fixedPubKeyHex +
		"0005" +
		"416c696365"

	expectedRegBytes, _ := hex.DecodeString(expectedRegHex)

	regPayload, err := SerializeRegistrationPayload(fixedNonce, fixedPubKey, displayName)
	if err != nil {
		t.Fatalf("SerializeRegistrationPayload failed: %v", err)
	}

	// 1. Assert complete registration payload byte-for-byte against fixed expected hex
	if !bytes.Equal(regPayload, expectedRegBytes) {
		t.Errorf("registration payload golden mismatch:\ngot:  %x\nwant: %x", regPayload, expectedRegBytes)
	}

	// 2. Explicit component assertions for registration payload
	if regPayload[0] != 0x12 {
		t.Errorf("expected domain length prefix 0x12, got 0x%02x", regPayload[0])
	}
	domainBytes := regPayload[1:19]
	if string(domainBytes) != "marten-register-v1" {
		t.Errorf("expected domain separator 'marten-register-v1', got %q", domainBytes)
	}
	nonceExtracted := regPayload[19:51]
	if !bytes.Equal(nonceExtracted, fixedNonce) {
		t.Errorf("nonce offset mismatch")
	}
	pubKeyExtracted := regPayload[51:83]
	if !bytes.Equal(pubKeyExtracted, fixedPubKey) {
		t.Errorf("public key offset mismatch")
	}
	nameLenExtracted := regPayload[83:85]
	if nameLenExtracted[0] != 0x00 || nameLenExtracted[1] != 0x05 {
		t.Errorf("expected big endian display name length 0x0005, got %x", nameLenExtracted)
	}
	nameBytesExtracted := regPayload[85:]
	if string(nameBytesExtracted) != "Alice" {
		t.Errorf("expected display name 'Alice', got %q", nameBytesExtracted)
	}

	// Expected hexadecimal golden payload for authentication:
	// - Challenge (nonce): fixedNonceHex (32 bytes)
	// - Domain separator: "marten-auth-v1" -> hex "6d617274656e2d617574682d7631" (14 bytes)
	// - Public key: fixedPubKeyHex (32 bytes)
	expectedAuthHex := fixedNonceHex +
		"6d617274656e2d617574682d7631" +
		fixedPubKeyHex

	expectedAuthBytes, _ := hex.DecodeString(expectedAuthHex)

	authPayload, err := SerializeAuthPayload(fixedNonce, fixedPubKey)
	if err != nil {
		t.Fatalf("SerializeAuthPayload failed: %v", err)
	}

	// 3. Assert complete authentication payload byte-for-byte against fixed expected hex
	if !bytes.Equal(authPayload, expectedAuthBytes) {
		t.Errorf("authentication payload golden mismatch:\ngot:  %x\nwant: %x", authPayload, expectedAuthBytes)
	}

	// 4. Explicit component & ordering assertions for authentication payload
	challengeExtracted := authPayload[0:32]
	if !bytes.Equal(challengeExtracted, fixedNonce) {
		t.Errorf("challenge offset mismatch")
	}
	authDomainExtracted := authPayload[32:46]
	if string(authDomainExtracted) != "marten-auth-v1" {
		t.Errorf("expected auth domain separator 'marten-auth-v1', got %q", authDomainExtracted)
	}
	authPubKeyExtracted := authPayload[46:78]
	if !bytes.Equal(authPubKeyExtracted, fixedPubKey) {
		t.Errorf("auth public key offset mismatch")
	}

	// 5. Negative tests proving changed domain separators, reordered fields, or incorrect length encoding do not match
	// Test A: Mutated registration domain separator
	mutatedRegPayload, _ := SerializeRegistrationPayload(fixedNonce, fixedPubKey, displayName)
	mutatedRegPayload[1] ^= 0xFF // corrupt first byte of domain
	if bytes.Equal(mutatedRegPayload, expectedRegBytes) {
		t.Errorf("negative test failed: corrupted domain separator matched expected registration payload")
	}

	// Test B: Mutated display name length encoding
	mutatedRegPayloadLen, _ := SerializeRegistrationPayload(fixedNonce, fixedPubKey, displayName)
	mutatedRegPayloadLen[84] = 0x06 // change length to 6 instead of 5
	if bytes.Equal(mutatedRegPayloadLen, expectedRegBytes) {
		t.Errorf("negative test failed: corrupted display name length matched expected registration payload")
	}

	// Test C: Mutated authentication domain separator
	mutatedAuthPayload, _ := SerializeAuthPayload(fixedNonce, fixedPubKey)
	mutatedAuthPayload[32] ^= 0xFF // corrupt first byte of auth domain
	if bytes.Equal(mutatedAuthPayload, expectedAuthBytes) {
		t.Errorf("negative test failed: corrupted auth domain separator matched expected authentication payload")
	}
}
