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
	fixedNonce := []byte{
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
		0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
		0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
	}

	fixedPubKey := []byte{
		0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
		0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30,
		0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
		0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
	}

	displayName := "Alice"

	// --- 1. Registration Golden Fixture ---
	// Domain: "marten-register-v1" (18 bytes)
	// Domain length prefix: 0x12 (18)
	// Nonce: 32 bytes (fixedNonce)
	// Public key: 32 bytes (fixedPubKey)
	// Display name length: uint16 big endian -> 5 ("Alice") -> 0x0005
	// Display name bytes: "Alice" (5 bytes)
	// Total expected length: 1 + 18 + 32 + 32 + 2 + 5 = 90 bytes.
	regPayload, err := SerializeRegistrationPayload(fixedNonce, fixedPubKey, displayName)
	if err != nil {
		t.Fatalf("SerializeRegistrationPayload failed: %v", err)
	}

	expectedDomainLen := byte(18)
	expectedDomain := []byte("marten-register-v1")
	expectedNameLen := []byte{0x00, 0x05}
	expectedNameBytes := []byte("Alice")

	var expectedRegBuffer bytes.Buffer
	expectedRegBuffer.WriteByte(expectedDomainLen)
	expectedRegBuffer.Write(expectedDomain)
	expectedRegBuffer.Write(fixedNonce)
	expectedRegBuffer.Write(fixedPubKey)
	expectedRegBuffer.Write(expectedNameLen)
	expectedRegBuffer.Write(expectedNameBytes)

	if !bytes.Equal(regPayload, expectedRegBuffer.Bytes()) {
		t.Errorf("registration payload golden mismatch:\ngot:  %x\nwant: %x", regPayload, expectedRegBuffer.Bytes())
	}

	// --- 2. Authentication Golden Fixture ---
	// Challenge: 32 bytes (fixedNonce)
	// Domain separator: "marten-auth-v1" (14 bytes)
	// Public key: 32 bytes (fixedPubKey)
	// Total expected length: 32 + 14 + 32 = 78 bytes.
	authPayload, err := SerializeAuthPayload(fixedNonce, fixedPubKey)
	if err != nil {
		t.Fatalf("SerializeAuthPayload failed: %v", err)
	}

	expectedAuthDomain := []byte("marten-auth-v1")
	var expectedAuthBuffer bytes.Buffer
	expectedAuthBuffer.Write(fixedNonce)
	expectedAuthBuffer.Write(expectedAuthDomain)
	expectedAuthBuffer.Write(fixedPubKey)

	if !bytes.Equal(authPayload, expectedAuthBuffer.Bytes()) {
		t.Errorf("authentication payload golden mismatch:\ngot:  %x\nwant: %x", authPayload, expectedAuthBuffer.Bytes())
	}

	// --- 3. Field Ordering & Domain Mismatch Tests ---
	// Verify that swapping domain separators or mutating length bytes produces distinct serialization
	regPayloadBob, _ := SerializeRegistrationPayload(fixedNonce, fixedPubKey, "Bob")
	if bytes.Equal(regPayload, regPayloadBob) {
		t.Errorf("expected different display names to produce different registration payloads")
	}
}
