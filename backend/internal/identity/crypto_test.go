package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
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
	// Test repeated random generation producing independently generated values (no collisions in 1000 samples)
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
