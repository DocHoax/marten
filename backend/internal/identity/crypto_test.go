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

	// 2. Explicit component assertions for registration payload (with safe length checks)
	if len(regPayload) < 85 {
		t.Fatalf("registration payload too short: got %d bytes", len(regPayload))
	}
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

	// 4. Explicit component & ordering assertions for authentication payload (with safe length checks)
	if len(authPayload) < 78 {
		t.Fatalf("auth payload too short: got %d bytes", len(authPayload))
	}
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

	// 5. Meaningful behavioral and signature-verification negative tests
	pubKey, privKey, _ := ed25519.GenerateKey(rand.Reader)

	// A. Mutated registration domain separator verification failure test:
	validRegPayload, _ := SerializeRegistrationPayload(fixedNonce, pubKey, displayName)
	regSig := ed25519.Sign(privKey, validRegPayload)

	mutatedDomainRegHex := "12" +
		"6d617274656e2d72656769737465722d7658" + // 'vX' instead of 'v1'
		fixedNonceHex +
		hex.EncodeToString(pubKey) +
		"0005" +
		"416c696365"
	mutatedDomainRegBytes, _ := hex.DecodeString(mutatedDomainRegHex)

	if ed25519.Verify(pubKey, mutatedDomainRegBytes, regSig) {
		t.Errorf("security flaw: signature verified successfully against payload with mutated registration domain separator")
	}

	// B. Authentication domain-separation verification test exercising VerifyAuthSignature:
	// 1. Generate valid signature for canonical auth payload
	validAuthPayload, _ := SerializeAuthPayload(fixedNonce, pubKey)
	authSig := ed25519.Sign(privKey, validAuthPayload)

	// Confirm VerifyAuthSignature accepts valid auth signature
	validAuth, err := VerifyAuthSignature(pubKey, fixedNonce, authSig)
	if err != nil || !validAuth {
		t.Errorf("VerifyAuthSignature failed on valid auth signature: err=%v, valid=%v", err, validAuth)
	}

	// 2. Construct a payload with a mutated authentication domain separator ("marten-auth-vX")
	// and sign that mutated payload.
	var mutatedAuthBuf bytes.Buffer
	mutatedAuthBuf.Write(fixedNonce)
	mutatedAuthBuf.Write([]byte("marten-auth-vX")) // mutated domain
	mutatedAuthBuf.Write(pubKey)
	mutatedAuthPayload := mutatedAuthBuf.Bytes()
	mutatedAuthSig := ed25519.Sign(privKey, mutatedAuthPayload)

	// VerifyAuthSignature takes (pubKey, challenge, signature). It reconstructs the canonical payload
	// using the official "marten-auth-v1" domain separator. Therefore, even though mutatedAuthSig was signed
	// over the mutated payload, VerifyAuthSignature must reject it when verifying against canonical challenge/pubKey.
	validMutatedAuth, err := VerifyAuthSignature(pubKey, fixedNonce, mutatedAuthSig)
	if err != nil {
		// Error or false verification are both acceptable rejections, but let's ensure it did not verify successfully as true.
	}
	if validMutatedAuth {
		t.Errorf("security flaw: VerifyAuthSignature accepted signature produced over mutated authentication domain separator")
	}

	// C. Field-ordering test:
	var reorderedBuffer bytes.Buffer
	reorderedBuffer.WriteByte(18)
	reorderedBuffer.Write([]byte("marten-register-v1"))
	reorderedBuffer.Write(pubKey)
	reorderedBuffer.Write(fixedNonce)
	reorderedBuffer.Write([]byte{0x00, 0x05})
	reorderedBuffer.Write([]byte("Alice"))
	reorderedPayload := reorderedBuffer.Bytes()

	if ed25519.Verify(pubKey, reorderedPayload, regSig) {
		t.Errorf("security flaw: signature verified successfully against reordered payload")
	}

	// D. Independent length encoding verification test for "Alice2":
	// Expected hexadecimal golden payload for registration with display name "Alice2":
	// - Domain length prefix: 18 -> "12"
	// - Domain separator: "marten-register-v1" -> hex "6d617274656e2d72656769737465722d7631"
	// - Nonce: fixedNonceHex (32 bytes)
	// - Public key: fixedPubKeyHex (32 bytes)
	// - Display name length (uint16 big endian): 6 -> "0006"
	// - Display name ("Alice2"): hex "416c69636532"
	expectedAlice2Hex := "12" +
		"6d617274656e2d72656769737465722d7631" +
		fixedNonceHex +
		fixedPubKeyHex +
		"0006" +
		"416c69636532"

	expectedAlice2Bytes, _ := hex.DecodeString(expectedAlice2Hex)

	payloadAlice6, err := SerializeRegistrationPayload(fixedNonce, fixedPubKey, "Alice2")
	if err != nil {
		t.Fatalf("failed to serialize Alice2: %v", err)
	}

	// Assert complete payload byte-for-byte against independent expected hex for Alice2
	if !bytes.Equal(payloadAlice6, expectedAlice2Bytes) {
		t.Errorf("Alice2 payload golden mismatch:\ngot:  %x\nwant: %x", payloadAlice6, expectedAlice2Bytes)
	}

	// Assert exact expected payload length (1 + 18 + 32 + 32 + 2 + 6 = 91 bytes)
	if len(payloadAlice6) != 91 {
		t.Errorf("expected Alice2 payload length 91, got %d", len(payloadAlice6))
	}

	// Assert exact 0x0006 big-endian length bytes
	extractedLen := payloadAlice6[83:85]
	if extractedLen[0] != 0x00 || extractedLen[1] != 0x06 {
		t.Errorf("expected big-endian length 0x0006 for 'Alice2', got %x", extractedLen)
	}

	// Assert it does not equal the 5-byte "Alice" expected registration bytes
	if bytes.Equal(payloadAlice6, expectedRegBytes) {
		t.Errorf("length encoding test failed: 'Alice2' payload matched 'Alice' expected bytes")
	}
}
