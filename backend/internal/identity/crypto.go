package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const (
	// PublicKeySize is the exact length in bytes of an Ed25519 public key.
	PublicKeySize = 32

	// SignatureSize is the exact length in bytes of an Ed25519 signature.
	SignatureSize = 64

	// NonceSize is the exact length in bytes of a registration nonce or authentication challenge.
	NonceSize = 32

	// AuthDomainSeparator is the mandatory domain separation string for authentication payloads.
	AuthDomainSeparator = "marten-auth-v1"

	// RegisterDomainSeparator is the mandatory domain separation string for registration payloads.
	RegisterDomainSeparator = "marten-register-v1"
)

// ---------------------------------------------------------------------------
// 1. Public-Key and Signature Validation & Constant-Time Utilities
// ---------------------------------------------------------------------------

// ValidatePublicKey verifies that the provided public key slice is exactly 32 bytes.
// Note: This validates length and structural slice bounds only; mathematical curve point
// validation (such as ensuring the point is on the Ed25519 curve and of prime order) is handled
// during standard library ed25519.Verify operations.
func ValidatePublicKey(pubKey []byte) error {
	if len(pubKey) != PublicKeySize {
		return fmt.Errorf("invalid public key length: got %d bytes, expected %d", len(pubKey), PublicKeySize)
	}
	return nil
}

// ValidateSignature verifies that the provided signature slice is exactly 64 bytes.
func ValidateSignature(sig []byte) error {
	if len(sig) != SignatureSize {
		return fmt.Errorf("invalid signature length: got %d bytes, expected %d", len(sig), SignatureSize)
	}
	return nil
}

// ConstantTimeCompareBytes performs a constant-time comparison of two byte slices
// using crypto/subtle. Returns true if they are identical, false otherwise.
func ConstantTimeCompareBytes(x, y []byte) bool {
	if len(x) != len(y) {
		return false
	}
	return subtle.ConstantTimeCompare(x, y) == 1
}

// ---------------------------------------------------------------------------
// 2. Registration Payload Serialization & Verification
// ---------------------------------------------------------------------------

// SerializeRegistrationPayload constructs the canonical byte sequence for registration:
// 1. Length-prefixed domain separator: "marten-register-v1" (1-byte length prefix + 18 UTF-8 bytes).
// 2. Registration nonce: exactly 32 bytes.
// 3. Ed25519 public key: exactly 32 bytes.
// 4. Display-name byte length: unsigned 16-bit big-endian integer.
// 5. Display name: UTF-8 bytes.
func SerializeRegistrationPayload(nonce []byte, pubKey []byte, displayName string) ([]byte, error) {
	if len(nonce) != NonceSize {
		return nil, fmt.Errorf("invalid nonce length: got %d, expected %d", len(nonce), NonceSize)
	}
	if len(pubKey) != PublicKeySize {
		return nil, fmt.Errorf("invalid public key length: got %d, expected %d", len(pubKey), PublicKeySize)
	}
	if !utf8.ValidString(displayName) {
		return nil, errors.New("display name must be valid UTF-8")
	}
	if norm.NFC.String(displayName) != displayName {
		return nil, errors.New("display name must be NFC normalized")
	}

	// Validate display name according to Marten policy
	if _, err := ValidateDisplayName(displayName); err != nil {
		return nil, err
	}

	domain := []byte(RegisterDomainSeparator)
	nameBytes := []byte(displayName)
	if len(nameBytes) > 64 {
		return nil, errors.New("display name exceeds 64 bytes")
	}

	buf := make([]byte, 0, 1+len(domain)+NonceSize+PublicKeySize+2+len(nameBytes))
	buf = append(buf, byte(len(domain)))
	buf = append(buf, domain...)
	buf = append(buf, nonce...)
	buf = append(buf, pubKey...)
	buf = append(buf, byte(len(nameBytes)>>8), byte(len(nameBytes)))
	buf = append(buf, nameBytes...)

	return buf, nil
}

// VerifyRegistrationSignature verifies an Ed25519 signature against the canonical registration payload.
func VerifyRegistrationSignature(pubKey []byte, nonce []byte, displayName string, signature []byte) (bool, error) {
	if err := ValidatePublicKey(pubKey); err != nil {
		return false, err
	}
	if err := ValidateSignature(signature); err != nil {
		return false, err
	}
	if len(nonce) != NonceSize {
		return false, fmt.Errorf("invalid nonce length: got %d, expected %d", len(nonce), NonceSize)
	}

	payload, err := SerializeRegistrationPayload(nonce, pubKey, displayName)
	if err != nil {
		return false, err
	}

	valid := ed25519.Verify(ed25519.PublicKey(pubKey), payload, signature)
	return valid, nil
}

// ---------------------------------------------------------------------------
// 3. Authentication Payload Serialization & Verification
// ---------------------------------------------------------------------------

// SerializeAuthPayload constructs the canonical byte sequence for authentication:
// challenge_bytes || "marten-auth-v1" || public_key_bytes
func SerializeAuthPayload(challenge []byte, pubKey []byte) ([]byte, error) {
	if len(challenge) != NonceSize {
		return nil, fmt.Errorf("invalid challenge length: got %d, expected %d", len(challenge), NonceSize)
	}
	if len(pubKey) != PublicKeySize {
		return nil, fmt.Errorf("invalid public key length: got %d, expected %d", len(pubKey), PublicKeySize)
	}

	domain := []byte(AuthDomainSeparator)
	buf := make([]byte, 0, NonceSize+len(domain)+PublicKeySize)
	buf = append(buf, challenge...)
	buf = append(buf, domain...)
	buf = append(buf, pubKey...)

	return buf, nil
}

// VerifyAuthSignature verifies an Ed25519 signature against the canonical authentication payload.
func VerifyAuthSignature(pubKey []byte, challenge []byte, signature []byte) (bool, error) {
	if err := ValidatePublicKey(pubKey); err != nil {
		return false, err
	}
	if err := ValidateSignature(signature); err != nil {
		return false, err
	}
	if len(challenge) != NonceSize {
		return false, fmt.Errorf("invalid challenge length: got %d, expected %d", len(challenge), NonceSize)
	}

	payload, err := SerializeAuthPayload(challenge, pubKey)
	if err != nil {
		return false, err
	}

	valid := ed25519.Verify(ed25519.PublicKey(pubKey), payload, signature)
	return valid, nil
}

// ---------------------------------------------------------------------------
// 4. Secure Random Generation
// ---------------------------------------------------------------------------

// GenerateNonce generates a cryptographically secure 32-byte nonce or challenge using crypto/rand.
// Returns an error if entropy generation fails.
func GenerateNonce() ([]byte, error) {
	return generateNonceFromReader(rand.Reader)
}

// generateNonceFromReader is an internal helper that generates a 32-byte nonce using the provided io.Reader.
func generateNonceFromReader(r io.Reader) ([]byte, error) {
	if r == nil {
		return nil, errors.New("entropy reader cannot be nil")
	}
	nonce := make([]byte, NonceSize)
	if _, err := io.ReadFull(r, nonce); err != nil {
		return nil, fmt.Errorf("failed to read 32 random bytes from entropy source: %w", err)
	}
	return nonce, nil
}

// ---------------------------------------------------------------------------
// 5. Display Name Validation (Unified Policy)
// ---------------------------------------------------------------------------

// ValidateDisplayName validates a display name against the Marten policy.
func ValidateDisplayName(displayName string) (bool, error) {
	if !utf8.ValidString(displayName) {
		return false, fmt.Errorf("display name must be valid UTF-8")
	}
	if norm.NFC.String(displayName) != displayName {
		return false, fmt.Errorf("display name must be NFC normalized")
	}
	runes := []rune(displayName)
	runeCount := len(runes)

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

func isWhitespace(cp rune) bool {
	return cp == 0x0020 ||
		cp == 0x09 || cp == 0x0A || cp == 0x0B || cp == 0x0C || cp == 0x0D ||
		cp == 0x0085 || cp == 0x00A0 || cp == 0x1680 ||
		(cp >= 0x2000 && cp <= 0x200A) ||
		cp == 0x2028 || cp == 0x2029 ||
		cp == 0x202F || cp == 0x205F || cp == 0x3000
}

func isZs(cp rune) bool {
	return cp == 0x0020 || cp == 0x00A0 || cp == 0x1680 ||
		(cp >= 0x2000 && cp <= 0x200A) ||
		cp == 0x202F || cp == 0x205F || cp == 0x3000
}

func isControl(cp rune) bool {
	return (cp >= 0x00 && cp <= 0x1F) || (cp >= 0x7F && cp <= 0x9F)
}

func isCc(cp rune) bool {
	return (cp <= 0x1F) || (cp >= 0x7F && cp <= 0x9F)
}

func isCf(cp rune) bool {
	return cp == 0x00AD ||
		(cp >= 0x0600 && cp <= 0x0605) || cp == 0x061C || cp == 0x06DD || cp == 0x070F ||
		(cp >= 0x0890 && cp <= 0x0891) ||
		cp == 0x08E2 ||
		cp == 0x180E ||
		cp == 0x110BD ||
		cp == 0x110CD ||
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

func isForbiddenZeroWidthOrDirectional(r rune) bool {
	return r == 0x200B ||
		r == 0x200C ||
		r == 0x200D ||
		r == 0xFEFF ||
		r == 0x200E ||
		r == 0x200F ||
		r == 0x202A ||
		r == 0x202B ||
		r == 0x202C ||
		r == 0x202D ||
		r == 0x202E ||
		r == 0x2066 ||
		r == 0x2067 ||
		r == 0x2068 ||
		r == 0x2069
}
