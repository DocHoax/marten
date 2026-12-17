package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/DocHoax/marten/backend/generated"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// NonceTTL is the lifetime of registration nonces and authentication challenges.
	NonceTTL = 60 * time.Second

	// MaxFailedAttempts is the maximum number of failed verification attempts before lockout.
	MaxFailedAttempts = 3

	// SessionMaxAge is the absolute session cookie lifetime in seconds (24 hours).
	SessionMaxAge = 24 * 60 * 60

	// SessionCookieName is the __Host- prefixed session cookie name.
	SessionCookieName = "__Host-marten_session"
)

// Service provides registration and authentication business logic.
type Service struct {
	db *pgxpool.Pool
}

func NewService(db *pgxpool.Pool) *Service {
	return &Service{db: db}
}

// IssueRegistrationNonce creates a 32-byte registration nonce bound to the given public key
// with a 60-second expiry.
func (s *Service) IssueRegistrationNonce(ctx context.Context, publicKey []byte) (*generated.RegistrationNonce, error) {
	if err := ValidatePublicKey(publicKey); err != nil {
		return nil, err
	}

	nonce, err := GenerateNonce()
	if err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	expiresAt := time.Now().Add(NonceTTL)
	return s.repository().CreateRegistrationNonce(ctx, publicKey, nonce, expiresAt)
}

// RegisterIdentity validates a registration request, verifies the Ed25519 signature,
// atomically consumes the registration nonce, and creates the identity.
func (s *Service) RegisterIdentity(ctx context.Context, publicKey []byte, displayName string, nonceID string, signature []byte) (*generated.Identity, error) {
	if err := ValidatePublicKey(publicKey); err != nil {
		return nil, err
	}
	if err := ValidateSignature(signature); err != nil {
		return nil, err
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback(ctx)

	// Lock the registration nonce row for this public key.
	lockedNonce, err := s.repository().LockRegistrationNonce(ctx, tx, publicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to lock registration nonce: %w", err)
	}
	if lockedNonce == nil {
		return nil, errors.New("invalid or expired registration nonce")
	}

	// Verify the nonce belongs to this public key.
	if !ConstantTimeCompareBytes(lockedNonce.PublicKey, publicKey) {
		return nil, errors.New("nonce is bound to a different public key")
	}

	// Verify the Ed25519 signature over the canonical registration payload.
	valid, err := VerifyRegistrationSignature(publicKey, lockedNonce.Nonce, displayName, signature)
	if err != nil {
		return nil, fmt.Errorf("signature verification failed: %w", err)
	}
	if !valid {
		// Increment failed attempts and possibly lock out.
		if _, err := s.repository().IncrementNonceFailedAttempts(ctx, tx, lockedNonce.ID); err != nil {
			return nil, fmt.Errorf("failed to record failed attempt: %w", err)
		}
		// Check if lockout threshold reached.
		if lockedNonce.FailedAttempts+1 >= MaxFailedAttempts {
			if _, err := s.repository().LockoutNonce(ctx, tx, lockedNonce.ID); err != nil {
				return nil, fmt.Errorf("failed to lockout nonce: %w", err)
			}
		}
		if err := tx.Commit(ctx); err != nil {
			return nil, fmt.Errorf("failed to commit failed attempt: %w", err)
		}
		return nil, errors.New("invalid signature")
	}

	// Mark the nonce as used.
	if _, err := s.repository().MarkNonceUsed(ctx, tx, lockedNonce.ID); err != nil {
		return nil, fmt.Errorf("failed to mark nonce used: %w", err)
	}

	// Create the identity atomically within the same transaction.
	identity, err := s.repository().CreateIdentityInTx(ctx, tx, publicKey, displayName)
	if err != nil {
		return nil, fmt.Errorf("failed to create identity: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("failed to commit registration: %w", err)
	}

	return identity, nil
}

// IssueAuthChallenge generates a 32-byte authentication challenge bound to the identity
// with the given public key, with a 60-second expiry. Returns a generic error for unknown
// identities to prevent identity enumeration.
func (s *Service) IssueAuthChallenge(ctx context.Context, publicKey []byte) (*generated.Challenge, error) {
	if err := ValidatePublicKey(publicKey); err != nil {
		return nil, err
	}

	identity, err := s.repository().GetIdentityByPublicKey(ctx, publicKey)
	if err != nil {
		return nil, errors.New("authentication failed")
	}
	if identity == nil {
		// Anti-enumeration: return a generic error for unknown public keys.
		return nil, errors.New("authentication failed")
	}

	challenge, err := GenerateNonce()
	if err != nil {
		return nil, fmt.Errorf("failed to generate challenge: %w", err)
	}

	expiresAt := time.Now().Add(NonceTTL)
	return s.repository().CreateChallenge(ctx, identity.ID, challenge, expiresAt)
}

// CreateSession verifies an Ed25519 authentication signature, atomically consumes the challenge,
// generates a session token, stores only its SHA-256 hash, and returns the raw token (once).
func (s *Service) CreateSession(ctx context.Context, publicKey []byte, challengeID string, signature []byte) (token string, sess *generated.Session, err error) {
	if err := ValidatePublicKey(publicKey); err != nil {
		return "", nil, err
	}
	if err := ValidateSignature(signature); err != nil {
		return "", nil, err
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", nil, fmt.Errorf("failed to begin transaction: %w", err)
	}
	defer tx.Rollback(ctx)

	// Lock the challenge row for this challenge ID.
	lockedChallenge, err := s.repository().LockChallenge(ctx, tx, challengeID)
	if err != nil {
		return "", nil, fmt.Errorf("failed to lock challenge: %w", err)
	}
	if lockedChallenge == nil {
		return "", nil, errors.New("invalid or expired authentication challenge")
	}

	// Verify the challenge belongs to this public key's identity.
	identity, err := s.repository().GetIdentityByPublicKey(ctx, publicKey)
	if err != nil {
		return "", nil, fmt.Errorf("failed to look up identity: %w", err)
	}
	if identity == nil || identity.ID != lockedChallenge.IdentityID {
		return "", nil, errors.New("challenge is bound to a different identity")
	}

	// Verify the Ed25519 signature over the canonical auth payload.
	valid, err := VerifyAuthSignature(publicKey, lockedChallenge.ChallengeBytes, signature)
	if err != nil {
		return "", nil, fmt.Errorf("signature verification failed: %w", err)
	}
	if !valid {
		if _, err := s.repository().IncrementChallengeFailedAttempts(ctx, tx, lockedChallenge.ID); err != nil {
			return "", nil, fmt.Errorf("failed to record failed attempt: %w", err)
		}
		if lockedChallenge.FailedAttempts+1 >= MaxFailedAttempts {
			if _, err := s.repository().LockoutChallenge(ctx, tx, lockedChallenge.ID); err != nil {
				return "", nil, fmt.Errorf("failed to lockout challenge: %w", err)
			}
		}
		if err := tx.Commit(ctx); err != nil {
			return "", nil, fmt.Errorf("failed to commit failed attempt: %w", err)
		}
		return "", nil, errors.New("invalid signature")
	}

	// Mark the challenge as used.
	if _, err := s.repository().MarkChallengeUsed(ctx, tx, lockedChallenge.ID); err != nil {
		return "", nil, fmt.Errorf("failed to mark challenge used: %w", err)
	}

	// Generate a cryptographically secure session token.
	tokenBytes, err := GenerateNonce()
	if err != nil {
		return "", nil, fmt.Errorf("failed to generate session token: %w", err)
	}
	rawToken := hex.EncodeToString(tokenBytes)
	tokenHash := sha256.Sum256(tokenBytes)

	expiresAt := time.Now().Add(SessionMaxAge * time.Second)
	session, err := s.repository().CreateSessionInTx(ctx, tx, identity.ID, tokenHash[:], expiresAt)
	if err != nil {
		return "", nil, fmt.Errorf("failed to create session: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return "", nil, fmt.Errorf("failed to commit session: %w", err)
	}

	return rawToken, session, nil
}

// repository returns a Repository backed by the service's connection pool.
func (s *Service) repository() *Repository {
	return NewRepository(s.db)
}
