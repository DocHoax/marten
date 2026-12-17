package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/DocHoax/marten/backend/internal/identity"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// SessionMaxAge is the absolute session cookie lifetime in seconds (24 hours).
	SessionMaxAge = 24 * 60 * 60

	// SessionCookieName is the __Host- prefixed session cookie name.
	SessionCookieName = "__Host-marten_session"
)

type contextKey string

const sessionContextKey contextKey = "authenticated-identity"

// AuthenticatedIdentity represents an authenticated user's identity and session metadata.
type AuthenticatedIdentity struct {
	IdentityID  string
	PublicKey   []byte
	DisplayName string
	SessionID   string
	ExpiresAt   time.Time
}

// SessionService manages session validation and lifecycle operations.
type SessionService struct {
	repo *identity.Repository
}

func NewSessionService(db *pgxpool.Pool) *SessionService {
	return &SessionService{repo: identity.NewRepository(db)}
}

// ValidateToken decodes the hex-encoded session token, hashes it with SHA-256, and looks up the session.
// Returns the authenticated identity and session if valid, nil otherwise.
func (s *SessionService) ValidateToken(ctx context.Context, rawToken string) (*AuthenticatedIdentity, error) {
	tokenBytes, err := hex.DecodeString(rawToken)
	if err != nil || len(tokenBytes) != 32 {
		return nil, errors.New("malformed session token")
	}

	// Only the SHA-256 hash of the raw token bytes is stored.
	tokenHash := sha256.Sum256(tokenBytes)

	session, err := s.repo.GetSessionByTokenHash(ctx, tokenHash[:])
	if err != nil {
		return nil, fmt.Errorf("failed to look up session: %w", err)
	}
	if session == nil {
		return nil, errors.New("invalid or expired session")
	}

	identity, err := s.repo.GetIdentityById(ctx, session.IdentityID)
	if err != nil {
		return nil, fmt.Errorf("failed to look up identity: %w", err)
	}
	if identity == nil {
		return nil, errors.New("session references a missing identity")
	}

	return &AuthenticatedIdentity{
		IdentityID:  identity.ID,
		PublicKey:   identity.PublicKey,
		DisplayName: identity.DisplayName,
		SessionID:   session.ID,
		ExpiresAt:   session.ExpiresAt,
	}, nil
}

// RevokeSession revokes the session with the given ID if it belongs to the given identity.
func (s *SessionService) RevokeSession(ctx context.Context, sessionID string, identityID string) error {
	return s.repo.RevokeSessionByID(ctx, nil, sessionID, identityID)
}

// GetAuthenticatedIdentity returns the AuthenticatedIdentity stored in the request context,
// or nil if none is present.
func GetAuthenticatedIdentity(r *http.Request) *AuthenticatedIdentity {
	val := r.Context().Value(sessionContextKey)
	if val == nil {
		return nil
	}
	ident, ok := val.(*AuthenticatedIdentity)
	if !ok {
		return nil
	}
	return ident
}

// withAuthenticatedIdentity stores the AuthenticatedIdentity in the request context.
func withAuthenticatedIdentity(ctx context.Context, ident *AuthenticatedIdentity) context.Context {
	return context.WithValue(ctx, sessionContextKey, ident)
}
