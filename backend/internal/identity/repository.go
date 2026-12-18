package identity

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/DocHoax/marten/backend/generated"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Identity = generated.Identity
type RegistrationNonce = generated.RegistrationNonce
type Challenge = generated.Challenge
type Session = generated.Session

type Repository struct {
	db *pgxpool.Pool
}

func NewRepository(db *pgxpool.Pool) *Repository {
	return &Repository{db: db}
}

func (r *Repository) queries() *generated.Queries {
	return generated.New(r.db)
}

func (r *Repository) txQueries(tx pgx.Tx) *generated.Queries {
	return generated.New(tx)
}

// ---------------------------------------------------------------------------
// Identities
// ---------------------------------------------------------------------------

func (r *Repository) CreateIdentity(ctx context.Context, publicKey []byte, displayName string) (*Identity, error) {
	if len(publicKey) != 32 {
		return nil, errors.New("public key must be exactly 32 bytes")
	}
	res, err := r.queries().CreateIdentity(ctx, generated.CreateIdentityParams{
		PublicKey:   publicKey,
		DisplayName: displayName,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create identity: %w", err)
	}
	return &res, nil
}

func (r *Repository) CreateIdentityInTx(ctx context.Context, tx pgx.Tx, publicKey []byte, displayName string) (*Identity, error) {
	if len(publicKey) != 32 {
		return nil, errors.New("public key must be exactly 32 bytes")
	}
	res, err := r.txQueries(tx).CreateIdentity(ctx, generated.CreateIdentityParams{
		PublicKey:   publicKey,
		DisplayName: displayName,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create identity: %w", err)
	}
	return &res, nil
}

func (r *Repository) GetIdentityById(ctx context.Context, id string) (*Identity, error) {
	res, err := r.queries().GetIdentityById(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get identity by ID: %w", err)
	}
	return &res, nil
}

func (r *Repository) GetIdentityByPublicKey(ctx context.Context, publicKey []byte) (*Identity, error) {
	if len(publicKey) != 32 {
		return nil, errors.New("public key must be exactly 32 bytes")
	}
	res, err := r.queries().GetIdentityByPublicKey(ctx, publicKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get identity by public key: %w", err)
	}
	return &res, nil
}

func (r *Repository) PublicKeyExists(ctx context.Context, publicKey []byte) (bool, error) {
	if len(publicKey) != 32 {
		return false, errors.New("public key must be exactly 32 bytes")
	}
	exists, err := r.queries().GetIdentityPublicKeyExists(ctx, publicKey)
	if err != nil {
		return false, fmt.Errorf("failed to check public key existence: %w", err)
	}
	return exists, nil
}

// ---------------------------------------------------------------------------
// Registration Nonces
// ---------------------------------------------------------------------------

func (r *Repository) CreateRegistrationNonce(ctx context.Context, publicKey []byte, nonce []byte, expiresAt time.Time) (*RegistrationNonce, error) {
	if len(publicKey) != 32 || len(nonce) != 32 {
		return nil, errors.New("public key and nonce must be exactly 32 bytes each")
	}
	res, err := r.queries().CreateRegistrationNonce(ctx, generated.CreateRegistrationNonceParams{
		PublicKey: publicKey,
		Nonce:     nonce,
		ExpiresAt: expiresAt,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create registration nonce: %w", err)
	}
	return &res, nil
}

func (r *Repository) LockRegistrationNonce(ctx context.Context, tx pgx.Tx, publicKey []byte) (*RegistrationNonce, error) {
	if len(publicKey) != 32 {
		return nil, errors.New("public key must be exactly 32 bytes")
	}
	res, err := r.txQueries(tx).LockRegistrationNonce(ctx, publicKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to lock registration nonce: %w", err)
	}
	return &res, nil
}

func (r *Repository) LockRegistrationNonceById(ctx context.Context, tx pgx.Tx, id string, publicKey []byte) (*RegistrationNonce, error) {
	if len(publicKey) != 32 {
		return nil, errors.New("public key must be exactly 32 bytes")
	}
	res, err := r.txQueries(tx).LockRegistrationNonceById(ctx, generated.LockRegistrationNonceByIdParams{
		ID:        id,
		PublicKey: publicKey,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to lock registration nonce by id: %w", err)
	}
	return &res, nil
}

func (r *Repository) MarkNonceUsed(ctx context.Context, tx pgx.Tx, id string) (int64, error) {
	n, err := r.txQueries(tx).MarkRegistrationNonceUsed(ctx, id)
	return n, err
}

func (r *Repository) IncrementNonceFailedAttempts(ctx context.Context, tx pgx.Tx, id string) (int64, error) {
	n, err := r.txQueries(tx).IncrementRegistrationNonceFailedAttempts(ctx, id)
	return n, err
}

func (r *Repository) LockoutNonce(ctx context.Context, tx pgx.Tx, id string) (int64, error) {
	n, err := r.txQueries(tx).LockoutRegistrationNonce(ctx, id)
	return n, err
}

// ---------------------------------------------------------------------------
// Authentication Challenges
// ---------------------------------------------------------------------------

func (r *Repository) CreateChallenge(ctx context.Context, identityID string, challengeBytes []byte, expiresAt time.Time) (*Challenge, error) {
	if len(challengeBytes) != 32 {
		return nil, errors.New("challenge bytes must be exactly 32 bytes")
	}
	res, err := r.queries().CreateChallenge(ctx, generated.CreateChallengeParams{
		IdentityID:     identityID,
		ChallengeBytes: challengeBytes,
		ExpiresAt:      expiresAt,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create challenge: %w", err)
	}
	return &res, nil
}

func (r *Repository) LockChallenge(ctx context.Context, tx pgx.Tx, id string) (*Challenge, error) {
	res, err := r.txQueries(tx).LockChallenge(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to lock challenge: %w", err)
	}
	return &res, nil
}

func (r *Repository) MarkChallengeUsed(ctx context.Context, tx pgx.Tx, id string) (int64, error) {
	n, err := r.txQueries(tx).MarkChallengeUsed(ctx, id)
	return n, err
}

func (r *Repository) IncrementChallengeFailedAttempts(ctx context.Context, tx pgx.Tx, id string) (int64, error) {
	n, err := r.txQueries(tx).IncrementChallengeFailedAttempts(ctx, id)
	return n, err
}

func (r *Repository) LockoutChallenge(ctx context.Context, tx pgx.Tx, id string) (int64, error) {
	n, err := r.txQueries(tx).LockoutChallenge(ctx, id)
	return n, err
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

func (r *Repository) CreateSession(ctx context.Context, identityID string, tokenHash []byte, expiresAt time.Time) (*Session, error) {
	if len(tokenHash) != 32 {
		return nil, errors.New("token hash must be exactly 32 bytes")
	}
	res, err := r.queries().CreateSession(ctx, generated.CreateSessionParams{
		IdentityID: identityID,
		TokenHash:  tokenHash,
		ExpiresAt:  expiresAt,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create session: %w", err)
	}
	return &res, nil
}

func (r *Repository) CreateSessionInTx(ctx context.Context, tx pgx.Tx, identityID string, tokenHash []byte, expiresAt time.Time) (*Session, error) {
	if len(tokenHash) != 32 {
		return nil, errors.New("token hash must be exactly 32 bytes")
	}
	res, err := r.txQueries(tx).CreateSession(ctx, generated.CreateSessionParams{
		IdentityID: identityID,
		TokenHash:  tokenHash,
		ExpiresAt:  expiresAt,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create session: %w", err)
	}
	return &res, nil
}

func (r *Repository) GetSessionByTokenHash(ctx context.Context, tokenHash []byte) (*Session, error) {
	if len(tokenHash) != 32 {
		return nil, errors.New("token hash must be exactly 32 bytes")
	}
	res, err := r.queries().GetSessionByTokenHash(ctx, tokenHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get session by token hash: %w", err)
	}
	return &res, nil
}

func (r *Repository) GetSessionByID(ctx context.Context, id string) (*Session, error) {
	var s Session
	err := r.db.QueryRow(ctx, `SELECT id, identity_id, token_hash, created_at, expires_at FROM sessions WHERE id = $1 AND expires_at > CURRENT_TIMESTAMP`, id).Scan(
		&s.ID, &s.IdentityID, &s.TokenHash, &s.CreatedAt, &s.ExpiresAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get session by ID: %w", err)
	}
	return &s, nil
}

func (r *Repository) RevokeSessionByID(ctx context.Context, tx pgx.Tx, id string, identityID string) error {
	var cmdTag pgconn.CommandTag
	var err error
	if tx != nil {
		cmdTag, err = tx.Exec(ctx, `DELETE FROM sessions WHERE id = $1 AND identity_id = $2`, id, identityID)
	} else {
		cmdTag, err = r.db.Exec(ctx, `DELETE FROM sessions WHERE id = $1 AND identity_id = $2`, id, identityID)
	}
	if err != nil {
		return fmt.Errorf("failed to revoke session by ID: %w", err)
	}
	if cmdTag.RowsAffected() == 0 {
		return errors.New("session not found or does not belong to this identity")
	}
	return nil
}

func (r *Repository) GetSessionsByIdentityID(ctx context.Context, identityID string) ([]Session, error) {
	sessions, err := r.queries().GetSessionsByIdentityId(ctx, identityID)
	if err != nil {
		return nil, fmt.Errorf("failed to get sessions by identity ID: %w", err)
	}
	return sessions, nil
}

func (r *Repository) RevokeSession(ctx context.Context, tokenHash []byte) error {
	if len(tokenHash) != 32 {
		return errors.New("token hash must be exactly 32 bytes")
	}
	return r.queries().RevokeSessionByTokenHash(ctx, tokenHash)
}

func (r *Repository) RevokeSessionsByIdentity(ctx context.Context, identityID string) error {
	return r.queries().RevokeSessionsByIdentityId(ctx, identityID)
}

// ---------------------------------------------------------------------------
// Cleanup Expired Records
// ---------------------------------------------------------------------------

func (r *Repository) CleanExpiredRecords(ctx context.Context) error {
	batchCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	if err := r.queries().CleanExpiredRegistrationNonces(batchCtx); err != nil {
		return fmt.Errorf("failed to clean nonces: %w", err)
	}

	if err := r.queries().CleanExpiredChallenges(batchCtx); err != nil {
		return fmt.Errorf("failed to clean challenges: %w", err)
	}

	if err := r.queries().CleanExpiredSessions(batchCtx); err != nil {
		return fmt.Errorf("failed to clean sessions: %w", err)
	}

	return nil
}
