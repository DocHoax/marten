package identity

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type Identity struct {
	ID          string
	PublicKey   []byte
	DisplayName string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

type RegistrationNonce struct {
	ID             string
	PublicKey      []byte
	Nonce          []byte
	ExpiresAt      time.Time
	Used           bool
	FailedAttempts int
	CreatedAt      time.Time
}

type Challenge struct {
	ID             string
	IdentityID     string
	ChallengeBytes []byte
	ExpiresAt      time.Time
	Used           bool
	FailedAttempts int
	CreatedAt      time.Time
}

type Session struct {
	ID         string
	IdentityID string
	TokenHash  []byte
	CreatedAt  time.Time
	ExpiresAt  time.Time
}

type Repository struct {
	db *pgxpool.Pool
}

func NewRepository(db *pgxpool.Pool) *Repository {
	return &Repository{db: db}
}

// ---------------------------------------------------------------------------
// Identities
// ---------------------------------------------------------------------------

func (r *Repository) CreateIdentity(ctx context.Context, publicKey []byte, displayName string) (*Identity, error) {
	if len(publicKey) != 32 {
		return nil, errors.New("public key must be exactly 32 bytes")
	}
	query := `
		INSERT INTO identities (public_key, display_name)
		VALUES ($1, $2)
		RETURNING id, public_key, display_name, created_at, updated_at
	`
	var id Identity
	err := r.db.QueryRow(ctx, query, publicKey, displayName).Scan(
		&id.ID, &id.PublicKey, &id.DisplayName, &id.CreatedAt, &id.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create identity: %w", err)
	}
	return &id, nil
}

func (r *Repository) GetIdentityByPublicKey(ctx context.Context, publicKey []byte) (*Identity, error) {
	if len(publicKey) != 32 {
		return nil, errors.New("public key must be exactly 32 bytes")
	}
	query := `
		SELECT id, public_key, display_name, created_at, updated_at
		FROM identities
		WHERE public_key = $1
	`
	var id Identity
	err := r.db.QueryRow(ctx, query, publicKey).Scan(
		&id.ID, &id.PublicKey, &id.DisplayName, &id.CreatedAt, &id.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get identity by public key: %w", err)
	}
	return &id, nil
}

func (r *Repository) PublicKeyExists(ctx context.Context, publicKey []byte) (bool, error) {
	if len(publicKey) != 32 {
		return false, errors.New("public key must be exactly 32 bytes")
	}
	query := `SELECT EXISTS(SELECT 1 FROM identities WHERE public_key = $1)`
	var exists bool
	err := r.db.QueryRow(ctx, query, publicKey).Scan(&exists)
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
	query := `
		INSERT INTO registration_nonces (public_key, nonce, expires_at)
		VALUES ($1, $2, $3)
		RETURNING id, public_key, nonce, expires_at, used, failed_attempts, created_at
	`
	var n RegistrationNonce
	err := r.db.QueryRow(ctx, query, publicKey, nonce, expiresAt).Scan(
		&n.ID, &n.PublicKey, &n.Nonce, &n.ExpiresAt, &n.Used, &n.FailedAttempts, &n.CreatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create registration nonce: %w", err)
	}
	return &n, nil
}

func (r *Repository) LockRegistrationNonce(ctx context.Context, tx pgx.Tx, publicKey []byte) (*RegistrationNonce, error) {
	if len(publicKey) != 32 {
		return nil, errors.New("public key must be exactly 32 bytes")
	}
	query := `
		SELECT id, public_key, nonce, expires_at, used, failed_attempts, created_at
		FROM registration_nonces
		WHERE public_key = $1 AND used = FALSE AND expires_at > CURRENT_TIMESTAMP
		ORDER BY created_at DESC
		LIMIT 1
		FOR UPDATE
	`
	var n RegistrationNonce
	err := tx.QueryRow(ctx, query, publicKey).Scan(
		&n.ID, &n.PublicKey, &n.Nonce, &n.ExpiresAt, &n.Used, &n.FailedAttempts, &n.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to lock registration nonce: %w", err)
	}
	return &n, nil
}

func (r *Repository) MarkNonceUsed(ctx context.Context, tx pgx.Tx, id string) error {
	query := `UPDATE registration_nonces SET used = TRUE WHERE id = $1`
	_, err := tx.Exec(ctx, query, id)
	return err
}

func (r *Repository) IncrementNonceFailedAttempts(ctx context.Context, tx pgx.Tx, id string) error {
	query := `UPDATE registration_nonces SET failed_attempts = failed_attempts + 1 WHERE id = $1`
	_, err := tx.Exec(ctx, query, id)
	return err
}

func (r *Repository) LockoutNonce(ctx context.Context, tx pgx.Tx, id string) error {
	query := `UPDATE registration_nonces SET used = TRUE, failed_attempts = 3 WHERE id = $1`
	_, err := tx.Exec(ctx, query, id)
	return err
}

// ---------------------------------------------------------------------------
// Authentication Challenges
// ---------------------------------------------------------------------------

func (r *Repository) CreateChallenge(ctx context.Context, identityID string, challengeBytes []byte, expiresAt time.Time) (*Challenge, error) {
	if len(challengeBytes) != 32 {
		return nil, errors.New("challenge bytes must be exactly 32 bytes")
	}
	query := `
		INSERT INTO challenges (identity_id, challenge_bytes, expires_at)
		VALUES ($1, $2, $3)
		RETURNING id, identity_id, challenge_bytes, expires_at, used, failed_attempts, created_at
	`
	var c Challenge
	err := r.db.QueryRow(ctx, query, identityID, challengeBytes, expiresAt).Scan(
		&c.ID, &c.IdentityID, &c.ChallengeBytes, &c.ExpiresAt, &c.Used, &c.FailedAttempts, &c.CreatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create challenge: %w", err)
	}
	return &c, nil
}

func (r *Repository) LockChallenge(ctx context.Context, tx pgx.Tx, id string) (*Challenge, error) {
	query := `
		SELECT id, identity_id, challenge_bytes, expires_at, used, failed_attempts, created_at
		FROM challenges
		WHERE id = $1 AND used = FALSE AND expires_at > CURRENT_TIMESTAMP
		FOR UPDATE
	`
	var c Challenge
	err := tx.QueryRow(ctx, query, id).Scan(
		&c.ID, &c.IdentityID, &c.ChallengeBytes, &c.ExpiresAt, &c.Used, &c.FailedAttempts, &c.CreatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to lock challenge: %w", err)
	}
	return &c, nil
}

func (r *Repository) MarkChallengeUsed(ctx context.Context, tx pgx.Tx, id string) error {
	query := `UPDATE challenges SET used = TRUE WHERE id = $1`
	_, err := tx.Exec(ctx, query, id)
	return err
}

func (r *Repository) IncrementChallengeFailedAttempts(ctx context.Context, tx pgx.Tx, id string) error {
	query := `UPDATE challenges SET failed_attempts = failed_attempts + 1 WHERE id = $1`
	_, err := tx.Exec(ctx, query, id)
	return err
}

func (r *Repository) LockoutChallenge(ctx context.Context, tx pgx.Tx, id string) error {
	query := `UPDATE challenges SET used = TRUE, failed_attempts = 3 WHERE id = $1`
	_, err := tx.Exec(ctx, query, id)
	return err
}

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

func (r *Repository) CreateSession(ctx context.Context, identityID string, tokenHash []byte, expiresAt time.Time) (*Session, error) {
	if len(tokenHash) != 32 {
		return nil, errors.New("token hash must be exactly 32 bytes")
	}
	query := `
		INSERT INTO sessions (identity_id, token_hash, expires_at)
		VALUES ($1, $2, $3)
		RETURNING id, identity_id, token_hash, created_at, expires_at
	`
	var s Session
	err := r.db.QueryRow(ctx, query, identityID, tokenHash, expiresAt).Scan(
		&s.ID, &s.IdentityID, &s.TokenHash, &s.CreatedAt, &s.ExpiresAt,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create session: %w", err)
	}
	return &s, nil
}

func (r *Repository) GetSessionByTokenHash(ctx context.Context, tokenHash []byte) (*Session, error) {
	if len(tokenHash) != 32 {
		return nil, errors.New("token hash must be exactly 32 bytes")
	}
	query := `
		SELECT id, identity_id, token_hash, created_at, expires_at
		FROM sessions
		WHERE token_hash = $1 AND expires_at > CURRENT_TIMESTAMP
	`
	var s Session
	err := r.db.QueryRow(ctx, query, tokenHash).Scan(
		&s.ID, &s.IdentityID, &s.TokenHash, &s.CreatedAt, &s.ExpiresAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("failed to get session by token hash: %w", err)
	}
	return &s, nil
}

func (r *Repository) GetSessionsByIdentityID(ctx context.Context, identityID string) ([]Session, error) {
	query := `
		SELECT id, identity_id, token_hash, created_at, expires_at
		FROM sessions
		WHERE identity_id = $1 AND expires_at > CURRENT_TIMESTAMP
	`
	rows, err := r.db.Query(ctx, query, identityID)
	if err != nil {
		return nil, fmt.Errorf("failed to get sessions by identity ID: %w", err)
	}
	defer rows.Close()

	var sessions []Session
	for rows.Next() {
		var s Session
		if err := rows.Scan(&s.ID, &s.IdentityID, &s.TokenHash, &s.CreatedAt, &s.ExpiresAt); err != nil {
			return nil, err
		}
		sessions = append(sessions, s)
	}
	return sessions, rows.Err()
}

func (r *Repository) RevokeSession(ctx context.Context, tokenHash []byte) error {
	if len(tokenHash) != 32 {
		return errors.New("token hash must be exactly 32 bytes")
	}
	query := `DELETE FROM sessions WHERE token_hash = $1`
	_, err := r.db.Exec(ctx, query, tokenHash)
	return err
}

func (r *Repository) RevokeSessionsByIdentity(ctx context.Context, identityID string) error {
	query := `DELETE FROM sessions WHERE identity_id = $1`
	_, err := r.db.Exec(ctx, query, identityID)
	return err
}

// ---------------------------------------------------------------------------
// Cleanup Expired Records
// ---------------------------------------------------------------------------

func (r *Repository) CleanExpiredRecords(ctx context.Context) error {
	batchCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	_, err := r.db.Exec(batchCtx, `DELETE FROM registration_nonces WHERE expires_at <= CURRENT_TIMESTAMP OR used = TRUE`)
	if err != nil {
		return fmt.Errorf("failed to clean nonces: %w", err)
	}

	_, err = r.db.Exec(batchCtx, `DELETE FROM challenges WHERE expires_at <= CURRENT_TIMESTAMP OR used = TRUE`)
	if err != nil {
		return fmt.Errorf("failed to clean challenges: %w", err)
	}

	_, err = r.db.Exec(batchCtx, `DELETE FROM sessions WHERE expires_at <= CURRENT_TIMESTAMP`)
	if err != nil {
		return fmt.Errorf("failed to clean sessions: %w", err)
	}

	return nil
}
