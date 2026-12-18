package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DocHoax/marten/backend/internal/database"
	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"github.com/jackc/pgx/v5/pgxpool"
)

func getAuthTestDB(t *testing.T) *pgxpool.Pool {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		dbURL = "postgres://marten:marten_dev_password@localhost:5432/marten_test?sslmode=disable"
	} else {
		u, err := url.Parse(dbURL)
		if err == nil && u.User == nil {
			u.User = url.UserPassword("marten", "marten_dev_password")
			dbURL = u.String()
		}
	}

	if !strings.Contains(dbURL, "search_path") {
		if strings.Contains(dbURL, "?") {
			dbURL += "&search_path=auth_schema"
		} else {
			dbURL += "?search_path=auth_schema"
		}
	}

	if !isAuthTestDatabase(dbURL) {
		t.Fatalf("CRITICAL: DATABASE_URL must point strictly to the dedicated test database 'marten_test'.")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pool, err := database.NewPool(ctx, dbURL)
	if err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("CRITICAL: database connection failed in CI: %v", err)
		}
		t.Skipf("Skipping database test: postgres not available: %v", err)
	}
	return pool
}

func isAuthTestDatabase(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return false
	}
	host := u.Hostname()
	if host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return false
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if idx := strings.Index(dbName, "?"); idx != -1 {
		dbName = dbName[:idx]
	}
	return dbName == "marten_test"
}

func getMigrationsPath() string {
	dir, err := os.Getwd()
	if err != nil {
		return "file://../../migrations"
	}
	for i := 0; i < 5; i++ {
		cand := filepath.Join(dir, "migrations")
		if fi, err := os.Stat(cand); err == nil && fi.IsDir() {
			return "file://" + cand
		}
		candBackend := filepath.Join(dir, "backend", "migrations")
		if fi, err := os.Stat(candBackend); err == nil && fi.IsDir() {
			return "file://" + candBackend
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "file://../../migrations"
}

func runMigrations(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		dbURL = "postgres://marten:marten_dev_password@localhost:5432/marten_test?sslmode=disable"
	} else {
		u, err := url.Parse(dbURL)
		if err == nil && u.User == nil {
			u.User = url.UserPassword("marten", "marten_dev_password")
			dbURL = u.String()
		}
	}
	if !strings.Contains(dbURL, "search_path") {
		if strings.Contains(dbURL, "?") {
			dbURL += "&search_path=auth_schema"
		} else {
			dbURL += "?search_path=auth_schema"
		}
	}

	pool := getAuthTestDB(t)
	defer pool.Close()
	ctx := context.Background()
	_, _ = pool.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS auth_schema;")
	_, _ = pool.Exec(ctx, "DROP TABLE IF EXISTS auth_schema.sessions, auth_schema.challenges, auth_schema.registration_nonces, auth_schema.identities, auth_schema.schema_migrations, auth_schema.schema_migrations_meta CASCADE;")

	m, err := migrate.New(getMigrationsPath(), dbURL)
	if err != nil {
		t.Fatalf("failed to create migrate: %v", err)
	}
	if err := m.Up(); err != nil && err != migrate.ErrNoChange {
		t.Fatalf("failed to migrate up: %v", err)
	}
}

func insertMockIdentity(ctx context.Context, t *testing.T, pool *pgxpool.Pool, identityID string) {
	pubKey := make([]byte, 32)
	_, _ = rand.Read(pubKey)
	_, err := pool.Exec(ctx, `INSERT INTO identities (id, public_key, display_name) VALUES ($1, $2, $3) ON CONFLICT (id) DO NOTHING`,
		identityID, pubKey, "Test User")
	if err != nil {
		t.Fatalf("failed to insert mock identity: %v", err)
	}
}

func TestSessionService_ValidateTokenSuccess(t *testing.T) {
	pool := getAuthTestDB(t)
	if pool == nil {
		return
	}
	defer pool.Close()
	runMigrations(t)

	svc := NewSessionService(pool)
	ctx := context.Background()

	identityID := "11111111-1111-1111-1111-111111111111"
	insertMockIdentity(ctx, t, pool, identityID)

	tokenBytes := make([]byte, 32)
	_, _ = rand.Read(tokenBytes)
	rawToken := hex.EncodeToString(tokenBytes)
	tokenHash := sha256.Sum256(tokenBytes)

	expiresAt := time.Now().Add(24 * time.Hour)

	_, err := pool.Exec(ctx, `INSERT INTO sessions (id, identity_id, token_hash, created_at, expires_at) VALUES (gen_random_uuid(), $1, $2, CURRENT_TIMESTAMP, $3)`,
		identityID, tokenHash[:], expiresAt)
	if err != nil {
		t.Fatalf("failed to insert session: %v", err)
	}

	result, err := svc.ValidateToken(ctx, rawToken)
	if err != nil {
		t.Fatalf("failed to validate token: %v", err)
	}
	if result == nil {
		t.Fatalf("expected non-nil result")
	}
	if result.IdentityID != identityID {
		t.Errorf("expected identity ID %s, got %s", identityID, result.IdentityID)
	}
}

func TestSessionService_ValidateTokenUnknownSession(t *testing.T) {
	pool := getAuthTestDB(t)
	if pool == nil {
		return
	}
	defer pool.Close()
	runMigrations(t)

	svc := NewSessionService(pool)
	ctx := context.Background()

	unknownBytes := make([]byte, 32)
	_, _ = rand.Read(unknownBytes)
	result, err := svc.ValidateToken(ctx, hex.EncodeToString(unknownBytes))
	if err == nil || result != nil {
		t.Errorf("expected error for unknown session")
	}
}

func TestSessionService_RevokeSessionOwnIdentity(t *testing.T) {
	pool := getAuthTestDB(t)
	if pool == nil {
		return
	}
	defer pool.Close()
	runMigrations(t)

	svc := NewSessionService(pool)
	ctx := context.Background()

	identityID := "22222222-2222-2222-2222-222222222222"
	insertMockIdentity(ctx, t, pool, identityID)

	tokenBytes := make([]byte, 32)
	_, _ = rand.Read(tokenBytes)
	tokenHash := sha256.Sum256(tokenBytes)

	sessionID := "00000000-0000-0000-0000-000000000003"
	expiresAt := time.Now().Add(24 * time.Hour)

	_, err := pool.Exec(ctx, `INSERT INTO sessions (id, identity_id, token_hash, created_at, expires_at) VALUES ($1, $2, $3, CURRENT_TIMESTAMP, $4) ON CONFLICT (id) DO NOTHING`,
		sessionID, identityID, tokenHash[:], expiresAt)
	if err != nil {
		t.Fatalf("failed to insert session: %v", err)
	}

	err = svc.RevokeSession(ctx, sessionID, identityID)
	if err != nil {
		t.Fatalf("failed to revoke session: %v", err)
	}
}

func TestSessionService_RevokeSessionOtherIdentity(t *testing.T) {
	pool := getAuthTestDB(t)
	if pool == nil {
		return
	}
	defer pool.Close()
	runMigrations(t)

	svc := NewSessionService(pool)
	ctx := context.Background()

	identityID1 := "33333333-3333-3333-3333-333333333333"
	identityID2 := "44444444-4444-4444-4444-444444444444"
	insertMockIdentity(ctx, t, pool, identityID1)
	insertMockIdentity(ctx, t, pool, identityID2)

	tokenBytes := make([]byte, 32)
	_, _ = rand.Read(tokenBytes)
	tokenHash := sha256.Sum256(tokenBytes)

	sessionID := "00000000-0000-0000-0000-000000000005"
	_, err := pool.Exec(ctx, `INSERT INTO sessions (id, identity_id, token_hash, created_at, expires_at) VALUES ($1, $2, $3, CURRENT_TIMESTAMP, $4) ON CONFLICT (id) DO NOTHING`,
		sessionID, identityID1, tokenHash[:], time.Now().Add(24*time.Hour))
	if err != nil {
		t.Fatalf("failed to insert session: %v", err)
	}

	// Try to revoke as identity 2
	err = svc.RevokeSession(ctx, sessionID, identityID2)
	if err == nil {
		t.Errorf("expected error when revoking another identity's session")
	}
}
