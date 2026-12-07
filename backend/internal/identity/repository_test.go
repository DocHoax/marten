package identity

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DocHoax/marten/backend/internal/database"
	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"github.com/jackc/pgx/v5/pgxpool"
)

func getTestDB(t *testing.T) *pgxpool.Pool {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		dbURL = "postgres://marten:marten_dev_password@localhost:5432/marten_test?sslmode=disable"
	}

	// Strict safety check without leaking sensitive credentials or full URL on failure
	if !isTestDatabase(dbURL) {
		t.Fatalf("CRITICAL: DATABASE_URL must point strictly to the dedicated test database 'marten_test'. Bypasses are not permitted.")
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

func isTestDatabase(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return false
	}

	// Strict host allowlist for local / CI disposable test database (no empty hosts allowed)
	host := u.Hostname()
	if host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return false
	}

	dbName := strings.TrimPrefix(u.Path, "/")
	// Strict allowlist: database name must be exactly "marten_test"
	return dbName == "marten_test"
}

func TestIsTestDatabase(t *testing.T) {
	tests := []struct {
		name   string
		url    string
		expect bool
	}{
		{
			name:   "Valid marten_test URL",
			url:    "postgres://marten:password@localhost:5432/marten_test?sslmode=disable",
			expect: true,
		},
		{
			name:   "Valid 127.0.0.1 host",
			url:    "postgres://marten:password@127.0.0.1:5432/marten_test?sslmode=disable",
			expect: true,
		},
		{
			name:   "Unapproved remote hostname",
			url:    "postgres://marten:password@remote.db.server:5432/marten_test?sslmode=disable",
			expect: false,
		},
		{
			name:   "Empty hostname",
			url:    "postgres://marten:password@:5432/marten_test?sslmode=disable",
			expect: false,
		},
		{
			name:   "Production database URL",
			url:    "postgres://marten:password@localhost:5432/marten?sslmode=disable",
			expect: false,
		},
		{
			name:   "Development database URL",
			url:    "postgres://marten:password@localhost:5432/marten_dev?sslmode=disable",
			expect: false,
		},
		{
			name:   "Substring test database not exact",
			url:    "postgres://marten:password@localhost:5432/my_test_db?sslmode=disable",
			expect: false,
		},
		{
			name:   "Empty database name",
			url:    "postgres://marten:password@localhost:5432/?sslmode=disable",
			expect: false,
		},
		{
			name:   "Malformed URL",
			url:    "://invalid-url",
			expect: false,
		},
		{
			name:   "Unexpected scheme",
			url:    "mysql://marten:password@localhost:3306/marten_test",
			expect: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := isTestDatabase(tc.url)
			if got != tc.expect {
				t.Errorf("isTestDatabase(%q) = %v, expected %v", tc.url, got, tc.expect)
			}
		})
	}
}

func runMigrations(t *testing.T) {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		dbURL = "postgres://marten:marten_dev_password@localhost:5432/marten_test?sslmode=disable"
	}

	if !isTestDatabase(dbURL) {
		t.Fatalf("CRITICAL: Refusing to run migration down/up against non-test database.")
	}

	m, err := migrate.New("file://../../migrations", dbURL)
	if err != nil {
		t.Fatalf("failed to create migrate: %v", err)
	}

	if err := m.Down(); err != nil && err != migrate.ErrNoChange {
		t.Logf("migrate down note: %v", err)
	}
	if err := m.Up(); err != nil && err != migrate.ErrNoChange {
		t.Fatalf("failed to migrate up: %v", err)
	}
}

func TestRepositoryIntegration(t *testing.T) {
	pool := getTestDB(t)
	if pool == nil {
		return
	}
	defer pool.Close()

	runMigrations(t)

	repo := NewRepository(pool)
	ctx := context.Background()

	// 1. Identity creation and unique public key enforcement
	pubKey1 := make([]byte, 32)
	copy(pubKey1, "pubkey1-32-bytes-exact-length!!")
	ident, err := repo.CreateIdentity(ctx, pubKey1, "Alice")
	if err != nil {
		t.Fatalf("failed to create identity: %v", err)
	}
	if ident.ID == "" || ident.DisplayName != "Alice" {
		t.Errorf("unexpected identity returned: %+v", ident)
	}

	// Duplicate public key must fail
	_, err = repo.CreateIdentity(ctx, pubKey1, "Alice Duplicate")
	if err == nil {
		t.Errorf("expected error when creating identity with duplicate public key, got nil")
	}

	// Invalid public key length (< 32 or > 32) must fail
	_, err = repo.CreateIdentity(ctx, []byte("short-key"), "Short")
	if err == nil {
		t.Errorf("expected error for short public key, got nil")
	}

	// 2. Registration Nonce lifecycle, length constraints, and failed attempts / lockout
	nonceBytes := make([]byte, 32)
	copy(nonceBytes, "nonce1-32-bytes-exact-length!!!!!")
	expiresAt := time.Now().Add(1 * time.Minute)

	n, err := repo.CreateRegistrationNonce(ctx, pubKey1, nonceBytes, expiresAt)
	if err != nil {
		t.Fatalf("failed to create registration nonce: %v", err)
	}
	if n.FailedAttempts != 0 || n.Used {
		t.Errorf("unexpected initial nonce state: %+v", n)
	}

	// Test transaction locking and failed attempt updates & exhaustion (failed_attempts >= 3)
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("failed to begin tx: %v", err)
	}
	defer tx.Rollback(ctx)

	lockedNonce, err := repo.LockRegistrationNonce(ctx, tx, pubKey1)
	if err != nil {
		t.Fatalf("failed to lock nonce: %v", err)
	}
	if lockedNonce == nil || lockedNonce.ID != n.ID {
		t.Errorf("expected to lock nonce %s", n.ID)
	}

	// Simulate 3 failed attempts (exhaustion/lockout)
	if err := repo.IncrementNonceFailedAttempts(ctx, tx, n.ID); err != nil {
		t.Errorf("failed to increment nonce attempts 1: %v", err)
	}
	if err := repo.IncrementNonceFailedAttempts(ctx, tx, n.ID); err != nil {
		t.Errorf("failed to increment nonce attempts 2: %v", err)
	}
	if err := repo.LockoutNonce(ctx, tx, n.ID); err != nil {
		t.Errorf("failed to lockout nonce: %v", err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("failed to commit tx: %v", err)
	}

	// Verify exhausted nonce cannot be locked anymore
	tx2, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("failed to begin tx2: %v", err)
	}
	defer tx2.Rollback(ctx)

	lockedExhaustedNonce, err := repo.LockRegistrationNonce(ctx, tx2, pubKey1)
	if err != nil {
		t.Fatalf("unexpected error locking exhausted nonce: %v", err)
	}
	if lockedExhaustedNonce != nil {
		t.Errorf("expected exhausted/locked nonce (failed_attempts >= 3 or used = true) NOT to be lockable")
	}
	tx2.Rollback(ctx)

	// 3. Authentication Challenges & Foreign Key Integrity & Exhaustion
	challengeBytes := make([]byte, 32)
	copy(challengeBytes, "challenge-32-bytes-exact-length!")
	chalExpires := time.Now().Add(1 * time.Minute)

	chal, err := repo.CreateChallenge(ctx, ident.ID, challengeBytes, chalExpires)
	if err != nil {
		t.Fatalf("failed to create challenge: %v", err)
	}
	if chal.IdentityID != ident.ID {
		t.Errorf("expected challenge identity ID %s, got %s", ident.ID, chal.IdentityID)
	}

	tx3, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("failed to begin tx3: %v", err)
	}
	defer tx3.Rollback(ctx)

	lockedChal, err := repo.LockChallenge(ctx, tx3, chal.ID)
	if err != nil {
		t.Fatalf("failed to lock challenge: %v", err)
	}
	if lockedChal == nil {
		t.Errorf("expected to lock challenge %s", chal.ID)
	}
	if err := repo.LockoutChallenge(ctx, tx3, chal.ID); err != nil {
		t.Errorf("failed to lockout challenge: %v", err)
	}
	tx3.Commit(ctx)

	// Verify exhausted challenge cannot be locked
	tx4, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("failed to begin tx4: %v", err)
	}
	defer tx4.Rollback(ctx)

	lockedExhaustedChal, err := repo.LockChallenge(ctx, tx4, chal.ID)
	if err != nil {
		t.Fatalf("unexpected error locking exhausted challenge: %v", err)
	}
	if lockedExhaustedChal != nil {
		t.Errorf("expected exhausted challenge not to be lockable")
	}
	tx4.Rollback(ctx)

	// Challenge for non-existent identity must fail FK constraint
	_, err = repo.CreateChallenge(ctx, "00000000-0000-0000-0000-000000000000", challengeBytes, chalExpires)
	if err == nil {
		t.Errorf("expected FK violation for non-existent identity_id, got nil")
	}

	// 4. Sessions: multiple active sessions per identity, token hash uniqueness, revocation
	tokenHash1 := make([]byte, 32)
	copy(tokenHash1, "tokenhash1-32-bytes-exact-length!!")
	tokenHash2 := make([]byte, 32)
	copy(tokenHash2, "tokenhash2-32-bytes-exact-length!!")
	sessionExpires := time.Now().Add(24 * time.Hour)

	sess1, err := repo.CreateSession(ctx, ident.ID, tokenHash1, sessionExpires)
	if err != nil {
		t.Fatalf("failed to create session 1: %v", err)
	}
	if sess1.ID == "" {
		t.Errorf("expected session 1 ID")
	}
	sess2, err := repo.CreateSession(ctx, ident.ID, tokenHash2, sessionExpires)
	if err != nil {
		t.Fatalf("failed to create session 2: %v", err)
	}
	if sess2.ID == "" {
		t.Errorf("expected session 2 ID")
	}

	// Duplicate session token hash must fail uniqueness constraint
	_, err = repo.CreateSession(ctx, ident.ID, tokenHash1, sessionExpires)
	if err == nil {
		t.Errorf("expected uniqueness violation for duplicate session token hash, got nil")
	}

	// Get sessions by identity ID (multiple active sessions)
	activeSessions, err := repo.GetSessionsByIdentityID(ctx, ident.ID)
	if err != nil {
		t.Fatalf("failed to get active sessions: %v", err)
	}
	if len(activeSessions) < 2 {
		t.Errorf("expected at least 2 active sessions, got %d", len(activeSessions))
	}

	// Revoke individual session by token hash
	if err := repo.RevokeSession(ctx, tokenHash1); err != nil {
		t.Errorf("failed to revoke session 1: %v", err)
	}
	retSess1, err := repo.GetSessionByTokenHash(ctx, tokenHash1)
	if err != nil {
		t.Fatalf("error getting revoked session: %v", err)
	}
	if retSess1 != nil {
		t.Errorf("expected session 1 to be revoked/deleted")
	}

	// Revoke all sessions by identity
	if err := repo.RevokeSessionsByIdentity(ctx, ident.ID); err != nil {
		t.Errorf("failed to revoke sessions by identity: %v", err)
	}
	activeSessionsAfter, err := repo.GetSessionsByIdentityID(ctx, ident.ID)
	if err != nil {
		t.Fatalf("failed to get active sessions after revocation: %v", err)
	}
	if len(activeSessionsAfter) != 0 {
		t.Errorf("expected 0 active sessions after full revocation, got %d", len(activeSessionsAfter))
	}

	// 5. Expired record cleanup
	if err := repo.CleanExpiredRecords(ctx); err != nil {
		t.Errorf("failed to clean expired records: %v", err)
	}
}
