package identity

import (
	"context"
	"net/url"
	"os"
	"strings"
	"sync"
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

	// 1. Ensure clean slate down
	if err := m.Down(); err != nil && err != migrate.ErrNoChange {
		t.Fatalf("failed to migrate down: %v", err)
	}

	// Verify schema is removed (all 4 Sprint 2A tables should not exist)
	pool := getTestDB(t)
	defer pool.Close()
	ctx := context.Background()
	tables := []string{"identities", "registration_nonces", "challenges", "sessions"}
	for _, tbl := range tables {
		var tableExists bool
		err = pool.QueryRow(ctx, "SELECT EXISTS (SELECT FROM information_schema.tables WHERE table_name = $1)", tbl).Scan(&tableExists)
		if err != nil {
			t.Fatalf("failed to query table existence for %s: %v", tbl, err)
		}
		if tableExists {
			t.Fatalf("expected table %s to be dropped after migration down", tbl)
		}
	}

	v, dirty, err := m.Version()
	if err != nil && err != migrate.ErrNilVersion {
		t.Fatalf("failed to get migration version: %v", err)
	}
	if dirty {
		t.Fatalf("migration version is dirty after down")
	}
	if err == nil && v != 0 {
		t.Fatalf("expected version 0 or ErrNilVersion after down, got %d", v)
	}

	// 2. Migrate up
	if err := m.Up(); err != nil && err != migrate.ErrNoChange {
		t.Fatalf("failed to migrate up: %v", err)
	}

	vUp, dirtyUp, err := m.Version()
	if err != nil {
		t.Fatalf("failed to get migration version after up: %v", err)
	}
	if dirtyUp {
		t.Fatalf("migration version is dirty after up")
	}
	if vUp != 2 {
		t.Fatalf("expected migration version 2 after up, got %d", vUp)
	}

	// Confirm all 4 tables are fully restored
	for _, tbl := range tables {
		var tableExists bool
		err = pool.QueryRow(ctx, "SELECT EXISTS (SELECT FROM information_schema.tables WHERE table_name = $1)", tbl).Scan(&tableExists)
		if err != nil || !tableExists {
			t.Fatalf("expected table %s to exist after migrate up, err: %v", tbl, err)
		}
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
	_, err = repo.CreateIdentity(ctx, make([]byte, 33), "Long")
	if err == nil {
		t.Errorf("expected error for long public key, got nil")
	}

	// Get identity by public key and invalid key check
	fetchedIdent, err := repo.GetIdentityByPublicKey(ctx, pubKey1)
	if err != nil || fetchedIdent == nil || fetchedIdent.ID != ident.ID {
		t.Errorf("failed to get identity by public key: %v", err)
	}
	_, err = repo.GetIdentityByPublicKey(ctx, []byte("short"))
	if err == nil {
		t.Errorf("expected error getting identity with invalid key length")
	}

	exists, err := repo.PublicKeyExists(ctx, pubKey1)
	if err != nil || !exists {
		t.Errorf("expected public key existence true")
	}
	_, err = repo.PublicKeyExists(ctx, []byte("short"))
	if err == nil {
		t.Errorf("expected error checking public key existence with invalid length")
	}

	// 2. Registration Nonce lifecycle, length constraints, and failed attempts / lockout
	nonceBytes := make([]byte, 32)
	copy(nonceBytes, "nonce1-32-bytes-exact-length!!!!!")
	expiresAt := time.Now().Add(1 * time.Minute)

	_, err = repo.CreateRegistrationNonce(ctx, []byte("short"), nonceBytes, expiresAt)
	if err == nil {
		t.Errorf("expected error creating nonce with short public key")
	}
	_, err = repo.CreateRegistrationNonce(ctx, pubKey1, []byte("short"), expiresAt)
	if err == nil {
		t.Errorf("expected error creating nonce with short nonce bytes")
	}

	n, err := repo.CreateRegistrationNonce(ctx, pubKey1, nonceBytes, expiresAt)
	if err != nil {
		t.Fatalf("failed to create registration nonce: %v", err)
	}
	if n.FailedAttempts != 0 || n.Used {
		t.Errorf("unexpected initial nonce state: %+v", n)
	}

	// Test transaction locking and failed attempt progression & exhaustion (failed_attempts >= 3)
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

	// Simulate 3 failed attempt increments
	if rows, err := repo.IncrementNonceFailedAttempts(ctx, tx, n.ID); err != nil {
		t.Errorf("failed to increment nonce attempts 1: rows=%d, err=%v", rows, err)
	}
	if rows, err := repo.IncrementNonceFailedAttempts(ctx, tx, n.ID); err != nil {
		t.Errorf("failed to increment nonce attempts 2: rows=%d, err=%v", rows, err)
	}
	if rows, err := repo.LockoutNonce(ctx, tx, n.ID); err != nil {
		t.Errorf("failed to lockout nonce: rows=%d, err=%v", rows, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("failed to commit tx: %v", err)
	}

	// Verify exhausted nonce cannot be locked or updated further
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
		t.Errorf("expected exhausted/locked nonce NOT to be lockable")
	}

	// Attempting to update an exhausted/used nonce should have no effect due to guard conditions in queries
	if rows, err := repo.IncrementNonceFailedAttempts(ctx, tx2, n.ID); err != nil || rows != 0 {
		t.Errorf("expected 0 rows affected on incrementing exhausted nonce: rows=%d, err=%v", rows, err)
	}
	if rows, err := repo.MarkNonceUsed(ctx, tx2, n.ID); err != nil || rows != 0 {
		t.Errorf("expected 0 rows affected on marking exhausted nonce used: rows=%d, err=%v", rows, err)
	}
	tx2.Rollback(ctx)

	// 3. Test attempts against expired records
	expiredNonceBytes := make([]byte, 32)
	copy(expiredNonceBytes, "expirednonce-32-bytes-exact-len!!")
	_, err = repo.CreateRegistrationNonce(ctx, pubKey1, expiredNonceBytes, time.Now().Add(-1*time.Minute))
	if err != nil {
		t.Fatalf("failed to create expired nonce: %v", err)
	}
	txExpired, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("failed to begin txExpired: %v", err)
	}
	defer txExpired.Rollback(ctx)
	lockedExpired, err := repo.LockRegistrationNonce(ctx, txExpired, pubKey1)
	if err != nil {
		t.Fatalf("error locking expired nonce: %v", err)
	}
	if lockedExpired != nil {
		t.Errorf("expected expired nonce not to be lockable")
	}
	txExpired.Rollback(ctx)

	// 4. Authentication Challenges & Foreign Key Integrity & Exhaustion & Invalid length
	challengeBytes := make([]byte, 32)
	copy(challengeBytes, "challenge-32-bytes-exact-length!")
	chalExpires := time.Now().Add(1 * time.Minute)

	_, err = repo.CreateChallenge(ctx, ident.ID, []byte("short"), chalExpires)
	if err == nil {
		t.Errorf("expected error creating challenge with short bytes")
	}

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
	if rows, err := repo.LockoutChallenge(ctx, tx3, chal.ID); err != nil {
		t.Errorf("failed to lockout challenge: rows=%d, err=%v", rows, err)
	}
	// Test updating exhausted challenge
	if rows, err := repo.IncrementChallengeFailedAttempts(ctx, tx3, chal.ID); err != nil || rows != 0 {
		t.Errorf("expected 0 rows affected incrementing exhausted challenge: rows=%d, err=%v", rows, err)
	}
	if rows, err := repo.MarkChallengeUsed(ctx, tx3, chal.ID); err != nil || rows != 0 {
		t.Errorf("expected 0 rows affected marking exhausted challenge used: rows=%d, err=%v", rows, err)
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

	// 5. Sessions: multiple active sessions per identity, token hash uniqueness, expiration, revocation
	tokenHash1 := make([]byte, 32)
	copy(tokenHash1, "tokenhash1-32-bytes-exact-length!!")
	tokenHash2 := make([]byte, 32)
	copy(tokenHash2, "tokenhash2-32-bytes-exact-length!!")
	tokenHashExpired := make([]byte, 32)
	copy(tokenHashExpired, "tokenhashexp-32-bytes-exact-len!!")
	sessionExpires := time.Now().Add(24 * time.Hour)
	sessionExpiredTime := time.Now().Add(-1 * time.Hour)

	_, err = repo.CreateSession(ctx, ident.ID, []byte("short"), sessionExpires)
	if err == nil {
		t.Errorf("expected error creating session with short token hash")
	}
	_, err = repo.GetSessionByTokenHash(ctx, []byte("short"))
	if err == nil {
		t.Errorf("expected error getting session with short token hash")
	}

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

	// Expired session creation & retrieval rejection
	_, err = repo.CreateSession(ctx, ident.ID, tokenHashExpired, sessionExpiredTime)
	if err != nil {
		t.Fatalf("failed to create expired session: %v", err)
	}
	retExpiredSess, err := repo.GetSessionByTokenHash(ctx, tokenHashExpired)
	if err != nil {
		t.Fatalf("error getting expired session: %v", err)
	}
	if retExpiredSess != nil {
		t.Errorf("expected expired session to be rejected by GetSessionByTokenHash")
	}

	// Duplicate session token hash must fail uniqueness constraint
	_, err = repo.CreateSession(ctx, ident.ID, tokenHash1, sessionExpires)
	if err == nil {
		t.Errorf("expected uniqueness violation for duplicate session token hash, got nil")
	}

	// Get sessions by identity ID (multiple active sessions, excluding expired ones)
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

	// 6. Identity deletion cascading foreign-key behavior
	pubKeyCasc := make([]byte, 32)
	copy(pubKeyCasc, "pubkey-cascade-32-bytes-exact-l!!")
	identCasc, err := repo.CreateIdentity(ctx, pubKeyCasc, "Bob")
	if err != nil {
		t.Fatalf("failed to create cascade identity: %v", err)
	}
	chalCascBytes := make([]byte, 32)
	copy(chalCascBytes, "chalcascade-32-bytes-exact-len!!")
	_, err = repo.CreateChallenge(ctx, identCasc.ID, chalCascBytes, time.Now().Add(1*time.Minute))
	if err != nil {
		t.Fatalf("failed to create challenge for cascade: %v", err)
	}
	_, err = repo.CreateSession(ctx, identCasc.ID, tokenHash1, sessionExpires) // reuse tokenHash1 since it was deleted
	if err != nil {
		t.Fatalf("failed to create session for cascade: %v", err)
	}

	// Delete identity and verify cascade deletion of challenges and sessions
	_, err = pool.Exec(ctx, "DELETE FROM identities WHERE id = $1", identCasc.ID)
	if err != nil {
		t.Fatalf("failed to delete identity: %v", err)
	}
	var challengeCount, sessionCount int
	err = pool.QueryRow(ctx, "SELECT COUNT(*) FROM challenges WHERE identity_id = $1", identCasc.ID).Scan(&challengeCount)
	if err != nil || challengeCount != 0 {
		t.Errorf("expected challenges to cascade delete, count: %d", challengeCount)
	}
	err = pool.QueryRow(ctx, "SELECT COUNT(*) FROM sessions WHERE identity_id = $1", identCasc.ID).Scan(&sessionCount)
	if err != nil || sessionCount != 0 {
		t.Errorf("expected sessions to cascade delete, count: %d", sessionCount)
	}

	// 7. Expired record cleanup
	if err := repo.CleanExpiredRecords(ctx); err != nil {
		t.Errorf("failed to clean expired records: %v", err)
	}
}

// 8. PostgreSQL Concurrency Tests for Registration Nonces and Authentication Challenges
// 8. PostgreSQL Concurrency Tests for Registration Nonces and Authentication Challenges
func TestRepositoryConcurrency(t *testing.T) {
	pool := getTestDB(t)
	if pool == nil {
		return
	}
	defer pool.Close()

	runMigrations(t)

	repo := NewRepository(pool)
	ctx := context.Background()

	// Setup shared identity & nonce for concurrency test
	pubKeyConc := make([]byte, 32)
	copy(pubKeyConc, "pubkeyconc-32-bytes-exact-length!")
	nonceConcBytes := make([]byte, 32)
	copy(nonceConcBytes, "nonceconc-32-bytes-exact-length!!")

	_, err := repo.CreateRegistrationNonce(ctx, pubKeyConc, nonceConcBytes, time.Now().Add(5*time.Minute))
	if err != nil {
		t.Fatalf("failed to create concurrency nonce: %v", err)
	}

	// Concurrent race for locking and consuming the same registration nonce with readiness barrier
	var wg sync.WaitGroup
	workers := 10
	successCount := 0
	var mu sync.Mutex
	readyChan := make(chan struct{}, workers)
	startChan := make(chan struct{})

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			readyChan <- struct{}{}
			<-startChan

			tx, err := pool.Begin(ctx)
			if err != nil {
				return
			}
			defer tx.Rollback(ctx)

			locked, err := repo.LockRegistrationNonce(ctx, tx, pubKeyConc)
			if err != nil || locked == nil {
				return
			}

			// Simulate processing time
			time.Sleep(10 * time.Millisecond)

			if rows, err := repo.MarkNonceUsed(ctx, tx, locked.ID); err != nil || rows != 1 {
				return
			}

			if err := tx.Commit(ctx); err == nil {
				mu.Lock()
				successCount++
				mu.Unlock()
			}
		}()
	}

	// Wait for all workers to be ready with a bounded timeout
	readyTimeout := time.After(5 * time.Second)
	for i := 0; i < workers; i++ {
		select {
		case <-readyChan:
		case <-readyTimeout:
			t.Fatalf("timeout waiting for registration nonce concurrency workers to become ready")
		}
	}

	close(startChan)
	wg.Wait()

	if successCount != 1 {
		t.Errorf("expected exactly 1 successful transaction consuming the nonce under concurrency, got %d", successCount)
	}

	// Verify nonce is marked used and cannot be locked again
	txVerify, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("failed to begin verify tx: %v", err)
	}
	defer txVerify.Rollback(ctx)
	finalLock, err := repo.LockRegistrationNonce(ctx, txVerify, pubKeyConc)
	if err != nil {
		t.Fatalf("error checking final lock: %v", err)
	}
	if finalLock != nil {
		t.Errorf("expected consumed nonce not to be lockable")
	}
	txVerify.Rollback(ctx)
}

func TestChallengeConcurrency(t *testing.T) {
	pool := getTestDB(t)
	if pool == nil {
		return
	}
	defer pool.Close()

	runMigrations(t)

	repo := NewRepository(pool)
	ctx := context.Background()

	pubKeyChalConc := make([]byte, 32)
	copy(pubKeyChalConc, "pubkeychalconc-32-bytes-exact-len!")
	ident, err := repo.CreateIdentity(ctx, pubKeyChalConc, "Challenge Racer")
	if err != nil {
		t.Fatalf("failed to create identity for challenge concurrency: %v", err)
	}

	chalBytes := make([]byte, 32)
	copy(chalBytes, "chalconc-32-bytes-exact-length!!")
	chal, err := repo.CreateChallenge(ctx, ident.ID, chalBytes, time.Now().Add(5*time.Minute))
	if err != nil {
		t.Fatalf("failed to create concurrency challenge: %v", err)
	}

	var wg sync.WaitGroup
	workers := 10
	successCount := 0
	var mu sync.Mutex
	readyChan := make(chan struct{}, workers)
	startChan := make(chan struct{})

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			readyChan <- struct{}{}
			<-startChan

			tx, err := pool.Begin(ctx)
			if err != nil {
				return
			}
			defer tx.Rollback(ctx)

			locked, err := repo.LockChallenge(ctx, tx, chal.ID)
			if err != nil || locked == nil {
				return
			}

			rows, err := repo.MarkChallengeUsed(ctx, tx, locked.ID)
			if err != nil || rows != 1 {
				return
			}

			if err := tx.Commit(ctx); err == nil {
				mu.Lock()
				successCount++
				mu.Unlock()
			}
		}()
	}

	// Wait for all workers to be ready with a bounded timeout
	readyTimeout := time.After(5 * time.Second)
	for i := 0; i < workers; i++ {
		select {
		case <-readyChan:
		case <-readyTimeout:
			t.Fatalf("timeout waiting for challenge concurrency workers to become ready")
		}
	}

	close(startChan)
	wg.Wait()

	if successCount != 1 {
		t.Errorf("expected exactly 1 successful transaction consuming the challenge under concurrency, got %d", successCount)
	}

	// Verify challenge is marked used and cannot be locked again
	txVerify, err := pool.Begin(ctx)
	if err != nil {
		t.Fatalf("failed to begin verify tx: %v", err)
	}
	defer txVerify.Rollback(ctx)
	finalLock, err := repo.LockChallenge(ctx, txVerify, chal.ID)
	if err != nil {
		t.Fatalf("error checking final lock: %v", err)
	}
	if finalLock != nil {
		t.Errorf("expected consumed challenge not to be lockable")
	}
	txVerify.Rollback(ctx)
}
