package identity

import (
	"context"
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

func getTestDB(t *testing.T) *pgxpool.Pool {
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
			dbURL += "&search_path=identity_schema"
		} else {
			dbURL += "?search_path=identity_schema"
		}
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
	if idx := strings.Index(dbName, "?"); idx != -1 {
		dbName = dbName[:idx]
	}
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
			name:   "Valid marten_test URL with search_path",
			url:    "postgres://marten:password@localhost:5432/marten_test?sslmode=disable&search_path=identity_schema",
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
			name:   "Production database URL",
			url:    "postgres://marten:password@localhost:5432/marten?sslmode=disable",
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
			dbURL += "&search_path=identity_schema"
		} else {
			dbURL += "?search_path=identity_schema"
		}
	}

	if !isTestDatabase(dbURL) {
		t.Fatalf("CRITICAL: Refusing to run migration down/up against non-test database.")
	}

	pool := getTestDB(t)
	defer pool.Close()
	ctx := context.Background()
	_, _ = pool.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS identity_schema;")
	_, _ = pool.Exec(ctx, "DROP TABLE IF EXISTS identity_schema.sessions, identity_schema.challenges, identity_schema.registration_nonces, identity_schema.identities, identity_schema.schema_migrations, identity_schema.schema_migrations_meta CASCADE;")

	m, err := migrate.New(getMigrationsPath(), dbURL)
	if err != nil {
		t.Fatalf("failed to create migrate: %v", err)
	}

	if err := m.Up(); err != nil && err != migrate.ErrNoChange {
		t.Fatalf("failed to migrate up: %v", err)
	}

	// Confirm all 4 tables are fully restored
	tables := []string{"identities", "registration_nonces", "challenges", "sessions"}
	for _, tbl := range tables {
		var tableExists bool
		err = pool.QueryRow(ctx, "SELECT EXISTS (SELECT FROM information_schema.tables WHERE table_schema = 'identity_schema' AND table_name = $1)", tbl).Scan(&tableExists)
		if err != nil || !tableExists {
			t.Fatalf("expected table %s in identity_schema to exist after migrate up, err: %v", tbl, err)
		}
	}
}
