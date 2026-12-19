package identity

import (
	"context"
	"fmt"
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

func validateTestDatabaseURL(rawURL, expectedSchema string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("invalid URL: %w", err)
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		return "", fmt.Errorf("invalid scheme: %s", u.Scheme)
	}
	host := u.Hostname()
	if host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return "", fmt.Errorf("unapproved host: %s", host)
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if idx := strings.Index(dbName, "?"); idx != -1 {
		dbName = dbName[:idx]
	}
	if dbName != "marten_test" {
		return "", fmt.Errorf("invalid database name: %s", dbName)
	}

	q := u.Query()
	searchPaths := q["search_path"]
	if len(searchPaths) != 1 {
		return "", fmt.Errorf("expected exactly 1 search_path parameter, got %d", len(searchPaths))
	}
	if searchPaths[0] != expectedSchema {
		return "", fmt.Errorf("expected search_path=%s, got %s", expectedSchema, searchPaths[0])
	}

	if q.Get("sslmode") == "" {
		q.Set("sslmode", "disable")
		u.RawQuery = q.Encode()
	}

	if u.User == nil {
		u.User = url.UserPassword("marten", "marten_dev_password")
	}

	return u.String(), nil
}

func TestValidateTestDatabaseURL(t *testing.T) {
	tests := []struct {
		name           string
		url            string
		expectedSchema string
		expectValid    bool
	}{
		{
			name:           "Valid URL",
			url:            "postgres://marten:pass@localhost:5432/marten_test?sslmode=disable&search_path=identity_schema",
			expectedSchema: "identity_schema",
			expectValid:    true,
		},
		{
			name:           "Sub-database name rejected",
			url:            "postgres://marten:pass@localhost:5432/marten_test_backup?sslmode=disable&search_path=identity_schema",
			expectedSchema: "identity_schema",
			expectValid:    false,
		},
		{
			name:           "Non-local host rejected",
			url:            "postgres://marten:pass@remote.db.server:5432/marten_test?sslmode=disable&search_path=identity_schema",
			expectedSchema: "identity_schema",
			expectValid:    false,
		},
		{
			name:           "Incorrect schema rejected",
			url:            "postgres://marten:pass@localhost:5432/marten_test?sslmode=disable&search_path=server_schema",
			expectedSchema: "identity_schema",
			expectValid:    false,
		},
		{
			name:           "Missing schema rejected",
			url:            "postgres://marten:pass@localhost:5432/marten_test?sslmode=disable",
			expectedSchema: "identity_schema",
			expectValid:    false,
		},
		{
			name:           "Duplicate search_path rejected",
			url:            "postgres://marten:pass@localhost:5432/marten_test?sslmode=disable&search_path=identity_schema&search_path=server_schema",
			expectedSchema: "identity_schema",
			expectValid:    false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := validateTestDatabaseURL(tc.url, tc.expectedSchema)
			if tc.expectValid && err != nil {
				t.Errorf("expected valid, got error: %v", err)
			}
			if !tc.expectValid && err == nil {
				t.Errorf("expected error, got nil")
			}
		})
	}
}

func getTestDB(t *testing.T) *pgxpool.Pool {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		dbURL = "postgres://marten:marten_dev_password@localhost:5432/marten_test?sslmode=disable&search_path=identity_schema"
	} else {
		u, err := url.Parse(dbURL)
		if err == nil && u.User == nil {
			u.User = url.UserPassword("marten", "marten_dev_password")
			dbURL = u.String()
		}
	}

	if !strings.Contains(dbURL, "search_path=") {
		if strings.Contains(dbURL, "?") {
			dbURL += "&search_path=identity_schema"
		} else {
			dbURL += "?search_path=identity_schema"
		}
	}

	validatedURL, err := validateTestDatabaseURL(dbURL, "identity_schema")
	if err != nil {
		t.Fatalf("CRITICAL: invalid test database URL: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pool, err := database.NewPool(ctx, validatedURL)
	if err != nil {
		if os.Getenv("CI") == "true" {
			t.Fatalf("CRITICAL: database connection failed in CI: %v", err)
		}
		t.Skipf("Skipping database test: postgres not available: %v", err)
	}
	return pool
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
		dbURL = "postgres://marten:marten_dev_password@localhost:5432/marten_test?sslmode=disable&search_path=identity_schema"
	} else {
		u, err := url.Parse(dbURL)
		if err == nil && u.User == nil {
			u.User = url.UserPassword("marten", "marten_dev_password")
			dbURL = u.String()
		}
	}
	if !strings.Contains(dbURL, "search_path=") {
		if strings.Contains(dbURL, "?") {
			dbURL += "&search_path=identity_schema"
		} else {
			dbURL += "?search_path=identity_schema"
		}
	}

	validatedURL, err := validateTestDatabaseURL(dbURL, "identity_schema")
	if err != nil {
		t.Fatalf("CRITICAL: Refusing to run migrations against unvalidated database URL: %v", err)
	}

	pool := getTestDB(t)
	defer pool.Close()
	ctx := context.Background()
	_, _ = pool.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS identity_schema;")
	_, _ = pool.Exec(ctx, "DROP TABLE IF EXISTS identity_schema.sessions, identity_schema.challenges, identity_schema.registration_nonces, identity_schema.identities, identity_schema.schema_migrations, identity_schema.schema_migrations_meta CASCADE;")

	m, err := migrate.New(getMigrationsPath(), validatedURL)
	if err != nil {
		t.Fatalf("failed to create migrate: %v", err)
	}
	if err := m.Up(); err != nil && err != migrate.ErrNoChange {
		t.Fatalf("failed to migrate up: %v", err)
	}

	tables := []string{"identities", "registration_nonces", "challenges", "sessions"}
	for _, tbl := range tables {
		var tableExists bool
		err = pool.QueryRow(ctx, "SELECT EXISTS (SELECT FROM information_schema.tables WHERE table_schema = 'identity_schema' AND table_name = $1)", tbl).Scan(&tableExists)
		if err != nil || !tableExists {
			t.Fatalf("expected table %s in identity_schema to exist after migrate up, err: %v", tbl, err)
		}
	}
}
