package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DocHoax/marten/backend/internal/config"
	"github.com/DocHoax/marten/backend/internal/database"
	"github.com/DocHoax/marten/backend/internal/identity"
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
			url:            "postgres://marten:pass@localhost:5432/marten_test?sslmode=disable&search_path=server_schema",
			expectedSchema: "server_schema",
			expectValid:    true,
		},
		{
			name:           "Sub-database name rejected",
			url:            "postgres://marten:pass@localhost:5432/marten_test_backup?sslmode=disable&search_path=server_schema",
			expectedSchema: "server_schema",
			expectValid:    false,
		},
		{
			name:           "Non-local host rejected",
			url:            "postgres://marten:pass@remote.db.server:5432/marten_test?sslmode=disable&search_path=server_schema",
			expectedSchema: "server_schema",
			expectValid:    false,
		},
		{
			name:           "Incorrect schema rejected",
			url:            "postgres://marten:pass@localhost:5432/marten_test?sslmode=disable&search_path=identity_schema",
			expectedSchema: "server_schema",
			expectValid:    false,
		},
		{
			name:           "Missing schema rejected",
			url:            "postgres://marten:pass@localhost:5432/marten_test?sslmode=disable",
			expectedSchema: "server_schema",
			expectValid:    false,
		},
		{
			name:           "Duplicate search_path rejected",
			url:            "postgres://marten:pass@localhost:5432/marten_test?sslmode=disable&search_path=server_schema&search_path=identity_schema",
			expectedSchema: "server_schema",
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
		dbURL = "postgres://marten:marten_dev_password@localhost:5432/marten_test?sslmode=disable&search_path=server_schema"
	} else {
		u, err := url.Parse(dbURL)
		if err == nil && u.User == nil {
			u.User = url.UserPassword("marten", "marten_dev_password")
			dbURL = u.String()
		}
	}

	if !strings.Contains(dbURL, "search_path=") {
		if strings.Contains(dbURL, "?") {
			dbURL += "&search_path=server_schema"
		} else {
			dbURL += "?search_path=server_schema"
		}
	}

	validatedURL, err := validateTestDatabaseURL(dbURL, "server_schema")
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
		t.Skipf("Skipping integration test: postgres not available: %v", err)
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
		dbURL = "postgres://marten:marten_dev_password@localhost:5432/marten_test?sslmode=disable&search_path=server_schema"
	} else {
		u, err := url.Parse(dbURL)
		if err == nil && u.User == nil {
			u.User = url.UserPassword("marten", "marten_dev_password")
			dbURL = u.String()
		}
	}
	if !strings.Contains(dbURL, "search_path=") {
		if strings.Contains(dbURL, "?") {
			dbURL += "&search_path=server_schema"
		} else {
			dbURL += "?search_path=server_schema"
		}
	}

	validatedURL, err := validateTestDatabaseURL(dbURL, "server_schema")
	if err != nil {
		t.Fatalf("CRITICAL: Refusing to run migrations against unvalidated database URL: %v", err)
	}

	pool := getTestDB(t)
	defer pool.Close()
	ctx := context.Background()
	_, _ = pool.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS server_schema;")
	_, _ = pool.Exec(ctx, "DROP TABLE IF EXISTS server_schema.sessions, server_schema.challenges, server_schema.registration_nonces, server_schema.identities, server_schema.schema_migrations, server_schema.schema_migrations_meta CASCADE;")

	m, err := migrate.New(getMigrationsPath(), validatedURL)
	if err != nil {
		t.Fatalf("failed to create migrate: %v", err)
	}
	if err := m.Up(); err != nil && err != migrate.ErrNoChange {
		t.Fatalf("failed to migrate up: %v", err)
	}

	tables := []string{"identities", "registration_nonces", "challenges", "sessions", "schema_migrations"}
	for _, tbl := range tables {
		var tableExists bool
		err = pool.QueryRow(ctx, "SELECT EXISTS (SELECT FROM information_schema.tables WHERE table_schema = 'server_schema' AND table_name = $1)", tbl).Scan(&tableExists)
		if err != nil || !tableExists {
			t.Fatalf("expected table %s in server_schema to exist after migrate up, err: %v", tbl, err)
		}
	}
}

func TestIntegration_RegistrationAndAuthFlow(t *testing.T) {
	pool := getTestDB(t)
	if pool == nil {
		return
	}
	defer pool.Close()
	runMigrations(t)

	cfg := &config.Config{Port: "8080", CORSOrigin: "https://localhost:8080"}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	srv := New(cfg, pool, logger)

	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	pubKeyHex := hex.EncodeToString(pubKey)

	// 1. Request nonce
	nonceReqBody, _ := json.Marshal(map[string]string{"public_key": pubKeyHex})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/identities/nonce", bytes.NewReader(nonceReqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://localhost:8080")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for nonce, got %d: %s", rec.Code, rec.Body.String())
	}

	var nonceResp identity.NonceResponse
	if err := json.NewDecoder(rec.Body).Decode(&nonceResp); err != nil {
		t.Fatalf("failed to decode nonce response: %v", err)
	}
	if nonceResp.Nonce == "" || nonceResp.NonceID == "" {
		t.Fatalf("expected nonce and nonce_id")
	}

	nonceBytes, _ := hex.DecodeString(nonceResp.Nonce)

	// 2. Register identity
	displayName := "Integration User"
	regPayload, err := identity.SerializeRegistrationPayload(nonceBytes, pubKey, displayName)
	if err != nil {
		t.Fatalf("failed to serialize registration payload: %v", err)
	}
	regSig := ed25519.Sign(privKey, regPayload)

	regReqBody, _ := json.Marshal(map[string]string{
		"public_key":   pubKeyHex,
		"display_name": displayName,
		"nonce_id":     nonceResp.NonceID,
		"signature":    hex.EncodeToString(regSig),
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/identities", bytes.NewReader(regReqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://localhost:8080")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for registration, got %d: %s", rec.Code, rec.Body.String())
	}

	// 3. Request auth challenge
	chalReqBody, _ := json.Marshal(map[string]string{"public_key": pubKeyHex})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/challenge", bytes.NewReader(chalReqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://localhost:8080")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for challenge, got %d: %s", rec.Code, rec.Body.String())
	}

	var chalResp identity.ChallengeResponse
	if err := json.NewDecoder(rec.Body).Decode(&chalResp); err != nil {
		t.Fatalf("failed to decode challenge response: %v", err)
	}
	challengeBytes, _ := hex.DecodeString(chalResp.Challenge)

	// 4. Verify challenge and create session
	authPayload, err := identity.SerializeAuthPayload(challengeBytes, pubKey)
	if err != nil {
		t.Fatalf("failed to serialize auth payload: %v", err)
	}
	authSig := ed25519.Sign(privKey, authPayload)

	sessionReqBody, _ := json.Marshal(map[string]string{
		"public_key":   pubKeyHex,
		"challenge_id": chalResp.ChallengeID,
		"signature":    hex.EncodeToString(authSig),
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/session", bytes.NewReader(sessionReqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://localhost:8080")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for session creation, got %d: %s", rec.Code, rec.Body.String())
	}

	// Verify cookie attributes (__Host-marten_session, HttpOnly, Secure, SameSite=Strict, Path=/)
	cookies := rec.Result().Cookies()
	var sessionCookie *http.Cookie
	for _, c := range cookies {
		if c.Name == "__Host-marten_session" {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatalf("expected __Host-marten_session cookie")
	}
	if !sessionCookie.HttpOnly {
		t.Errorf("expected cookie to be HttpOnly")
	}
	if !sessionCookie.Secure {
		t.Errorf("expected cookie to be Secure")
	}
	if sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Errorf("expected SameSite=Strict")
	}
	if sessionCookie.Path != "/" {
		t.Errorf("expected Path=/")
	}

	// 5. GET /api/v1/auth/session with session cookie
	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/session", nil)
	req.AddCookie(sessionCookie)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for GET session, got %d: %s", rec.Code, rec.Body.String())
	}

	// 6. DELETE /api/v1/auth/session (logout)
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/auth/session", nil)
	req.AddCookie(sessionCookie)
	req.Header.Set("Origin", "https://localhost:8080")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 No Content for logout, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestIntegration_OriginValidation(t *testing.T) {
	pool := getTestDB(t)
	if pool == nil {
		return
	}
	defer pool.Close()
	runMigrations(t)

	cfg := &config.Config{Port: "8080", CORSOrigin: "https://localhost:8080"}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	srv := New(cfg, pool, logger)

	pubKey, _, _ := ed25519.GenerateKey(rand.Reader)
	pubKeyHex := hex.EncodeToString(pubKey)
	nonceReqBody, _ := json.Marshal(map[string]string{"public_key": pubKeyHex})

	// Missing Origin header on state-changing request
	req := httptest.NewRequest(http.MethodPost, "/api/v1/identities/nonce", bytes.NewReader(nonceReqBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403 Forbidden for missing Origin, got %d", rec.Code)
	}

	// Untrusted Origin header
	req = httptest.NewRequest(http.MethodPost, "/api/v1/identities/nonce", bytes.NewReader(nonceReqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://evil.com")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403 Forbidden for untrusted Origin, got %d", rec.Code)
	}

	// Trusted Origin header
	req = httptest.NewRequest(http.MethodPost, "/api/v1/identities/nonce", bytes.NewReader(nonceReqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://localhost:8080")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("expected 200 OK for trusted Origin, got %d", rec.Code)
	}
}

func TestIntegration_AuthenticatedDeleteOriginAndRevocation(t *testing.T) {
	pool := getTestDB(t)
	if pool == nil {
		return
	}
	defer pool.Close()
	runMigrations(t)

	cfg := &config.Config{Port: "8080", CORSOrigin: "https://localhost:8080"}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	srv := New(cfg, pool, logger)

	pubKey, privKey, _ := ed25519.GenerateKey(rand.Reader)
	pubKeyHex := hex.EncodeToString(pubKey)
	displayName := "AuthDeleteUser"

	// Register & Authenticate to get session cookie
	nonceReqBody, _ := json.Marshal(map[string]string{"public_key": pubKeyHex})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/identities/nonce", bytes.NewReader(nonceReqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://localhost:8080")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	var nonceResp identity.NonceResponse
	json.NewDecoder(rec.Body).Decode(&nonceResp)

	nonceBytes, _ := hex.DecodeString(nonceResp.Nonce)
	regPayload, _ := identity.SerializeRegistrationPayload(nonceBytes, pubKey, displayName)
	regSig := ed25519.Sign(privKey, regPayload)
	regReqBody, _ := json.Marshal(map[string]string{
		"public_key":   pubKeyHex,
		"display_name": displayName,
		"nonce_id":     nonceResp.NonceID,
		"signature":    hex.EncodeToString(regSig),
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/identities", bytes.NewReader(regReqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://localhost:8080")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	chalReqBody, _ := json.Marshal(map[string]string{"public_key": pubKeyHex})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/challenge", bytes.NewReader(chalReqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://localhost:8080")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	var chalResp identity.ChallengeResponse
	json.NewDecoder(rec.Body).Decode(&chalResp)

	challengeBytes, _ := hex.DecodeString(chalResp.Challenge)
	authPayload, _ := identity.SerializeAuthPayload(challengeBytes, pubKey)
	authSig := ed25519.Sign(privKey, authPayload)
	sessionReqBody, _ := json.Marshal(map[string]string{
		"public_key":   pubKeyHex,
		"challenge_id": chalResp.ChallengeID,
		"signature":    hex.EncodeToString(authSig),
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/session", bytes.NewReader(sessionReqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://localhost:8080")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	var sessionCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "__Host-marten_session" {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatalf("expected session cookie")
	}

	// 1. DELETE /api/v1/auth/session with missing Origin -> 403 Forbidden
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/auth/session", nil)
	req.AddCookie(sessionCookie)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403 Forbidden for DELETE session without Origin, got %d", rec.Code)
	}

	// 2. DELETE /api/v1/auth/session with untrusted Origin -> 403 Forbidden
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/auth/session", nil)
	req.AddCookie(sessionCookie)
	req.Header.Set("Origin", "https://evil.com")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403 Forbidden for DELETE session with untrusted Origin, got %d", rec.Code)
	}

	// 3. DELETE /api/v1/auth/session with trusted Origin -> 204 No Content
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/auth/session", nil)
	req.AddCookie(sessionCookie)
	req.Header.Set("Origin", "https://localhost:8080")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Errorf("expected 204 No Content for valid logout, got %d", rec.Code)
	}
}

func TestIntegration_AuthenticatedDeleteSessionByIDOrigin(t *testing.T) {
	pool := getTestDB(t)
	if pool == nil {
		return
	}
	defer pool.Close()
	runMigrations(t)

	cfg := &config.Config{Port: "8080", CORSOrigin: "https://localhost:8080"}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	srv := New(cfg, pool, logger)

	pubKey, privKey, _ := ed25519.GenerateKey(rand.Reader)
	pubKeyHex := hex.EncodeToString(pubKey)
	displayName := "SessionIDUser"

	// Register & Authenticate to get session cookie & session ID
	nonceReqBody, _ := json.Marshal(map[string]string{"public_key": pubKeyHex})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/identities/nonce", bytes.NewReader(nonceReqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://localhost:8080")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	var nonceResp identity.NonceResponse
	json.NewDecoder(rec.Body).Decode(&nonceResp)

	nonceBytes, _ := hex.DecodeString(nonceResp.Nonce)
	regPayload, _ := identity.SerializeRegistrationPayload(nonceBytes, pubKey, displayName)
	regSig := ed25519.Sign(privKey, regPayload)
	regReqBody, _ := json.Marshal(map[string]string{
		"public_key":   pubKeyHex,
		"display_name": displayName,
		"nonce_id":     nonceResp.NonceID,
		"signature":    hex.EncodeToString(regSig),
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/identities", bytes.NewReader(regReqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://localhost:8080")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	chalReqBody, _ := json.Marshal(map[string]string{"public_key": pubKeyHex})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/challenge", bytes.NewReader(chalReqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://localhost:8080")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	var chalResp identity.ChallengeResponse
	json.NewDecoder(rec.Body).Decode(&chalResp)

	challengeBytes, _ := hex.DecodeString(chalResp.Challenge)
	authPayload, _ := identity.SerializeAuthPayload(challengeBytes, pubKey)
	authSig := ed25519.Sign(privKey, authPayload)
	sessionReqBody, _ := json.Marshal(map[string]string{
		"public_key":   pubKeyHex,
		"challenge_id": chalResp.ChallengeID,
		"signature":    hex.EncodeToString(authSig),
	})
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/session", bytes.NewReader(sessionReqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://localhost:8080")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	var sessionCookie *http.Cookie
	for _, c := range rec.Result().Cookies() {
		if c.Name == "__Host-marten_session" {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatalf("expected session cookie")
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/auth/session", nil)
	req.AddCookie(sessionCookie)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	var sessionInfo struct {
		SessionID string `json:"session_id"`
	}
	json.NewDecoder(rec.Body).Decode(&sessionInfo)
	sessionID := sessionInfo.SessionID

	// 1. DELETE /api/v1/auth/sessions/{id} with missing Origin -> 403 Forbidden
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/auth/sessions/"+sessionID, nil)
	req.AddCookie(sessionCookie)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403 Forbidden for DELETE session by ID without Origin, got %d", rec.Code)
	}

	// 2. DELETE /api/v1/auth/sessions/{id} with untrusted Origin -> 403 Forbidden
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/auth/sessions/"+sessionID, nil)
	req.AddCookie(sessionCookie)
	req.Header.Set("Origin", "https://evil.com")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("expected 403 Forbidden for DELETE session by ID with untrusted Origin, got %d", rec.Code)
	}

	// 3. DELETE /api/v1/auth/sessions/{id} with trusted Origin -> 204 No Content
	req = httptest.NewRequest(http.MethodDelete, "/api/v1/auth/sessions/"+sessionID, nil)
	req.AddCookie(sessionCookie)
	req.Header.Set("Origin", "https://localhost:8080")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Errorf("expected 204 No Content for valid session revocation by ID, got %d", rec.Code)
	}
}

func TestIntegration_ConcurrencyRace(t *testing.T) {
	pool := getTestDB(t)
	if pool == nil {
		return
	}
	defer pool.Close()
	runMigrations(t)

	cfg := &config.Config{Port: "8080", CORSOrigin: "https://localhost:8080"}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	srv := New(cfg, pool, logger)

	pubKey, privKey, _ := ed25519.GenerateKey(rand.Reader)
	pubKeyHex := hex.EncodeToString(pubKey)

	displayName := "Racer"

	// Issue nonce via HTTP
	nonceReqBody, _ := json.Marshal(map[string]string{"public_key": pubKeyHex})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/identities/nonce", bytes.NewReader(nonceReqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", "https://localhost:8080")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	var nonceResp identity.NonceResponse
	json.NewDecoder(rec.Body).Decode(&nonceResp)

	nonceBytes, _ := hex.DecodeString(nonceResp.Nonce)
	regPayload, _ := identity.SerializeRegistrationPayload(nonceBytes, pubKey, displayName)
	regSig := ed25519.Sign(privKey, regPayload)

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

			regReqBody, _ := json.Marshal(map[string]string{
				"public_key":   pubKeyHex,
				"display_name": displayName,
				"nonce_id":     nonceResp.NonceID,
				"signature":    hex.EncodeToString(regSig),
			})
			req := httptest.NewRequest(http.MethodPost, "/api/v1/identities", bytes.NewReader(regReqBody))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", "https://localhost:8080")
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)

			if rec.Code == http.StatusCreated {
				mu.Lock()
				successCount++
				mu.Unlock()
			}
		}()
	}

	for i := 0; i < workers; i++ {
		<-readyChan
	}
	close(startChan)
	wg.Wait()

	if successCount != 1 {
		t.Errorf("expected exactly 1 successful registration under concurrency, got %d", successCount)
	}
}
