package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/DocHoax/marten/backend/internal/config"
)

func TestHealthEndpoint(t *testing.T) {
	cfg := &config.Config{Port: "8080"}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	srv := New(cfg, nil, logger)

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected status %d, got %d", http.StatusOK, rec.Code)
	}

	var resp map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if resp["status"] != "ok" {
		t.Errorf("expected status 'ok', got %v", resp["status"])
	}
}

func TestReadyEndpoint_NotInitialized(t *testing.T) {
	cfg := &config.Config{Port: "8080"}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	srv := New(cfg, nil, logger)

	req := httptest.NewRequest(http.MethodGet, "/ready", nil)
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("expected status %d, got %d", http.StatusServiceUnavailable, rec.Code)
	}

	var resp map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if resp["status"] != "not ready" {
		t.Errorf("expected status 'not ready', got %v", resp["status"])
	}
}
