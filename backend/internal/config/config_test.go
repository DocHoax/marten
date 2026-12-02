package config

import (
	"testing"
)

func TestConfigLoad(t *testing.T) {
	cfg, err := Load()
	if err != nil {
		t.Fatalf("failed to load config: %v", err)
	}

	if cfg.Port == "" {
		t.Error("expected port to be set")
	}
	if cfg.DBHost == "" {
		t.Error("expected db host to be set")
	}
}
