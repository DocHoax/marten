package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestService_RegistrationAndAuthUnit(t *testing.T) {
	pool := getTestDB(t)
	if pool == nil {
		return
	}
	defer pool.Close()
	runMigrations(t)

	svc := NewService(pool)
	ctx := context.Background()

	pubKey, privKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	// 1. Issue Nonce
	nonce, err := svc.IssueRegistrationNonce(ctx, pubKey)
	if err != nil {
		t.Fatalf("failed to issue nonce: %v", err)
	}

	// 2. Register
	displayName := "Service Test User"
	payload, err := SerializeRegistrationPayload(nonce.Nonce, pubKey, displayName)
	if err != nil {
		t.Fatalf("failed to serialize registration payload: %v", err)
	}
	sig := ed25519.Sign(privKey, payload)

	ident, err := svc.RegisterIdentity(ctx, pubKey, displayName, nonce.ID, sig)
	if err != nil {
		t.Fatalf("failed to register identity: %v", err)
	}
	if ident.ID == "" {
		t.Errorf("expected identity ID")
	}

	// 3. Issue Challenge
	challenge, err := svc.IssueAuthChallenge(ctx, pubKey)
	if err != nil {
		t.Fatalf("failed to issue challenge: %v", err)
	}

	// 4. Create Session
	authPayload, err := SerializeAuthPayload(challenge.ChallengeBytes, pubKey)
	if err != nil {
		t.Fatalf("failed to serialize auth payload: %v", err)
	}
	authSig := ed25519.Sign(privKey, authPayload)

	token, session, err := svc.CreateSession(ctx, pubKey, challenge.ID, authSig)
	if err != nil {
		t.Fatalf("failed to create session: %v", err)
	}
	if token == "" || session == nil {
		t.Errorf("expected token and session")
	}
}
