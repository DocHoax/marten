package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestService_NonceIdentificationEdgeCases(t *testing.T) {
	pool := getTestDB(t)
	if pool == nil {
		return
	}
	defer pool.Close()
	runMigrations(t)

	svc := NewService(pool)
	ctx := context.Background()

	pubKey1, privKey1, _ := ed25519.GenerateKey(rand.Reader)
	pubKey2, _, _ := ed25519.GenerateKey(rand.Reader)

	nonce1, err := svc.IssueRegistrationNonce(ctx, pubKey1)
	if err != nil {
		t.Fatalf("failed to issue nonce 1: %v", err)
	}
	nonce2, err := svc.IssueRegistrationNonce(ctx, pubKey2)
	if err != nil {
		t.Fatalf("failed to issue nonce 2: %v", err)
	}

	displayName := "Nonce Test"
	payload1, _ := SerializeRegistrationPayload(nonce1.Nonce, pubKey1, displayName)
	sig1 := ed25519.Sign(privKey1, payload1)

	// 1. Unknown nonce ID should fail
	_, err = svc.RegisterIdentity(ctx, pubKey1, displayName, "00000000-0000-0000-0000-000000000000", sig1)
	if err == nil {
		t.Errorf("expected error for unknown nonce ID")
	}

	// 2. Nonce belonging to another public key should fail (nonce2 ID with pubKey1)
	_, err = svc.RegisterIdentity(ctx, pubKey1, displayName, nonce2.ID, sig1)
	if err == nil {
		t.Errorf("expected error when supplying nonce belonging to another public key")
	}

	// 3. Valid nonce ID succeeds
	ident, err := svc.RegisterIdentity(ctx, pubKey1, displayName, nonce1.ID, sig1)
	if err != nil || ident == nil {
		t.Fatalf("expected successful registration with valid nonce ID, got %v", err)
	}

	// 4. Previously consumed nonce should fail (replay)
	_, err = svc.RegisterIdentity(ctx, pubKey1, displayName, nonce1.ID, sig1)
	if err == nil {
		t.Errorf("expected error for re-registering with consumed nonce ID")
	}
}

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

	nonce, err := svc.IssueRegistrationNonce(ctx, pubKey)
	if err != nil {
		t.Fatalf("failed to issue nonce: %v", err)
	}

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

	challenge, err := svc.IssueAuthChallenge(ctx, pubKey)
	if err != nil {
		t.Fatalf("failed to issue challenge: %v", err)
	}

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
