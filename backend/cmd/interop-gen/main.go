package main

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/DocHoax/marten/backend/internal/identity"
)

type GoInteropOutput struct {
	PubKeyHex      string `json:"pub_key_hex"`
	NonceHex       string `json:"nonce_hex"`
	DisplayName    string `json:"display_name"`
	RegPayloadHex  string `json:"reg_payload_hex"`
	AuthPayloadHex string `json:"auth_payload_hex"`
	RegSigHex      string `json:"reg_sig_hex"`
	AuthSigHex     string `json:"auth_sig_hex"`
}

func main() {
	outPath := flag.String("out", "tests/go_interop_output.json", "Output path for generated JSON exchange file")
	flag.Parse()

	// Use deterministic test seed (32 bytes)
	seedHex := "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
	seed, err := hex.DecodeString(seedHex)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to decode seed: %v\n", err)
		os.Exit(1)
	}

	privKey := ed25519.NewKeyFromSeed(seed)
	pubKey := privKey.Public().(ed25519.PublicKey)

	// Fixed nonce matching shared vectors (32 bytes)
	nonceHex := "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	nonce, err := hex.DecodeString(nonceHex)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to decode nonce: %v\n", err)
		os.Exit(1)
	}

	displayName := "Alice"

	regPayload, err := identity.SerializeRegistrationPayload(nonce, pubKey, displayName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to serialize reg payload: %v\n", err)
		os.Exit(1)
	}

	authPayload, err := identity.SerializeAuthPayload(nonce, pubKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to serialize auth payload: %v\n", err)
		os.Exit(1)
	}

	regSig := ed25519.Sign(privKey, regPayload)
	authSig := ed25519.Sign(privKey, authPayload)

	out := GoInteropOutput{
		PubKeyHex:      hex.EncodeToString(pubKey),
		NonceHex:       hex.EncodeToString(nonce),
		DisplayName:    displayName,
		RegPayloadHex:  hex.EncodeToString(regPayload),
		AuthPayloadHex: hex.EncodeToString(authPayload),
		RegSigHex:      hex.EncodeToString(regSig),
		AuthSigHex:     hex.EncodeToString(authSig),
	}

	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to marshal JSON: %v\n", err)
		os.Exit(1)
	}

	absPath, err := filepath.Abs(*outPath)
	if err != nil {
		absPath = *outPath
	}

	if err := os.WriteFile(absPath, data, 0644); err != nil {
		fmt.Fprintf(os.Stderr, "failed to write output file %s: %v\n", absPath, err)
		os.Exit(1)
	}

	fmt.Printf("Successfully generated Go interop artifact at %s\n", absPath)
}
