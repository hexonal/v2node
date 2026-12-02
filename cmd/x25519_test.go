package cmd

import (
	"encoding/base64"
	"testing"
)

func TestGenerateX25519KeyPair(t *testing.T) {
	priv, pub, err := generateX25519KeyPair("")
	if err != nil {
		t.Fatalf("generateX25519KeyPair: %v", err)
	}
	rawPriv, err := base64.RawURLEncoding.DecodeString(priv)
	if err != nil || len(rawPriv) != 32 {
		t.Fatalf("expected 32-byte rawurl private key, got len=%d err=%v", len(rawPriv), err)
	}
	rawPub, err := base64.RawURLEncoding.DecodeString(pub)
	if err != nil || len(rawPub) != 32 {
		t.Fatalf("expected 32-byte rawurl public key, got len=%d err=%v", len(rawPub), err)
	}

	// Deriving from the generated private key (both rawurl and std base64) must yield the exact same public key.
	priv2, pub2, err := generateX25519KeyPair("  " + priv + "\n")
	if err != nil {
		t.Fatalf("derive rawurl: %v", err)
	}
	if priv2 != priv || pub2 != pub {
		t.Fatalf("derived mismatch: got (%q, %q), want (%q, %q)", priv2, pub2, priv, pub)
	}

	stdPriv := base64.StdEncoding.EncodeToString(rawPriv)
	_, pub3, err := generateX25519KeyPair(stdPriv)
	if err != nil {
		t.Fatalf("derive std base64: %v", err)
	}
	if pub3 != pub {
		t.Fatalf("std base64 derived public key mismatch: got %q, want %q", pub3, pub)
	}

	if _, _, err := generateX25519KeyPair("not-a-valid-key!"); err == nil {
		t.Fatal("expected error for invalid base64 private key")
	}
	if _, _, err := generateX25519KeyPair(base64.RawURLEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Fatal("expected error for short private key")
	}
}
