package cmd

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
)

var x25519Input string

func generateX25519KeyPair(input string) (privB64, pubB64 string, err error) {
	var priv *ecdh.PrivateKey
	trimmed := strings.TrimSpace(input)
	if trimmed != "" {
		var raw []byte
		var decErr error
		for _, enc := range []*base64.Encoding{
			base64.RawURLEncoding,
			base64.StdEncoding,
			base64.RawStdEncoding,
			base64.URLEncoding,
		} {
			if raw, decErr = enc.DecodeString(trimmed); decErr == nil {
				break
			}
		}
		if decErr != nil {
			return "", "", fmt.Errorf("decode private key: %w", decErr)
		}
		priv, err = ecdh.X25519().NewPrivateKey(raw)
		if err != nil {
			return "", "", fmt.Errorf("invalid x25519 private key: %w", err)
		}
	} else {
		priv, err = ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return "", "", fmt.Errorf("generate x25519 key: %w", err)
		}
	}
	return base64.RawURLEncoding.EncodeToString(priv.Bytes()),
		base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
		nil
}

var x25519Command = cobra.Command{
	Use:   "x25519",
	Short: "Generate an X25519 key pair for REALITY",
	Args:  cobra.NoArgs,
	RunE: func(_ *cobra.Command, _ []string) error {
		privB64, pubB64, err := generateX25519KeyPair(x25519Input)
		if err != nil {
			return err
		}
		fmt.Printf("Private key: %s\nPublic key: %s\n", privB64, pubB64)
		return nil
	},
}

func init() {
	x25519Command.Flags().StringVarP(&x25519Input, "input", "i", "", "derive public key from an existing base64 private key")
	command.AddCommand(&x25519Command)
}
