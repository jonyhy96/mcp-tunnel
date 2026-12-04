package ak

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"

	"github.com/mcp-tunnel/mcp-tunnel/pkg/protocol"
)

// Identity holds a host Agent's persistent Ed25519 keypair and derived public AK.
// The AK is the first 16 bytes of SHA-256(publicKey) encoded as 32 lowercase hex chars,
// cryptographically binding the public routing ID to the host's private key.
type Identity struct {
	AK         string
	PublicKey  ed25519.PublicKey
	PrivateKey ed25519.PrivateKey
}

// DefaultStateDir returns ~/.mcp-tunnel-agent.
func DefaultStateDir() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(os.TempDir(), ".mcp-tunnel-agent")
	}
	return filepath.Join(home, ".mcp-tunnel-agent")
}

// DeriveAK derives the 32-char lowercase hex agent_ak fingerprint from an Ed25519 public key.
func DeriveAK(pub ed25519.PublicKey) string {
	return protocol.DeriveAgentAK(pub)
}

// PublicKeyB64 returns the base64url-encoded 32-byte Ed25519 public key.
func (id *Identity) PublicKeyB64() string {
	return base64.RawURLEncoding.EncodeToString(id.PublicKey)
}

// SignChallenge signs the Gateway's WS authentication nonce using the host's private key.
func (id *Identity) SignChallenge(nonce string, ts int64) string {
	return protocol.SignAgentChallenge(id.PrivateKey, id.AK, nonce, ts)
}

// VerifyChallenge verifies that pubKeyB64 derives agentAK and that sigB64 is a valid
// Ed25519 signature over (agentAK, nonce, ts) within acceptable clock skew.
func VerifyChallenge(pubKeyB64, agentAK, nonce string, ts int64, sigB64 string) (ed25519.PublicKey, error) {
	return protocol.VerifyAgentChallenge(pubKeyB64, agentAK, nonce, ts, sigB64)
}

// LoadOrCreateIdentity loads the persistent Ed25519 identity from <stateDir>/identity.pem
// or generates a new keypair (mode 0600) and writes its derived AK to <stateDir>/ak.
func LoadOrCreateIdentity(stateDir string) (*Identity, error) {
	if stateDir == "" {
		stateDir = DefaultStateDir()
	}
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return nil, fmt.Errorf("create state dir: %w", err)
	}
	keyPath := filepath.Join(stateDir, "identity.pem")
	akPath := filepath.Join(stateDir, "ak")

	if data, err := os.ReadFile(keyPath); err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("invalid PEM in %s", keyPath)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse identity key %s: %w", keyPath, err)
		}
		priv, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("key in %s is not Ed25519", keyPath)
		}
		pub := priv.Public().(ed25519.PublicKey)
		derivedAK := DeriveAK(pub)
		_ = writeAtomic(akPath, []byte(derivedAK+"\n"), 0600)
		return &Identity{AK: derivedAK, PublicKey: pub, PrivateKey: priv}, nil
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 identity: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := writeAtomic(keyPath, pemBytes, 0600); err != nil {
		return nil, fmt.Errorf("persist identity key: %w", err)
	}
	derivedAK := DeriveAK(pub)
	if err := writeAtomic(akPath, []byte(derivedAK+"\n"), 0600); err != nil {
		return nil, fmt.Errorf("persist ak: %w", err)
	}
	return &Identity{AK: derivedAK, PublicKey: pub, PrivateKey: priv}, nil
}

// LoadOrCreate returns the persistent derived AK string (convenience wrapper over LoadOrCreateIdentity).
func LoadOrCreate(stateDir string) (string, error) {
	id, err := LoadOrCreateIdentity(stateDir)
	if err != nil {
		return "", err
	}
	return id.AK, nil
}

func writeAtomic(dst string, data []byte, mode os.FileMode) error {
	tmp := dst + ".tmp." + protocol.RandomHex(4)
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	_ = os.Chmod(tmp, mode)
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
