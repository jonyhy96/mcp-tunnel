package mcpauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	TokenTypeAccess     = "at+jwt"
	TokenTypeDelegation = "delegation+jwt"
)

// Claims represents the validated JWT payload for access and delegation tokens.
type Claims struct {
	Issuer    string            `json:"iss"`
	Subject   string            `json:"sub"`
	Audience  string            `json:"aud"`
	ExpiresAt int64             `json:"exp"`
	IssuedAt  int64             `json:"iat"`
	NotBefore int64             `json:"nbf,omitempty"`
	JTI       string            `json:"jti"`
	Scope     string            `json:"scope,omitempty"`
	ClientID  string            `json:"client_id,omitempty"`
	FamilyID  string            `json:"fid,omitempty"`
	IsAdmin   bool              `json:"admin,omitempty"`
	AgentAK   string            `json:"agent_ak,omitempty"`
	Group     string            `json:"group,omitempty"`
	Actor     map[string]string `json:"act,omitempty"`
}

// KeyManager manages the Ed25519 signing/verification keypair and publishes JWKS.
type KeyManager struct {
	kid  string
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

// NewEphemeralKeyManager generates a fresh in-memory Ed25519 keypair.
func NewEphemeralKeyManager() (*KeyManager, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return newKeyManager(pub, priv), nil
}

// LoadOrCreateKeyManager loads a PKCS#8 Ed25519 private key PEM file or creates one with mode 0600.
func LoadOrCreateKeyManager(keyPath string) (*KeyManager, error) {
	if keyPath == "" {
		return NewEphemeralKeyManager()
	}
	if data, err := os.ReadFile(keyPath); err == nil {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("invalid PEM in %s", keyPath)
		}
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse pkcs8 key %s: %w", keyPath, err)
		}
		priv, ok := parsed.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("key in %s is not Ed25519", keyPath)
		}
		pub := priv.Public().(ed25519.PublicKey)
		return newKeyManager(pub, priv), nil
	}

	if err := os.MkdirAll(filepath.Dir(keyPath), 0700); err != nil {
		return nil, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if err := os.WriteFile(keyPath, pemBytes, 0600); err != nil {
		return nil, err
	}
	return newKeyManager(pub, priv), nil
}

func newKeyManager(pub ed25519.PublicKey, priv ed25519.PrivateKey) *KeyManager {
	sum := sha256.Sum256(pub)
	kid := "ed-" + hex.EncodeToString(sum[:8])
	return &KeyManager{kid: kid, priv: priv, pub: pub}
}

// KID returns the public key identifier.
func (km *KeyManager) KID() string { return km.kid }

// JWKS returns the RFC 8037 OKP Ed25519 JSON Web Key Set.
func (km *KeyManager) JWKS() map[string]any {
	return map[string]any{
		"keys": []map[string]any{{
			"kty": "OKP",
			"crv": "Ed25519",
			"use": "sig",
			"alg": "EdDSA",
			"kid": km.kid,
			"x":   base64.RawURLEncoding.EncodeToString(km.pub),
		}},
	}
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	KID string `json:"kid"`
}

// SignJWT signs claims with EdDSA (Ed25519) and the specified typ header (e.g. "at+jwt").
func (km *KeyManager) SignJWT(typ string, claims Claims) (string, error) {
	if typ == "" {
		typ = TokenTypeAccess
	}
	hdr := jwtHeader{Alg: "EdDSA", Typ: typ, KID: km.kid}
	hdrBytes, err := json.Marshal(hdr)
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." +
		base64.RawURLEncoding.EncodeToString(payloadBytes)
	sig := ed25519.Sign(km.priv, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifyJWT strictly verifies an EdDSA (Ed25519) JWT.
// Rejects HMAC (HS*), alg:none, invalid typ, expired tokens, wrong issuer, or wrong audience.
func (km *KeyManager) VerifyJWT(token, expectedTyp, expectedIss, expectedAud string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed jwt")
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("invalid jwt header encoding")
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return nil, errors.New("invalid jwt header json")
	}
	// Strictly require EdDSA — reject HMAC or alg:none!
	if hdr.Alg != "EdDSA" {
		return nil, fmt.Errorf("rejected unsupported jwt alg %q (EdDSA required)", hdr.Alg)
	}
	if expectedTyp != "" && hdr.Typ != expectedTyp {
		return nil, fmt.Errorf("invalid jwt typ %q (expected %q)", hdr.Typ, expectedTyp)
	}
	if hdr.KID != "" && hdr.KID != km.kid {
		return nil, fmt.Errorf("unknown jwt kid %q", hdr.KID)
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("invalid jwt signature encoding")
	}
	signingInput := parts[0] + "." + parts[1]
	if !ed25519.Verify(km.pub, []byte(signingInput), sig) {
		return nil, errors.New("invalid jwt ed25519 signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid jwt payload encoding")
	}
	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, errors.New("invalid jwt payload json")
	}

	now := time.Now().Unix()
	if claims.ExpiresAt <= now {
		return nil, errors.New("jwt expired")
	}
	if claims.NotBefore > 0 && now < claims.NotBefore-5 {
		return nil, errors.New("jwt not yet valid")
	}
	if expectedIss != "" && claims.Issuer != expectedIss {
		return nil, fmt.Errorf("jwt issuer mismatch: got %q", claims.Issuer)
	}
	if expectedAud != "" && claims.Audience != expectedAud {
		return nil, fmt.Errorf("jwt audience/resource mismatch: got %q expected %q", claims.Audience, expectedAud)
	}
	return &claims, nil
}

func randomBase64URL(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
