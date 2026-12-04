package protocol

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
	"time"
)

const agentAuthDomain = "mcp-tunnel-agent-auth-v1"

// DeriveAgentAK derives the 32-char lowercase hex agent_ak fingerprint from an Ed25519 public key.
// Because agent_ak is a 128-bit cryptographic hash of the public key, exposing agent_ak in URLs
// or LLM tool parameters cannot be used to impersonate or hijack the host connection.
func DeriveAgentAK(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:16])
}

// SignAgentChallenge signs a Gateway auth_challenge (nonce, ts) using the Agent's Ed25519 private key.
func SignAgentChallenge(priv ed25519.PrivateKey, agentAK, nonce string, ts int64) string {
	sig := ed25519.Sign(priv, agentChallengeMessage(agentAK, nonce, ts))
	return base64.RawURLEncoding.EncodeToString(sig)
}

// VerifyAgentChallenge verifies that pubKeyB64 derives agentAK and that sigB64 is a valid
// Ed25519 signature over (agentAK, nonce, ts) within acceptable clock skew.
func VerifyAgentChallenge(pubKeyB64, agentAK, nonce string, ts int64, sigB64 string) (ed25519.PublicKey, error) {
	if pubKeyB64 == "" || sigB64 == "" || nonce == "" {
		return nil, errors.New("missing public_key, challenge_nonce, or challenge_sig")
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(pubKeyB64)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 public_key")
	}
	pub := ed25519.PublicKey(pubBytes)
	if DeriveAgentAK(pub) != agentAK {
		return nil, errors.New("agent_ak does not match Ed25519 public_key fingerprint")
	}
	now := time.Now().Unix()
	if ts < now-120 || ts > now+120 {
		return nil, errors.New("challenge timestamp outside allowed skew window")
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return nil, errors.New("invalid Ed25519 challenge_sig")
	}
	if !ed25519.Verify(pub, agentChallengeMessage(agentAK, nonce, ts), sigBytes) {
		return nil, errors.New("Ed25519 challenge signature verification failed")
	}
	return pub, nil
}

func agentChallengeMessage(agentAK, nonce string, ts int64) []byte {
	return []byte(agentAuthDomain + "\n" + agentAK + "\n" + nonce + "\n" + strconv.FormatInt(ts, 10))
}
