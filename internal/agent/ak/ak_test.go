package ak

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestIdentityPersistenceAndChallengeVerification(t *testing.T) {
	dir := t.TempDir()
	id1, err := LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatalf("first LoadOrCreateIdentity: %v", err)
	}
	if len(id1.AK) != 32 {
		t.Fatalf("expected 32-char AK, got %d (%q)", len(id1.AK), id1.AK)
	}
	id2, err := LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatalf("second LoadOrCreateIdentity: %v", err)
	}
	if id1.AK != id2.AK || id1.PublicKeyB64() != id2.PublicKeyB64() {
		t.Fatal("identity changed across restarts")
	}

	for _, fname := range []string{"identity.pem", "ak"} {
		st, err := os.Stat(filepath.Join(dir, fname))
		if err != nil {
			t.Fatalf("stat %s: %v", fname, err)
		}
		if st.Mode().Perm() != 0600 {
			t.Fatalf("expected %s mode 0600, got %04o", fname, st.Mode().Perm())
		}
	}

	// Valid challenge-response succeeds
	nonce := "nonce-1234567890abcdef"
	ts := time.Now().Unix()
	sig := id1.SignChallenge(nonce, ts)
	if _, err := VerifyChallenge(id1.PublicKeyB64(), id1.AK, nonce, ts, sig); err != nil {
		t.Fatalf("valid challenge rejected: %v", err)
	}

	// Attacker with different keypair CANNOT impersonate id1.AK!
	attacker, _ := LoadOrCreateIdentity(t.TempDir())
	attackerSig := attacker.SignChallenge(nonce, ts)
	if _, err := VerifyChallenge(attacker.PublicKeyB64(), id1.AK, nonce, ts, attackerSig); err == nil {
		t.Fatal("attacker keypair must NOT verify for victim AK")
	}

	// Wrong nonce / replay rejected
	if _, err := VerifyChallenge(id1.PublicKeyB64(), id1.AK, "other-nonce", ts, sig); err == nil {
		t.Fatal("replayed signature with wrong nonce must be rejected")
	}

	// Expired timestamp rejected
	oldTS := time.Now().Add(-10 * time.Minute).Unix()
	oldSig := id1.SignChallenge(nonce, oldTS)
	if _, err := VerifyChallenge(id1.PublicKeyB64(), id1.AK, nonce, oldTS, oldSig); err == nil {
		t.Fatal("stale challenge timestamp must be rejected")
	}
}
