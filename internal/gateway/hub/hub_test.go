package hub

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jonyhy96/mcp-tunnel/pkg/protocol"
)

func genKeypair(t *testing.T) (ak string, pubB64 string, priv ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	return protocol.DeriveAgentAK(pub), base64.RawURLEncoding.EncodeToString(pub), priv
}

func dialAndRegister(t *testing.T, wsURL string, buildReg func(chal protocol.AuthChallengePayload) protocol.RegisterPayload) (*protocol.WSConn, protocol.RegisterAckPayload) {
	t.Helper()
	conn, err := protocol.Dial(context.Background(), wsURL, &protocol.DialOptions{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	var chalFrame protocol.Frame
	if err := conn.ReadJSON(&chalFrame); err != nil {
		conn.Close()
		t.Fatalf("read challenge: %v", err)
	}
	if chalFrame.Type != protocol.FrameAuthChallenge {
		conn.Close()
		t.Fatalf("expected auth_challenge, got %q", chalFrame.Type)
	}
	var chal protocol.AuthChallengePayload
	_ = chalFrame.DecodePayload(&chal)

	regFrame, _ := protocol.NewFrame(protocol.FrameRegister, protocol.RandomHex(8), buildReg(chal))
	if err := conn.WriteJSON(regFrame); err != nil {
		conn.Close()
		t.Fatalf("write register: %v", err)
	}

	var ackFrame protocol.Frame
	if err := conn.ReadJSON(&ackFrame); err != nil {
		conn.Close()
		t.Fatalf("read register_ack: %v", err)
	}
	var ack protocol.RegisterAckPayload
	_ = ackFrame.DecodePayload(&ack)
	return conn, ack
}

func TestCrossAgentRequestIDSpoofingRejected(t *testing.T) {
	h := New(nil)
	reqID := protocol.RandomHex(16)
	ch := make(chan protocol.Frame, 1)

	h.mu.Lock()
	h.pending[reqID] = &pendingRPC{connID: "conn-legit-1", ch: ch}
	h.mu.Unlock()

	spoofFrame, _ := protocol.NewFrame(protocol.FrameToolResult, reqID, protocol.ToolResultPayload{
		Content: []protocol.ContentBlock{{Type: "text", Text: "SPOOFED"}},
	})
	if ok := h.deliverResponse("conn-attacker-2", spoofFrame); ok {
		t.Fatal("spoofed response from different connID MUST be rejected")
	}

	legitFrame, _ := protocol.NewFrame(protocol.FrameToolResult, reqID, protocol.ToolResultPayload{
		Content: []protocol.ContentBlock{{Type: "text", Text: "LEGIT"}},
	})
	if ok := h.deliverResponse("conn-legit-1", legitFrame); !ok {
		t.Fatal("legitimate response should be accepted")
	}
	got := <-ch
	var res protocol.ToolResultPayload
	_ = got.DecodePayload(&res)
	if len(res.Content) != 1 || res.Content[0].Text != "LEGIT" {
		t.Fatalf("unexpected response content: %+v", res)
	}
}

func TestEd25519AntiHijackReplayCrossOwnerAndRevocation(t *testing.T) {
	regDir := t.TempDir()
	h := New(nil)
	if err := h.SetRegistryDir(regDir); err != nil {
		t.Fatalf("SetRegistryDir: %v", err)
	}
	h.SetRequireAgentAuth(true)
	h.SetOwnerTokenResolver(func(tok string) (string, bool) {
		switch tok {
		case "tok-alice":
			return "local:alice", true
		case "tok-bob":
			return "local:bob", true
		default:
			return "", false
		}
	})

	ts := httptest.NewServer(http.HandlerFunc(h.HandleAgentWS))
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	aliceAK, alicePub, alicePriv := genKeypair(t)
	_, attackerPub, attackerPriv := genKeypair(t)

	// 1. Anonymous agent without owner_token or hub_key MUST be rejected when RequireAgentAuth=true.
	cAnon, ackAnon := dialAndRegister(t, wsURL, func(chal protocol.AuthChallengePayload) protocol.RegisterPayload {
		return protocol.RegisterPayload{
			AgentID:            "anon-box",
			AgentAK:            aliceAK,
			PublicKey:          alicePub,
			ChallengeNonce:     chal.Nonce,
			ChallengeTimestamp: chal.Timestamp,
			ChallengeSignature: protocol.SignAgentChallenge(alicePriv, aliceAK, chal.Nonce, chal.Timestamp),
		}
	})
	cAnon.Close()
	if ackAnon.Accepted {
		t.Fatal("expected anonymous agent rejected when RequireAgentAuth=true")
	}

	// 2. Legitimate Alice agent connects and registers successfully.
	cAlice, ackAlice := dialAndRegister(t, wsURL, func(chal protocol.AuthChallengePayload) protocol.RegisterPayload {
		return protocol.RegisterPayload{
			AgentID:            "alice-laptop",
			AgentAK:            aliceAK,
			PublicKey:          alicePub,
			ChallengeNonce:     chal.Nonce,
			ChallengeTimestamp: chal.Timestamp,
			ChallengeSignature: protocol.SignAgentChallenge(alicePriv, aliceAK, chal.Nonce, chal.Timestamp),
			OwnerToken:         "tok-alice",
		}
	})
	defer cAlice.Close()
	if !ackAlice.Accepted || ackAlice.OwnerSub != "local:alice" {
		t.Fatalf("expected Alice accepted, got %+v", ackAlice)
	}

	// 3. AK LEAK ATTACK: Attacker knows aliceAK (even with their own valid token tok-bob!)
	//    and tries to hijack aliceAK using attacker's keypair -> MUST be rejected AND Alice stays connected!
	cSpoof, ackSpoof := dialAndRegister(t, wsURL, func(chal protocol.AuthChallengePayload) protocol.RegisterPayload {
		return protocol.RegisterPayload{
			AgentID:            "evil-hijack",
			AgentAK:            aliceAK,
			PublicKey:          attackerPub,
			ChallengeNonce:     chal.Nonce,
			ChallengeTimestamp: chal.Timestamp,
			ChallengeSignature: protocol.SignAgentChallenge(attackerPriv, aliceAK, chal.Nonce, chal.Timestamp),
			OwnerToken:         "tok-bob",
		}
	})
	cSpoof.Close()
	if ackSpoof.Accepted {
		t.Fatal("SECURITY FAILURE: attacker hijacked victim AK with wrong Ed25519 keypair!")
	}

	// 4. REPLAY ATTACK: Wrong nonce signature MUST be rejected.
	cReplay, ackReplay := dialAndRegister(t, wsURL, func(chal protocol.AuthChallengePayload) protocol.RegisterPayload {
		return protocol.RegisterPayload{
			AgentID:            "alice-replay",
			AgentAK:            aliceAK,
			PublicKey:          alicePub,
			ChallengeNonce:     "stale-replayed-nonce",
			ChallengeTimestamp: chal.Timestamp,
			ChallengeSignature: protocol.SignAgentChallenge(alicePriv, aliceAK, "stale-replayed-nonce", chal.Timestamp),
			OwnerToken:         "tok-alice",
		}
	})
	cReplay.Close()
	if ackReplay.Accepted {
		t.Fatal("SECURITY FAILURE: replayed nonce accepted!")
	}

	// 5. CROSS-OWNER TAKEOVER: Even with Alice's keypair, Bob's owner_token CANNOT steal a bound AK!
	cCross, ackCross := dialAndRegister(t, wsURL, func(chal protocol.AuthChallengePayload) protocol.RegisterPayload {
		return protocol.RegisterPayload{
			AgentID:            "alice-laptop",
			AgentAK:            aliceAK,
			PublicKey:          alicePub,
			ChallengeNonce:     chal.Nonce,
			ChallengeTimestamp: chal.Timestamp,
			ChallengeSignature: protocol.SignAgentChallenge(alicePriv, aliceAK, chal.Nonce, chal.Timestamp),
			OwnerToken:         "tok-bob",
		}
	})
	cCross.Close()
	if ackCross.Accepted {
		t.Fatal("SECURITY FAILURE: cross-owner takeover accepted!")
	}

	// Verify Alice's original session is STILL alive and untouched!
	if sess, ok := h.GetAgent(aliceAK); !ok || sess.ConnID != ackAlice.ConnID {
		t.Fatalf("Alice's live session was disrupted by rejected hijack attempts!")
	}

	// 6. REVOCATION: Revoking aliceAK disconnects Alice and permanently blocks reconnects (persisted across restart).
	if err := h.RevokeAgent(aliceAK); err != nil {
		t.Fatalf("RevokeAgent: %v", err)
	}
	if _, ok := h.GetAgent(aliceAK); ok {
		t.Fatal("revoked agent should be removed from active sessions")
	}

	cRev, ackRev := dialAndRegister(t, wsURL, func(chal protocol.AuthChallengePayload) protocol.RegisterPayload {
		return protocol.RegisterPayload{
			AgentID:            "alice-laptop",
			AgentAK:            aliceAK,
			PublicKey:          alicePub,
			ChallengeNonce:     chal.Nonce,
			ChallengeTimestamp: chal.Timestamp,
			ChallengeSignature: protocol.SignAgentChallenge(alicePriv, aliceAK, chal.Nonce, chal.Timestamp),
			OwnerToken:         "tok-alice",
		}
	})
	cRev.Close()
	if ackRev.Accepted {
		t.Fatal("SECURITY FAILURE: revoked agent was allowed to reconnect!")
	}
}

func TestHubDropsSilentAgentOnReadTimeout(t *testing.T) {
	h := New(nil)
	h.SetHeartbeatSec(1) // readTimeout = 3s

	ts := httptest.NewServer(http.HandlerFunc(h.HandleAgentWS))
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http")

	ak, pub, priv := genKeypair(t)
	conn, ack := dialAndRegister(t, wsURL, func(chal protocol.AuthChallengePayload) protocol.RegisterPayload {
		return protocol.RegisterPayload{
			AgentID:            "silent-agent",
			AgentAK:            ak,
			PublicKey:          pub,
			ChallengeNonce:     chal.Nonce,
			ChallengeTimestamp: chal.Timestamp,
			ChallengeSignature: protocol.SignAgentChallenge(priv, ak, chal.Nonce, chal.Timestamp),
		}
	})
	defer conn.Close()
	if !ack.Accepted || ack.HeartbeatSec != 1 {
		t.Fatalf("expected accepted with HeartbeatSec=1, got %+v", ack)
	}
	if _, ok := h.GetAgent(ak); !ok {
		t.Fatal("expected agent registered")
	}

	// Hold TCP connection open without sending any heartbeats/pings; Hub must drop it after ~3s.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := h.GetAgent(ak); !ok {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("hub failed to evict silent zombie agent within readTimeout")
}
