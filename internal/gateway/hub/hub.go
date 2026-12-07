package hub

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jonyhy96/mcp-tunnel/pkg/protocol"
)

var GatewayVersion = protocol.Version

// CallerContext describes an authenticated MCP caller.
type CallerContext struct {
	Subject    string
	IsAdmin    bool
	HubKeyHash string
	Scopes     []string
	AuthMethod string
}

// OwnerTokenResolver validates an Agent's owner_token and returns the owner's subject ID.
type OwnerTokenResolver func(token string) (ownerSub string, ok bool)

// ShareChecker checks if callerSub has been granted shared access to specific sub-MCP groups on agentAK.
type ShareChecker func(callerSub, agentAK string) (sharedGroups []string)

// AgentBinding persists an Agent's verified Ed25519 public key, ownership, and revocation status.
type AgentBinding struct {
	AgentAK    string `json:"agent_ak"`
	PublicKey  string `json:"public_key"`
	OwnerSub   string `json:"owner_sub,omitempty"`
	HubKeyHash string `json:"hub_key_hash,omitempty"`
	Revoked    bool   `json:"revoked,omitempty"`
	FirstSeen  string `json:"first_seen"`
	LastSeen   string `json:"last_seen"`
}

// AgentSession holds live state for a connected Host Agent.
type AgentSession struct {
	AgentID       string
	AgentAK       string
	PublicKey     string
	ConnID        string
	OS            string
	Arch          string
	Hostname      string
	Version       string
	OwnerSub      string
	HubKeyHash    string
	Capabilities  []string
	ConnectedAt   time.Time
	LastHeartbeat time.Time
	ActiveJobs    int
	RemoteAddr    string

	mu             sync.RWMutex
	conn           *protocol.WSConn
	tools          []protocol.ToolDef
	skillSummaries []protocol.SkillSummary
}

func (s *AgentSession) SnapshotTools() []protocol.ToolDef {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]protocol.ToolDef, len(s.tools))
	copy(out, s.tools)
	return out
}

func (s *AgentSession) SnapshotSkills() []protocol.SkillSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]protocol.SkillSummary, len(s.skillSummaries))
	copy(out, s.skillSummaries)
	return out
}

func (s *AgentSession) Groups() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	set := make(map[string]struct{})
	for _, t := range s.tools {
		if t.Group != "" {
			set[t.Group] = struct{}{}
		}
	}
	out := make([]string, 0, len(set))
	for g := range set {
		out = append(out, g)
	}
	sort.Strings(out)
	return out
}

func (s *AgentSession) FindTool(name, group string) (protocol.ToolDef, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range s.tools {
		if t.Name == name && t.Group == group {
			return t, true
		}
	}
	return protocol.ToolDef{}, false
}

type pendingRPC struct {
	connID string
	ch     chan protocol.Frame
}

const (
	defaultHeartbeatSec     = 20
	heartbeatReadMultiplier = 3
	defaultWSWriteTimeout   = 10 * time.Second
)

// Hub manages all active reverse WebSocket agent connections, Ed25519 challenge-response
// authentication, persistent AK bindings/revocations, and connection-bound RPCs.
type Hub struct {
	logger           *log.Logger
	resolveOwner     OwnerTokenResolver
	checkShare       ShareChecker
	requireAgentAuth bool
	heartbeatSec     int
	registryPath     string

	mu       sync.RWMutex
	agents   map[string]*AgentSession // keyed strictly by AgentAK
	bindings map[string]*AgentBinding // persisted public-key / owner / revocation bindings
	pending  map[string]*pendingRPC   // keyed by cryptographically random RequestID
}

// New creates a new reverse WebSocket Hub.
func New(logger *log.Logger) *Hub {
	if logger == nil {
		logger = log.New(os.Stderr, "[gateway-hub] ", log.LstdFlags)
	}
	return &Hub{
		logger:       logger,
		heartbeatSec: defaultHeartbeatSec,
		agents:       make(map[string]*AgentSession),
		bindings:     make(map[string]*AgentBinding),
		pending:      make(map[string]*pendingRPC),
	}
}

// SetHeartbeatSec configures the advertised agent heartbeat interval in seconds.
// Connections whose reads stay silent for 3x this interval are automatically dropped.
func (h *Hub) SetHeartbeatSec(sec int) {
	if sec <= 0 {
		return
	}
	h.mu.Lock()
	h.heartbeatSec = sec
	h.mu.Unlock()
}

// SetRegistryDir enables persistent storage of agent public-key bindings and revocations.
func (h *Hub) SetRegistryDir(dataDir string) error {
	if dataDir == "" {
		return nil
	}
	if err := os.MkdirAll(dataDir, 0700); err != nil {
		return err
	}
	path := filepath.Join(dataDir, "agent_registry.json")
	h.mu.Lock()
	h.registryPath = path
	h.mu.Unlock()
	return h.loadRegistry()
}

// SetRequireAgentAuth requires agents connecting to /agent/ws to present a valid owner_token or hub_key.
func (h *Hub) SetRequireAgentAuth(req bool) {
	h.mu.Lock()
	h.requireAgentAuth = req
	h.mu.Unlock()
}

func (h *Hub) SetOwnerTokenResolver(fn OwnerTokenResolver) {
	h.mu.Lock()
	h.resolveOwner = fn
	h.mu.Unlock()
}

func (h *Hub) SetShareChecker(fn ShareChecker) {
	h.mu.Lock()
	h.checkShare = fn
	h.mu.Unlock()
}

func (h *Hub) loadRegistry() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.registryPath == "" {
		return nil
	}
	b, err := os.ReadFile(h.registryPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var list []AgentBinding
	if err := json.Unmarshal(b, &list); err != nil {
		return err
	}
	for i := range list {
		rec := list[i]
		h.bindings[rec.AgentAK] = &rec
	}
	return nil
}

func (h *Hub) persistRegistryLocked() error {
	if h.registryPath == "" {
		return nil
	}
	list := make([]AgentBinding, 0, len(h.bindings))
	for _, b := range h.bindings {
		list = append(list, *b)
	}
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := h.registryPath + ".tmp." + protocol.RandomHex(4)
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, h.registryPath)
}

// RevokeAgent marks agentAK as revoked, persists the revocation, and closes any live WS connection.
func (h *Hub) RevokeAgent(agentAK string) error {
	agentAK = strings.TrimSpace(agentAK)
	if agentAK == "" {
		return errors.New("agent_ak is required")
	}
	h.mu.Lock()
	b, ok := h.bindings[agentAK]
	if !ok {
		b = &AgentBinding{AgentAK: agentAK, FirstSeen: time.Now().UTC().Format(time.RFC3339)}
		h.bindings[agentAK] = b
	}
	b.Revoked = true
	b.LastSeen = time.Now().UTC().Format(time.RFC3339)
	err := h.persistRegistryLocked()
	live := h.agents[agentAK]
	if live != nil {
		delete(h.agents, agentAK)
	}
	h.mu.Unlock()

	if live != nil && live.conn != nil {
		_ = live.conn.Close()
	}
	h.logger.Printf("agent revoked: ak=%s", protocol.RedactSecret(agentAK))
	return err
}

// AgentOwner returns the owner subject bound to agentAK (live or persisted).
func (h *Hub) AgentOwner(agentAK string) string {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if s, ok := h.agents[agentAK]; ok && s.OwnerSub != "" {
		return s.OwnerSub
	}
	if b, ok := h.bindings[agentAK]; ok {
		return b.OwnerSub
	}
	return ""
}

// HandleAgentWS upgrades and serves an inbound agent WebSocket tunnel at /agent/ws.
// Security handshake:
//  1. Gateway sends FrameAuthChallenge with a fresh 192-bit random nonce & timestamp.
//  2. Agent signs (agent_ak, nonce, ts) with its persistent Ed25519 private key.
//  3. Gateway verifies DeriveAgentAK(public_key) == agent_ak, Ed25519 signature, revocation
//     state, optional RequireAgentAuth, and anti-takeover owner/hub_key binding BEFORE
//     admitting or replacing any existing session.
func (h *Hub) HandleAgentWS(w http.ResponseWriter, r *http.Request) {
	conn, err := protocol.Upgrade(w, r)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetWriteTimeout(defaultWSWriteTimeout)

	// Step 1: Issue fresh one-time challenge nonce immediately upon WS upgrade.
	expectedNonce := protocol.RandomHex(24)
	expectedTS := time.Now().Unix()
	chalFrame, err := protocol.NewFrame(protocol.FrameAuthChallenge, protocol.RandomHex(8), protocol.AuthChallengePayload{
		Nonce:     expectedNonce,
		Timestamp: expectedTS,
	})
	if err != nil {
		return
	}
	if err := conn.WriteJSON(chalFrame); err != nil {
		return
	}

	// Step 2: Read signed Register frame.
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	var regFrame protocol.Frame
	if err := conn.ReadJSON(&regFrame); err != nil {
		h.logger.Printf("agent ws read register failed: %v", err)
		return
	}

	if regFrame.Type != protocol.FrameRegister {
		h.sendRegisterReject(conn, regFrame.RequestID, "first client frame must be register")
		return
	}

	var reg protocol.RegisterPayload
	if err := regFrame.DecodePayload(&reg); err != nil {
		h.sendRegisterReject(conn, regFrame.RequestID, "invalid register payload")
		return
	}
	reg.AgentID = strings.TrimSpace(reg.AgentID)
	reg.AgentAK = strings.TrimSpace(reg.AgentAK)
	if reg.AgentID == "" || len(reg.AgentAK) < 16 {
		h.sendRegisterReject(conn, regFrame.RequestID, "agent_id and agent_ak (>=16 chars) are required")
		return
	}

	// Step 3: Verify Ed25519 challenge-response and cryptographic AK <-> PublicKey binding!
	if reg.ChallengeNonce != expectedNonce || reg.ChallengeTimestamp != expectedTS {
		h.logger.Printf("SECURITY WARNING: rejected agent register with mismatched challenge nonce (ak=%s)", protocol.RedactSecret(reg.AgentAK))
		h.sendRegisterReject(conn, regFrame.RequestID, "challenge nonce or timestamp mismatch")
		return
	}
	if _, err := protocol.VerifyAgentChallenge(reg.PublicKey, reg.AgentAK, expectedNonce, expectedTS, reg.ChallengeSignature); err != nil {
		h.logger.Printf("SECURITY WARNING: rejected agent register with invalid Ed25519 proof (ak=%s): %v", protocol.RedactSecret(reg.AgentAK), err)
		h.sendRegisterReject(conn, regFrame.RequestID, "agent cryptographic authentication failed: "+err.Error())
		return
	}

	var hubKeyHash string
	hubKey := strings.TrimSpace(reg.HubKey)
	if hubKey == "" {
		hubKey = strings.TrimSpace(r.Header.Get("X-Hub-Key"))
	}
	if hubKey != "" {
		if len(hubKey) < 16 {
			h.sendRegisterReject(conn, regFrame.RequestID, "hub_key must be at least 16 characters")
			return
		}
		hubKeyHash = protocol.HashSecret(hubKey)
	}

	var ownerSub string
	ownerToken := strings.TrimSpace(reg.OwnerToken)
	if ownerToken == "" {
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			ownerToken = strings.TrimSpace(auth[7:])
		}
	}

	h.mu.RLock()
	resolver := h.resolveOwner
	reqAuth := h.requireAgentAuth
	h.mu.RUnlock()

	if ownerToken != "" && resolver != nil {
		sub, ok := resolver(ownerToken)
		if !ok {
			h.sendRegisterReject(conn, regFrame.RequestID, "invalid owner token")
			return
		}
		ownerSub = sub
	}

	if reqAuth && ownerSub == "" && hubKeyHash == "" {
		h.sendRegisterReject(conn, regFrame.RequestID, "agent authentication required: provide a valid owner_token or HUB_KEY")
		return
	}

	connID := "conn-" + protocol.RandomHex(12)
	now := time.Now().UTC()
	session := &AgentSession{
		AgentID:        reg.AgentID,
		AgentAK:        reg.AgentAK,
		PublicKey:      reg.PublicKey,
		ConnID:         connID,
		OS:             reg.OS,
		Arch:           reg.Arch,
		Hostname:       reg.Hostname,
		Version:        reg.Version,
		OwnerSub:       ownerSub,
		HubKeyHash:     hubKeyHash,
		Capabilities:   append([]string(nil), reg.Capabilities...),
		ConnectedAt:    now,
		LastHeartbeat:  now,
		RemoteAddr:     r.RemoteAddr,
		conn:           conn,
		tools:          append([]protocol.ToolDef(nil), reg.Tools...),
		skillSummaries: append([]protocol.SkillSummary(nil), reg.SkillSummaries...),
	}

	// Step 4: Verify persisted binding, revocation, and anti-takeover rules atomically under lock.
	h.mu.Lock()
	if b, exists := h.bindings[reg.AgentAK]; exists {
		if b.Revoked {
			h.mu.Unlock()
			h.logger.Printf("SECURITY WARNING: rejected revoked agent reconnect (ak=%s)", protocol.RedactSecret(reg.AgentAK))
			h.sendRegisterReject(conn, regFrame.RequestID, "agent_ak has been revoked")
			return
		}
		if b.PublicKey != "" && b.PublicKey != reg.PublicKey {
			h.mu.Unlock()
			h.sendRegisterReject(conn, regFrame.RequestID, "public key mismatch for registered agent_ak")
			return
		}
		if b.OwnerSub != "" && b.OwnerSub != ownerSub {
			h.mu.Unlock()
			h.logger.Printf("SECURITY WARNING: rejected cross-owner takeover attempt for ak=%s (bound=%s got=%s)",
				protocol.RedactSecret(reg.AgentAK), b.OwnerSub, ownerSub)
			h.sendRegisterReject(conn, regFrame.RequestID, "agent_ak is already bound to a different owner")
			return
		}
	}
	old := h.agents[reg.AgentAK]
	if old != nil {
		if (old.OwnerSub != "" && old.OwnerSub != ownerSub) || (old.HubKeyHash != "" && old.HubKeyHash != hubKeyHash) {
			h.mu.Unlock()
			h.logger.Printf("SECURITY WARNING: rejected live session takeover attempt for ak=%s", protocol.RedactSecret(reg.AgentAK))
			h.sendRegisterReject(conn, regFrame.RequestID, "cannot replace active agent session with different credentials")
			return
		}
	}

	// Update persisted binding & admit session.
	nowStr := now.Format(time.RFC3339)
	if b, exists := h.bindings[reg.AgentAK]; exists {
		if b.PublicKey == "" {
			b.PublicKey = reg.PublicKey
		}
		if b.OwnerSub == "" && ownerSub != "" {
			b.OwnerSub = ownerSub
		}
		b.HubKeyHash = hubKeyHash
		b.LastSeen = nowStr
	} else {
		h.bindings[reg.AgentAK] = &AgentBinding{
			AgentAK:    reg.AgentAK,
			PublicKey:  reg.PublicKey,
			OwnerSub:   ownerSub,
			HubKeyHash: hubKeyHash,
			FirstSeen:  nowStr,
			LastSeen:   nowStr,
		}
	}
	_ = h.persistRegistryLocked()
	h.agents[reg.AgentAK] = session
	h.mu.Unlock()

	if old != nil && old.conn != nil {
		_ = old.conn.Close()
	}

	h.mu.RLock()
	hbSec := h.heartbeatSec
	h.mu.RUnlock()
	if hbSec <= 0 {
		hbSec = defaultHeartbeatSec
	}
	hbInterval := time.Duration(hbSec) * time.Second
	readTimeout := heartbeatReadMultiplier * hbInterval
	writeTimeout := defaultWSWriteTimeout
	if hbInterval < writeTimeout {
		writeTimeout = hbInterval
	}
	conn.SetWriteTimeout(writeTimeout)

	ackFrame, _ := protocol.NewFrame(protocol.FrameRegisterAck, regFrame.RequestID, protocol.RegisterAckPayload{
		Accepted:     true,
		ConnID:       connID,
		OwnerSub:     ownerSub,
		HeartbeatSec: hbSec,
		GatewayVer:   protocol.Version,
	})
	if err := conn.WriteJSON(ackFrame); err != nil {
		h.unregister(session)
		return
	}

	refreshReadDeadline := func() {
		_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
	}
	refreshReadDeadline()
	conn.SetOnPing(func([]byte) {
		refreshReadDeadline()
	})
	conn.SetOnPong(func([]byte) {
		refreshReadDeadline()
	})

	h.logger.Printf("agent registered (ed25519 verified): agent_id=%s ak=%s conn_id=%s owner=%s tools=%d skills=%d hb=%ds read_timeout=%s",
		session.AgentID, protocol.RedactSecret(session.AgentAK), connID, ownerSub, len(reg.Tools), len(reg.SkillSummaries), hbSec, readTimeout)

	defer func() {
		h.unregister(session)
		h.logger.Printf("agent disconnected: agent_id=%s ak=%s conn_id=%s",
			session.AgentID, protocol.RedactSecret(session.AgentAK), connID)
	}()

	for {
		var f protocol.Frame
		if err := conn.ReadJSON(&f); err != nil {
			return
		}
		refreshReadDeadline()
		h.dispatchIncoming(session, f)
	}
}

func (h *Hub) sendRegisterReject(conn *protocol.WSConn, reqID, msg string) {
	ack, _ := protocol.NewFrame(protocol.FrameRegisterAck, reqID, protocol.RegisterAckPayload{
		Accepted: false,
		Error:    msg,
	})
	_ = conn.WriteJSON(ack)
}

func (h *Hub) unregister(session *AgentSession) {
	h.mu.Lock()
	if cur, ok := h.agents[session.AgentAK]; ok && cur.ConnID == session.ConnID {
		delete(h.agents, session.AgentAK)
	}
	for reqID, p := range h.pending {
		if p.connID == session.ConnID {
			delete(h.pending, reqID)
			close(p.ch)
		}
	}
	h.mu.Unlock()
}

func (h *Hub) dispatchIncoming(session *AgentSession, f protocol.Frame) {
	switch f.Type {
	case protocol.FrameHeartbeat:
		var hb protocol.HeartbeatPayload
		_ = f.DecodePayload(&hb)
		session.mu.Lock()
		session.LastHeartbeat = time.Now().UTC()
		session.ActiveJobs = hb.ActiveJobs
		session.mu.Unlock()
		ack, _ := protocol.NewFrame(protocol.FrameHeartbeatAck, f.RequestID, nil)
		if err := session.conn.WriteJSON(ack); err != nil {
			_ = session.conn.Close()
		}

	case protocol.FrameToolsUpdate:
		var upd protocol.ToolsUpdatePayload
		if err := f.DecodePayload(&upd); err == nil {
			session.mu.Lock()
			session.tools = append([]protocol.ToolDef(nil), upd.Tools...)
			if upd.SkillSummaries != nil {
				session.skillSummaries = append([]protocol.SkillSummary(nil), upd.SkillSummaries...)
			}
			session.mu.Unlock()
		}

	case protocol.FrameToolResult, protocol.FrameSkillResult, protocol.FrameJobResult, protocol.FrameError:
		h.deliverResponse(session.ConnID, f)
	}
}

func (h *Hub) deliverResponse(senderConnID string, f protocol.Frame) bool {
	if f.RequestID == "" {
		return false
	}
	h.mu.Lock()
	p, ok := h.pending[f.RequestID]
	if !ok {
		h.mu.Unlock()
		return false
	}
	if p.connID != senderConnID {
		h.mu.Unlock()
		h.logger.Printf("SECURITY WARNING: rejected spoofed response for request_id=%s from conn=%s (expected conn=%s)",
			f.RequestID, senderConnID, p.connID)
		return false
	}
	delete(h.pending, f.RequestID)
	h.mu.Unlock()

	p.ch <- f
	close(p.ch)
	return true
}

func (h *Hub) GetAgent(agentAK string) (*AgentSession, bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	s, ok := h.agents[agentAK]
	return s, ok
}

func (h *Hub) AllAgents() []*AgentSession {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]*AgentSession, 0, len(h.agents))
	for _, s := range h.agents {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].AgentID == out[j].AgentID {
			return out[i].AgentAK < out[j].AgentAK
		}
		return out[i].AgentID < out[j].AgentID
	})
	return out
}

// AgentAccess describes a caller's visibility and optional group restriction on an agent.
type AgentAccess struct {
	Session      *AgentSession
	FullAccess   bool
	SharedGroups map[string]bool
}

func (a AgentAccess) CanAccessGroup(group string) bool {
	if a.FullAccess {
		return true
	}
	if group == "" {
		return false
	}
	return a.SharedGroups[group]
}

func (h *Hub) VisibleAgents(caller CallerContext, filterAKs []string) []AgentAccess {
	h.mu.RLock()
	checker := h.checkShare
	sessions := make([]*AgentSession, 0, len(h.agents))
	for _, s := range h.agents {
		sessions = append(sessions, s)
	}
	h.mu.RUnlock()

	var akSet map[string]bool
	if len(filterAKs) > 0 {
		akSet = make(map[string]bool, len(filterAKs))
		for _, ak := range filterAKs {
			if ak = strings.TrimSpace(ak); ak != "" {
				akSet[ak] = true
			}
		}
	}

	out := make([]AgentAccess, 0, len(sessions))
	for _, s := range sessions {
		if akSet != nil && !akSet[s.AgentAK] {
			continue
		}
		if access, ok := h.evaluateAccess(caller, s, checker); ok {
			out = append(out, access)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Session.AgentID == out[j].Session.AgentID {
			return out[i].Session.AgentAK < out[j].Session.AgentAK
		}
		return out[i].Session.AgentID < out[j].Session.AgentID
	})
	return out
}

func (h *Hub) AccessForAgent(caller CallerContext, agentAK string) (AgentAccess, bool) {
	h.mu.RLock()
	s, ok := h.agents[agentAK]
	checker := h.checkShare
	h.mu.RUnlock()
	if !ok {
		return AgentAccess{}, false
	}
	return h.evaluateAccess(caller, s, checker)
}

func (h *Hub) evaluateAccess(caller CallerContext, s *AgentSession, checker ShareChecker) (AgentAccess, bool) {
	if caller.IsAdmin {
		return AgentAccess{Session: s, FullAccess: true}, true
	}
	if s.HubKeyHash != "" {
		if caller.HubKeyHash != "" && caller.HubKeyHash == s.HubKeyHash {
			return AgentAccess{Session: s, FullAccess: true}, true
		}
		return AgentAccess{}, false
	}
	if caller.HubKeyHash != "" {
		return AgentAccess{}, false
	}
	if s.OwnerSub != "" {
		if caller.Subject != "" && caller.Subject == s.OwnerSub {
			return AgentAccess{Session: s, FullAccess: true}, true
		}
		if caller.Subject != "" && checker != nil {
			groups := checker(caller.Subject, s.AgentAK)
			if len(groups) > 0 {
				m := make(map[string]bool, len(groups))
				for _, g := range groups {
					m[g] = true
				}
				return AgentAccess{Session: s, FullAccess: false, SharedGroups: m}, true
			}
		}
		return AgentAccess{}, false
	}
	return AgentAccess{Session: s, FullAccess: true}, true
}

func (h *Hub) roundTrip(ctx context.Context, session *AgentSession, frameType string, payload any, trace protocol.TraceContext) (protocol.Frame, error) {
	reqID := protocol.RandomHex(16)
	frame, err := protocol.NewFrame(frameType, reqID, payload)
	if err != nil {
		return protocol.Frame{}, err
	}
	frame.TraceParent = trace.String()
	frame.TraceState = trace.TraceState

	ch := make(chan protocol.Frame, 1)
	h.mu.Lock()
	h.pending[reqID] = &pendingRPC{connID: session.ConnID, ch: ch}
	h.mu.Unlock()

	cleanup := func() {
		h.mu.Lock()
		delete(h.pending, reqID)
		h.mu.Unlock()
	}

	if err := session.conn.WriteJSON(frame); err != nil {
		cleanup()
		return protocol.Frame{}, fmt.Errorf("send frame to agent: %w", err)
	}

	select {
	case resp, ok := <-ch:
		if !ok {
			return protocol.Frame{}, errors.New("agent disconnected while awaiting response")
		}
		return resp, nil
	case <-ctx.Done():
		cleanup()
		cancelFrame, _ := protocol.NewFrame(protocol.FrameCancel, protocol.RandomHex(8), protocol.CancelPayload{
			TargetRequestID: reqID,
			Reason:          ctx.Err().Error(),
		})
		_ = session.conn.WriteJSON(cancelFrame)
		return protocol.Frame{}, ctx.Err()
	}
}

func (h *Hub) CallTool(ctx context.Context, session *AgentSession, call protocol.ToolCallPayload, trace protocol.TraceContext) (protocol.ToolResultPayload, error) {
	respFrame, err := h.roundTrip(ctx, session, protocol.FrameToolCall, call, trace)
	if err != nil {
		return protocol.ToolResultPayload{}, err
	}
	if respFrame.Type == protocol.FrameError {
		var ep protocol.ErrorPayload
		_ = respFrame.DecodePayload(&ep)
		return protocol.ToolResultPayload{}, fmt.Errorf("agent error (%s): %s", ep.Code, ep.Message)
	}
	var res protocol.ToolResultPayload
	if err := respFrame.DecodePayload(&res); err != nil {
		return protocol.ToolResultPayload{}, fmt.Errorf("decode tool_result: %w", err)
	}
	return res, nil
}

func (h *Hub) ReadSkill(ctx context.Context, session *AgentSession, relPath string, isDir bool, trace protocol.TraceContext) (protocol.SkillResultPayload, error) {
	respFrame, err := h.roundTrip(ctx, session, protocol.FrameSkillRead, protocol.SkillReadPayload{
		Path:        relPath,
		IsDirectory: isDir,
	}, trace)
	if err != nil {
		return protocol.SkillResultPayload{}, err
	}
	var res protocol.SkillResultPayload
	if err := respFrame.DecodePayload(&res); err != nil {
		return protocol.SkillResultPayload{}, err
	}
	return res, nil
}

func (h *Hub) ListJobs(ctx context.Context, session *AgentSession) ([]protocol.JobSummary, error) {
	respFrame, err := h.roundTrip(ctx, session, protocol.FrameJobList, nil, protocol.NewTraceContext())
	if err != nil {
		return nil, err
	}
	var res protocol.JobResultPayload
	if err := respFrame.DecodePayload(&res); err != nil {
		return nil, err
	}
	if res.Error != "" {
		return nil, errors.New(res.Error)
	}
	return res.Jobs, nil
}

func (h *Hub) CancelJob(ctx context.Context, session *AgentSession, jobID string) (bool, error) {
	respFrame, err := h.roundTrip(ctx, session, protocol.FrameJobCancel, protocol.JobCancelPayload{JobID: jobID}, protocol.NewTraceContext())
	if err != nil {
		return false, err
	}
	var res protocol.JobResultPayload
	if err := respFrame.DecodePayload(&res); err != nil {
		return false, err
	}
	if res.Error != "" {
		return false, errors.New(res.Error)
	}
	return res.Cancelled, nil
}
