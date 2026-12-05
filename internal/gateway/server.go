package gateway

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jonyhy96/mcp-tunnel/internal/gateway/audit"
	"github.com/jonyhy96/mcp-tunnel/internal/gateway/hub"
	"github.com/jonyhy96/mcp-tunnel/pkg/policy"
	"github.com/jonyhy96/mcp-tunnel/pkg/protocol"
)

const DefaultProtocolVersion = "2025-11-25"

// Version returns the active Gateway build version (overridable via -ldflags).
func Version() string { return protocol.Version }

// SupportedProtocolVersions lists all supported MCP Streamable HTTP revisions.
var SupportedProtocolVersions = map[string]bool{
	"2025-03-26": true,
	"2025-06-18": true,
	"2025-11-25": true,
	"2026-07-28": true,
}

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// JSONRPCError models a JSON-RPC 2.0 error object.
type JSONRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *JSONRPCError   `json:"error,omitempty"`
}

// AuthFunc authenticates an incoming HTTP request and returns hub.CallerContext.
type AuthFunc func(r *http.Request) (hub.CallerContext, error)

// DelegationMinter creates short-lived end-to-end delegation JWTs for sub-MCP HTTP servers.
type DelegationMinter func(caller hub.CallerContext, agentAK, group string) (string, error)

// MethodExtension handles additional MCP methods (Skills SEP-2640, Tasks, server/discover).
type MethodExtension func(ctx context.Context, reqCtx MCPRequestContext, method string, params json.RawMessage) (any, *JSONRPCError, bool)

// TaskRunner wraps tool execution with synchronous budget + background task offloading.
type TaskRunner func(ctx context.Context, reqCtx MCPRequestContext, toolName string, exec func(execCtx context.Context) (protocol.ToolResultPayload, error)) (any, error)

// AuditRecorder records tool/skill invocations with W3C Trace context.
type AuditRecorder func(entry audit.Entry)

// MCPRequestContext holds per-request routing and auth state.
type MCPRequestContext struct {
	Caller          hub.CallerContext
	DirectAK        string
	FilterAKs       []string
	FilterToolsets  []string
	Grouped         bool
	ProtocolVersion string
	SessionID       string
	Trace           protocol.TraceContext
	RequestTask     bool
}

// Config configures the MCP Gateway Server.
type Config struct {
	APIToken             string
	AdminToken           string
	AllowUnauthenticated bool
	PublicBaseURL        string
	PolicyEngine         *policy.Engine
	Logger               *log.Logger
	DefaultGrouped       bool
}

// Server is the MCP Tunnel Gateway HTTP server.
type Server struct {
	cfg    Config
	hub    *hub.Hub
	policy *policy.Engine
	logger *log.Logger
	mux    *http.ServeMux

	mu               sync.RWMutex
	authFn           AuthFunc
	delegationMinter DelegationMinter
	extensions       []MethodExtension
	taskRunner       TaskRunner
	auditRecorder    AuditRecorder
	sessions         map[string]time.Time
	extraCaps        map[string]any
	wwwAuthHeader    string
	mrtrConfirmStore map[string]mrtrPendingConfirm
}

type mrtrPendingConfirm struct {
	CallerSub string
	AgentAK   string
	Tool      string
	Group     string
	Rule      string
	ExpiresAt time.Time
}

// NewServer constructs a configured MCP Gateway Server.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Logger == nil {
		cfg.Logger = log.New(os.Stderr, "[gateway] ", log.LstdFlags)
	}
	eng := cfg.PolicyEngine
	if eng == nil {
		var err error
		eng, err = policy.NewEngine(nil)
		if err != nil {
			return nil, err
		}
	}
	s := &Server{
		cfg:              cfg,
		hub:              hub.New(cfg.Logger),
		policy:           eng,
		logger:           cfg.Logger,
		mux:              http.NewServeMux(),
		sessions:         make(map[string]time.Time),
		extraCaps:        make(map[string]any),
		mrtrConfirmStore: make(map[string]mrtrPendingConfirm),
	}
	s.registerBaseRoutes()
	return s, nil
}

func (s *Server) Config() Config        { return s.cfg }
func (s *Server) Hub() *hub.Hub         { return s.hub }
func (s *Server) Policy() *policy.Engine { return s.policy }
func (s *Server) Mux() *http.ServeMux   { return s.mux }

func (s *Server) SetAuthFunc(fn AuthFunc) {
	s.mu.Lock()
	s.authFn = fn
	s.mu.Unlock()
}

func (s *Server) SetWWWAuthenticate(val string) {
	s.mu.Lock()
	s.wwwAuthHeader = val
	s.mu.Unlock()
}

func (s *Server) SetDelegationMinter(fn DelegationMinter) {
	s.mu.Lock()
	s.delegationMinter = fn
	s.mu.Unlock()
}

func (s *Server) AddMethodExtension(ext MethodExtension) {
	s.mu.Lock()
	s.extensions = append(s.extensions, ext)
	s.mu.Unlock()
}

func (s *Server) SetTaskRunner(fn TaskRunner) {
	s.mu.Lock()
	s.taskRunner = fn
	s.mu.Unlock()
}

func (s *Server) SetAuditRecorder(fn AuditRecorder) {
	s.mu.Lock()
	s.auditRecorder = fn
	s.mu.Unlock()
}

func (s *Server) SetExperimentalCapability(key string, val any) {
	s.mu.Lock()
	s.extraCaps[key] = val
	s.mu.Unlock()
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerBaseRoutes() {
	s.mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":  "ok",
			"version": Version(),
			"agents":  len(s.hub.AllAgents()),
		})
	})
	s.mux.HandleFunc("/agent/ws", s.hub.HandleAgentWS)
	s.mux.HandleFunc("/mcp", s.handleMCP)
	s.mux.HandleFunc("/mcp/", s.handleMCP)
}

// ExtractBearer extracts the token from an Authorization: Bearer <tok> header.
func ExtractBearer(r *http.Request) string {
	auth := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

func (s *Server) authenticate(r *http.Request) (hub.CallerContext, error) {
	var hubKeyHash string
	hubKey := strings.TrimSpace(r.Header.Get("X-Hub-Key"))
	if hubKey != "" {
		if len(hubKey) < 16 {
			return hub.CallerContext{}, errors.New("hub_key must be at least 16 characters")
		}
		hubKeyHash = protocol.HashSecret(hubKey)
	}

	s.mu.RLock()
	customAuth := s.authFn
	s.mu.RUnlock()
	if customAuth != nil {
		caller, err := customAuth(r)
		if err != nil {
			return hub.CallerContext{}, err
		}
		if caller.HubKeyHash == "" {
			caller.HubKeyHash = hubKeyHash
		}
		return caller, nil
	}

	bearer := ExtractBearer(r)
	if s.cfg.AdminToken != "" && bearer != "" && subtle.ConstantTimeCompare([]byte(bearer), []byte(s.cfg.AdminToken)) == 1 {
		return hub.CallerContext{Subject: "admin", IsAdmin: true, HubKeyHash: hubKeyHash, AuthMethod: "admin_token"}, nil
	}
	if s.cfg.APIToken != "" {
		if bearer != "" && subtle.ConstantTimeCompare([]byte(bearer), []byte(s.cfg.APIToken)) == 1 {
			return hub.CallerContext{Subject: "api-user", HubKeyHash: hubKeyHash, AuthMethod: "api_token"}, nil
		}
		if hubKeyHash != "" {
			return hub.CallerContext{Subject: "hub-user", HubKeyHash: hubKeyHash, AuthMethod: "hub_key"}, nil
		}
		return hub.CallerContext{}, errors.New("missing or invalid bearer token")
	}

	if hubKeyHash != "" {
		return hub.CallerContext{Subject: "hub-user", HubKeyHash: hubKeyHash, AuthMethod: "hub_key"}, nil
	}
	if s.cfg.AllowUnauthenticated || s.cfg.APIToken == "" {
		return hub.CallerContext{Subject: "anonymous", AuthMethod: "anonymous"}, nil
	}
	return hub.CallerContext{}, errors.New("unauthorized")
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	trace, ok := protocol.ParseTraceParent(r.Header.Get("traceparent"))
	if !ok {
		trace = protocol.NewTraceContext()
	}
	trace.TraceState = r.Header.Get("tracestate")
	w.Header().Set("traceparent", trace.String())
	if trace.TraceState != "" {
		w.Header().Set("tracestate", trace.TraceState)
	}

	protoVer := strings.TrimSpace(r.Header.Get("MCP-Protocol-Version"))
	if protoVer != "" && !SupportedProtocolVersions[protoVer] {
		http.Error(w, fmt.Sprintf("unsupported MCP-Protocol-Version %q", protoVer), http.StatusBadRequest)
		return
	}
	if protoVer == "" {
		protoVer = DefaultProtocolVersion
	}
	w.Header().Set("MCP-Protocol-Version", protoVer)

	caller, err := s.authenticate(r)
	if err != nil {
		s.mu.RLock()
		wwwAuth := s.wwwAuthHeader
		s.mu.RUnlock()
		if wwwAuth != "" {
			w.Header().Set("WWW-Authenticate", wwwAuth)
		} else {
			w.Header().Set("WWW-Authenticate", `Bearer realm="mcp-tunnel"`)
		}
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	directAK := ""
	subPath := strings.Trim(strings.TrimPrefix(r.URL.Path, "/mcp"), "/")
	if subPath != "" && subPath != "v3" {
		if strings.Contains(subPath, "/") {
			http.NotFound(w, r)
			return
		}
		directAK = subPath
	}

	switch r.Method {
	case http.MethodDelete:
		if sid := r.Header.Get("Mcp-Session-Id"); sid != "" {
			s.mu.Lock()
			delete(s.sessions, sid)
			s.mu.Unlock()
		}
		w.WriteHeader(http.StatusNoContent)
		return
	case http.MethodGet:
		if strings.Contains(r.Header.Get("Accept"), "text/event-stream") {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("Connection", "keep-alive")
			flusher, _ := w.(http.Flusher)
			_, _ = io.WriteString(w, ": mcp-tunnel sse ready\n\n")
			if flusher != nil {
				flusher.Flush()
			}
			return
		}
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	case http.MethodPost:
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, 8*1024*1024))
	if err != nil {
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}
	var req jsonRPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSONRPC(w, r, jsonRPCResponse{JSONRPC: "2.0", Error: &JSONRPCError{Code: -32700, Message: "parse error"}})
		return
	}

	if hdrMethod := strings.TrimSpace(r.Header.Get("Mcp-Method")); hdrMethod != "" && hdrMethod != req.Method {
		http.Error(w, "Mcp-Method header does not match JSON-RPC method", http.StatusBadRequest)
		return
	}

	if r.Header.Get("traceparent") == "" && len(req.Params) > 0 {
		var metaWrap struct {
			Meta map[string]any `json:"_meta"`
		}
		if json.Unmarshal(req.Params, &metaWrap) == nil && metaWrap.Meta != nil {
			if tp, ok := metaWrap.Meta["traceparent"].(string); ok {
				if parsed, valid := protocol.ParseTraceParent(tp); valid {
					trace = parsed
					if ts, ok := metaWrap.Meta["tracestate"].(string); ok {
						trace.TraceState = ts
					}
					w.Header().Set("traceparent", trace.String())
				}
			}
		}
	}

	if len(req.ID) == 0 || string(req.ID) == "null" {
		if req.Method == "notifications/initialized" || strings.HasPrefix(req.Method, "notifications/") {
			w.WriteHeader(http.StatusAccepted)
			return
		}
	}

	q := r.URL.Query()
	var filterAKs []string
	if raw := strings.TrimSpace(q.Get("agents")); raw != "" {
		for _, part := range strings.Split(raw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				filterAKs = append(filterAKs, p)
			}
		}
	}
	var filterToolsets []string
	if raw := strings.TrimSpace(q.Get("toolsets")); raw != "" {
		for _, part := range strings.Split(raw, ",") {
			if p := strings.TrimSpace(part); p != "" {
				filterToolsets = append(filterToolsets, p)
			}
		}
	}
	grouped := s.cfg.DefaultGrouped
	if raw := strings.TrimSpace(q.Get("grouped")); raw != "" {
		grouped = raw != "false" && raw != "0"
	}

	sid := r.Header.Get("Mcp-Session-Id")
	if req.Method == "initialize" && sid == "" {
		sid = "sess-" + protocol.RandomHex(12)
		now := time.Now().UTC()
		s.mu.Lock()
		for k, ts := range s.sessions {
			if now.Sub(ts) > 24*time.Hour {
				delete(s.sessions, k)
			}
		}
		s.sessions[sid] = now
		s.mu.Unlock()
	}
	if sid != "" {
		w.Header().Set("Mcp-Session-Id", sid)
	}
	w.Header().Set("Mcp-Method", req.Method)

	reqCtx := MCPRequestContext{
		Caller:          caller,
		DirectAK:        directAK,
		FilterAKs:       filterAKs,
		FilterToolsets:  filterToolsets,
		Grouped:         grouped,
		ProtocolVersion: protoVer,
		SessionID:       sid,
		Trace:           trace,
	}

	res, rpcErr := s.dispatchMCPMethod(r.Context(), reqCtx, req.Method, req.Params, w)
	writeJSONRPC(w, r, jsonRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: res, Error: rpcErr})
}

func writeJSONRPC(w http.ResponseWriter, r *http.Request, resp jsonRPCResponse) {
	b, _ := json.Marshal(resp)
	accept := r.Header.Get("Accept")
	if strings.Contains(accept, "text/event-stream") && !strings.Contains(accept, "application/json") {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", b)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

func (s *Server) dispatchMCPMethod(ctx context.Context, reqCtx MCPRequestContext, method string, params json.RawMessage, w http.ResponseWriter) (any, *JSONRPCError) {
	s.mu.RLock()
	exts := append([]MethodExtension(nil), s.extensions...)
	s.mu.RUnlock()
	for _, ext := range exts {
		if res, rpcErr, handled := ext(ctx, reqCtx, method, params); handled {
			return res, rpcErr
		}
	}

	switch method {
	case "initialize":
		return s.handleInitialize(reqCtx, params), nil
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return s.HandleToolsList(reqCtx), nil
	case "tools/call":
		return s.handleToolsCall(ctx, reqCtx, params, w)
	default:
		return nil, &JSONRPCError{Code: -32601, Message: fmt.Sprintf("method %q not found", method)}
	}
}

// ServerCapabilities returns the advertised MCP capabilities map.
func (s *Server) ServerCapabilities() map[string]any {
	caps := map[string]any{
		"tools": map[string]any{"listChanged": true},
	}
	s.mu.RLock()
	if len(s.extraCaps) > 0 {
		exp := make(map[string]any, len(s.extraCaps))
		for k, v := range s.extraCaps {
			if k == "resources" || k == "tasks" {
				caps[k] = v
			} else {
				exp[k] = v
			}
		}
		if len(exp) > 0 {
			caps["experimental"] = exp
		}
	}
	s.mu.RUnlock()
	return caps
}

func (s *Server) handleInitialize(reqCtx MCPRequestContext, params json.RawMessage) map[string]any {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	_ = json.Unmarshal(params, &p)
	ver := reqCtx.ProtocolVersion
	if p.ProtocolVersion != "" && SupportedProtocolVersions[p.ProtocolVersion] {
		ver = p.ProtocolVersion
	}
	return map[string]any{
		"protocolVersion": ver,
		"capabilities":    s.ServerCapabilities(),
		"serverInfo":      map[string]any{"name": "mcp-tunnel-gateway", "version": Version()},
	}
}

// HandleToolsList builds the tool catalog with sub-MCP Tool Grouping + describe_tools.
func (s *Server) HandleToolsList(reqCtx MCPRequestContext) map[string]any {
	accesses := s.ResolveAccessList(reqCtx)
	toolsetFilter := makeToolsetSet(reqCtx.FilterToolsets)

	tools := make([]map[string]any, 0, 32)
	seen := make(map[string]bool)

	if reqCtx.DirectAK == "" && allowToolset(toolsetFilter, "core") {
		tools = append(tools, map[string]any{
			"name":        "list_agents",
			"description": "List online host agents accessible to the caller, including agent_ak, agent_id, OS/arch, capabilities, tool groups, and skills.",
			"inputSchema": map[string]any{"type": "object", "properties": map[string]any{}},
			"annotations": map[string]any{"readOnlyHint": true},
		})
		seen["list_agents"] = true
	}

	groupedTools := make(map[string][]protocol.ToolDef)

	for _, acc := range accesses {
		sess := acc.Session
		for _, td := range sess.SnapshotTools() {
			if !acc.CanAccessGroup(td.Group) {
				continue
			}
			if err := s.policy.CheckToolAllowed(sess.AgentID, td.Name, td.Group); err != nil {
				continue
			}
			tsName := td.Group
			if tsName == "" {
				tsName = "core"
			}
			if !allowToolset(toolsetFilter, tsName) {
				continue
			}
			if td.Group != "" && reqCtx.Grouped {
				groupedTools[td.Group] = append(groupedTools[td.Group], td)
				continue
			}
			exposedName := td.Name
			if td.Group != "" {
				exposedName = td.Group + "__" + td.Name
			}
			if seen[exposedName] {
				continue
			}
			seen[exposedName] = true
			tools = append(tools, formatExposedTool(exposedName, td, reqCtx.DirectAK == ""))
		}
	}

	if reqCtx.Grouped && len(groupedTools) > 0 {
		groupNames := make([]string, 0, len(groupedTools))
		for g := range groupedTools {
			groupNames = append(groupNames, g)
		}
		sort.Strings(groupNames)

		for _, g := range groupNames {
			members := dedupeToolDefs(groupedTools[g])
			memberSummaries := make([]string, 0, len(members))
			for _, m := range members {
				desc := firstLine(m.Description, 60)
				if desc != "" {
					memberSummaries = append(memberSummaries, m.Name+" ("+desc+")")
				} else {
					memberSummaries = append(memberSummaries, m.Name)
				}
			}
			props := map[string]any{
				"tool":      map[string]any{"type": "string", "description": "Member tool name inside group " + g},
				"arguments": map[string]any{"type": "object", "description": "Arguments JSON object for the member tool"},
			}
			reqFields := []string{"tool"}
			if reqCtx.DirectAK == "" {
				props["agent_ak"] = map[string]any{"type": "string", "description": "Target host agent_ak (from list_agents)"}
				reqFields = append(reqFields, "agent_ak")
			}
			tools = append(tools, map[string]any{
				"name":        "mcp_" + g,
				"description": fmt.Sprintf("Grouped sub-MCP dispatcher for %q (%d tools: %s). Call describe_tools(group=%q) for full parameter schemas.", g, len(members), strings.Join(memberSummaries, ", "), g),
				"inputSchema": map[string]any{"type": "object", "properties": props, "required": reqFields},
			})
		}

		if !seen["describe_tools"] {
			props := map[string]any{
				"tool":  map[string]any{"type": "string", "description": "Exact or partial tool name"},
				"group": map[string]any{"type": "string", "description": "Sub-MCP group name (without mcp_ prefix)"},
				"query": map[string]any{"type": "string", "description": "Keyword search across tool names and descriptions"},
			}
			if reqCtx.DirectAK == "" {
				props["agent_ak"] = map[string]any{"type": "string", "description": "Optional agent_ak filter"}
			}
			tools = append(tools, map[string]any{
				"name":        "describe_tools",
				"description": "Retrieve full JSON input schemas and annotations for grouped or core tools by tool name, group, or keyword query.",
				"inputSchema": map[string]any{"type": "object", "properties": props},
				"annotations": map[string]any{"readOnlyHint": true},
			})
		}
	}

	return map[string]any{"tools": tools}
}

func formatExposedTool(name string, td protocol.ToolDef, injectAgentAK bool) map[string]any {
	schema := cloneMap(td.InputSchema)
	if schema == nil {
		schema = map[string]any{"type": "object", "properties": map[string]any{}}
	}
	if injectAgentAK {
		props, ok := schema["properties"].(map[string]any)
		if !ok || props == nil {
			props = map[string]any{}
			schema["properties"] = props
		}
		if _, exists := props["agent_ak"]; !exists {
			props["agent_ak"] = map[string]any{"type": "string", "description": "Target host agent_ak (discover via list_agents)."}
		}
	}
	item := map[string]any{"name": name, "description": td.Description, "inputSchema": schema}
	if td.Annotations != nil {
		item["annotations"] = td.Annotations
	}
	return item
}

func (s *Server) handleToolsCall(ctx context.Context, reqCtx MCPRequestContext, params json.RawMessage, w http.ResponseWriter) (any, *JSONRPCError) {
	started := time.Now()
	var p struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
		Task      map[string]any `json:"task,omitempty"`
		Meta      map[string]any `json:"_meta,omitempty"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, &JSONRPCError{Code: -32602, Message: "invalid tools/call params"}
	}
	if p.Arguments == nil {
		p.Arguments = map[string]any{}
	}
	if w != nil && p.Name != "" {
		w.Header().Set("Mcp-Name", p.Name)
	}
	if p.Task != nil {
		reqCtx.RequestTask = true
	}

	if p.Name == "list_agents" {
		if reqCtx.DirectAK != "" {
			return nil, &JSONRPCError{Code: -32602, Message: "list_agents is only available on aggregated hub endpoints"}
		}
		accesses := s.ResolveAccessList(reqCtx)
		list := make([]map[string]any, 0, len(accesses))
		for _, acc := range accesses {
			sess := acc.Session
			groups := sess.Groups()
			if !acc.FullAccess {
				filtered := make([]string, 0, len(groups))
				for _, g := range groups {
					if acc.SharedGroups[g] {
						filtered = append(filtered, g)
					}
				}
				groups = filtered
			}
			list = append(list, map[string]any{
				"agent_id":     sess.AgentID,
				"agent_ak":     sess.AgentAK,
				"os":           sess.OS,
				"arch":         sess.Arch,
				"hostname":     sess.Hostname,
				"capabilities": sess.Capabilities,
				"groups":       groups,
				"skills_count": len(sess.SnapshotSkills()),
				"access":       map[bool]string{true: "full", false: "shared_groups"}[acc.FullAccess],
			})
		}
		b, _ := json.MarshalIndent(map[string]any{"agents": list}, "", "  ")
		s.RecordAudit(audit.Entry{
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
			TraceID:     reqCtx.Trace.TraceID,
			TraceParent: reqCtx.Trace.String(),
			CallerSub:   reqCtx.Caller.Subject,
			AuthMethod:  reqCtx.Caller.AuthMethod,
			Method:      "tools/call",
			Tool:        "list_agents",
			Status:      "ok",
			DurationMs:  time.Since(started).Milliseconds(),
		})
		return map[string]any{
			"content":           []protocol.ContentBlock{{Type: "text", Text: string(b)}},
			"structuredContent": map[string]any{"agents": list},
		}, nil
	}

	if p.Name == "describe_tools" {
		res := s.handleDescribeTools(reqCtx, p.Arguments)
		b, _ := json.MarshalIndent(res, "", "  ")
		return map[string]any{
			"content":           []protocol.ContentBlock{{Type: "text", Text: string(b)}},
			"structuredContent": res,
		}, nil
	}

	targetAK := reqCtx.DirectAK
	if targetAK == "" {
		if akArg, ok := p.Arguments["agent_ak"].(string); ok && strings.TrimSpace(akArg) != "" {
			targetAK = strings.TrimSpace(akArg)
		} else {
			accesses := s.ResolveAccessList(reqCtx)
			if len(accesses) == 1 {
				targetAK = accesses[0].Session.AgentAK
			} else {
				return nil, &JSONRPCError{Code: -32602, Message: "agent_ak argument is required when multiple agents are online"}
			}
		}
	}

	if len(reqCtx.FilterAKs) > 0 && !containsStr(reqCtx.FilterAKs, targetAK) {
		return nil, &JSONRPCError{Code: -32003, Message: "target agent_ak is outside the ?agents= query scope"}
	}
	access, ok := s.hub.AccessForAgent(reqCtx.Caller, targetAK)
	if !ok {
		return nil, &JSONRPCError{Code: -32003, Message: "target agent not found or not accessible"}
	}
	sess := access.Session

	actualTool := p.Name
	actualGroup := ""
	actualArgs := cloneMap(p.Arguments)
	delete(actualArgs, "agent_ak")

	if strings.HasPrefix(p.Name, "mcp_") && p.Name != "mcp_exec" {
		actualGroup = strings.TrimPrefix(p.Name, "mcp_")
		innerTool, _ := actualArgs["tool"].(string)
		if strings.TrimSpace(innerTool) == "" {
			return nil, &JSONRPCError{Code: -32602, Message: fmt.Sprintf("grouped tool %q requires 'tool' string argument", p.Name)}
		}
		actualTool = strings.TrimSpace(innerTool)
		if innerArgs, ok := actualArgs["arguments"].(map[string]any); ok {
			actualArgs = cloneMap(innerArgs)
		} else {
			actualArgs = map[string]any{}
		}
	} else if idx := strings.Index(p.Name, "__"); idx > 0 {
		candGroup := p.Name[:idx]
		candTool := p.Name[idx+2:]
		if _, found := sess.FindTool(candTool, candGroup); found {
			actualGroup = candGroup
			actualTool = candTool
		}
	}

	tsName := actualGroup
	if tsName == "" {
		tsName = "core"
	}
	if !allowToolset(makeToolsetSet(reqCtx.FilterToolsets), tsName) {
		return nil, &JSONRPCError{Code: -32003, Message: fmt.Sprintf("toolset %q is not enabled for this endpoint", tsName)}
	}
	if !access.CanAccessGroup(actualGroup) {
		return nil, &JSONRPCError{Code: -32003, Message: fmt.Sprintf("caller does not have permission to invoke toolset %q on this agent", tsName)}
	}

	if err := s.policy.CheckToolCall(sess.AgentID, actualTool, actualGroup, actualArgs); err != nil {
		s.RecordAudit(audit.Entry{
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
			TraceID:     reqCtx.Trace.TraceID,
			TraceParent: reqCtx.Trace.String(),
			CallerSub:   reqCtx.Caller.Subject,
			AuthMethod:  reqCtx.Caller.AuthMethod,
			Method:      "tools/call",
			Tool:        actualTool,
			Group:       actualGroup,
			AgentID:     sess.AgentID,
			AgentAK:     protocol.RedactSecret(sess.AgentAK),
			Status:      "denied",
			DurationMs:  time.Since(started).Milliseconds(),
			Error:       err.Error(),
		})
		return nil, &JSONRPCError{Code: -32003, Message: err.Error()}
	}

	var annotations *protocol.ToolAnnotations
	if td, found := sess.FindTool(actualTool, actualGroup); found {
		annotations = td.Annotations
	}
	confirmed := false
	confirmToken, _ := p.Arguments["_mrtr_confirm_token"].(string)
	if confirmToken == "" && p.Meta != nil {
		confirmToken, _ = p.Meta["mrtr_confirm_token"].(string)
	}
	delete(actualArgs, "_mrtr_confirm_token")

	if mrtr := s.policy.MatchMRTR(sess.AgentID, actualTool, actualGroup, annotations, actualArgs); mrtr != nil {
		if !s.consumeMRTRToken(confirmToken, reqCtx.Caller.Subject, sess.AgentAK, actualTool, actualGroup) {
			tok := s.issueMRTRToken(reqCtx.Caller.Subject, sess.AgentAK, actualTool, actualGroup, mrtr.RuleName)
			s.RecordAudit(audit.Entry{
				Timestamp:   time.Now().UTC().Format(time.RFC3339),
				TraceID:     reqCtx.Trace.TraceID,
				TraceParent: reqCtx.Trace.String(),
				CallerSub:   reqCtx.Caller.Subject,
				AuthMethod:  reqCtx.Caller.AuthMethod,
				Method:      "tools/call",
				Tool:        actualTool,
				Group:       actualGroup,
				AgentID:     sess.AgentID,
				AgentAK:     protocol.RedactSecret(sess.AgentAK),
				Status:      "mrtr_required",
				DurationMs:  time.Since(started).Milliseconds(),
			})
			return map[string]any{
				"isError": false,
				"status":  "input_required",
				"inputRequired": protocol.InputRequiredPayload{
					Message: mrtr.Message,
					Token:   tok,
					Rule:    mrtr.RuleName,
					Source:  "gateway",
					RequestedSchema: map[string]any{
						"type": "object",
						"properties": map[string]any{
							"confirm":             map[string]any{"type": "boolean", "description": "Confirm executing this action"},
							"_mrtr_confirm_token": map[string]any{"type": "string", "const": tok},
						},
						"required": []string{"confirm", "_mrtr_confirm_token"},
					},
				},
				"content": []protocol.ContentBlock{{
					Type: "text",
					Text: fmt.Sprintf("Confirmation required (%s): %s. Re-invoke with _mrtr_confirm_token=%q to proceed.", mrtr.RuleName, mrtr.Message, tok),
				}},
			}, nil
		}
		confirmed = true
	}

	var delegationToken string
	if actualGroup != "" {
		s.mu.RLock()
		minter := s.delegationMinter
		s.mu.RUnlock()
		if minter != nil {
			if tok, err := minter(reqCtx.Caller, sess.AgentAK, actualGroup); err == nil {
				delegationToken = tok
			}
		}
	}

	effPol := s.policy.EffectivePolicy(sess.AgentID)
	callPayload := protocol.ToolCallPayload{
		Tool:            actualTool,
		Group:           actualGroup,
		Arguments:       actualArgs,
		CallerSub:       reqCtx.Caller.Subject,
		DelegationToken: delegationToken,
		WorkDir:         effPol.WorkDir,
		AllowedPaths:    effPol.Scope.AllowedPaths,
		BlockedPaths:    effPol.Scope.BlockedPaths,
		Confirmed:       confirmed,
	}

	childTrace := reqCtx.Trace.Child()
	execFn := func(execCtx context.Context) (protocol.ToolResultPayload, error) {
		return s.hub.CallTool(execCtx, sess, callPayload, childTrace)
	}

	s.mu.RLock()
	runner := s.taskRunner
	s.mu.RUnlock()
	if runner != nil {
		taskRes, err := runner(ctx, reqCtx, actualTool, execFn)
		if err != nil {
			s.RecordAudit(audit.Entry{
				Timestamp:   time.Now().UTC().Format(time.RFC3339),
				TraceID:     reqCtx.Trace.TraceID,
				TraceParent: reqCtx.Trace.String(),
				CallerSub:   reqCtx.Caller.Subject,
				AuthMethod:  reqCtx.Caller.AuthMethod,
				Method:      "tools/call",
				Tool:        actualTool,
				Group:       actualGroup,
				AgentID:     sess.AgentID,
				AgentAK:     protocol.RedactSecret(sess.AgentAK),
				Status:      "error",
				DurationMs:  time.Since(started).Milliseconds(),
				Error:       err.Error(),
			})
			return nil, &JSONRPCError{Code: -32000, Message: err.Error()}
		}
		status := "ok"
		if m, ok := taskRes.(map[string]any); ok {
			if _, hasTask := m["task"]; hasTask {
				status = "task_created"
			} else if m["status"] == "input_required" {
				status = "mrtr_required"
			}
		}
		s.RecordAudit(audit.Entry{
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
			TraceID:     reqCtx.Trace.TraceID,
			TraceParent: reqCtx.Trace.String(),
			CallerSub:   reqCtx.Caller.Subject,
			AuthMethod:  reqCtx.Caller.AuthMethod,
			Method:      "tools/call",
			Tool:        actualTool,
			Group:       actualGroup,
			AgentID:     sess.AgentID,
			AgentAK:     protocol.RedactSecret(sess.AgentAK),
			Status:      status,
			DurationMs:  time.Since(started).Milliseconds(),
		})
		return taskRes, nil
	}

	res, err := execFn(ctx)
	if err != nil {
		s.RecordAudit(audit.Entry{
			Timestamp:   time.Now().UTC().Format(time.RFC3339),
			TraceID:     reqCtx.Trace.TraceID,
			TraceParent: reqCtx.Trace.String(),
			CallerSub:   reqCtx.Caller.Subject,
			AuthMethod:  reqCtx.Caller.AuthMethod,
			Method:      "tools/call",
			Tool:        actualTool,
			Group:       actualGroup,
			AgentID:     sess.AgentID,
			AgentAK:     protocol.RedactSecret(sess.AgentAK),
			Status:      "error",
			DurationMs:  time.Since(started).Milliseconds(),
			Error:       err.Error(),
		})
		return nil, &JSONRPCError{Code: -32000, Message: err.Error()}
	}

	s.RecordAudit(audit.Entry{
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
		TraceID:     reqCtx.Trace.TraceID,
		TraceParent: reqCtx.Trace.String(),
		CallerSub:   reqCtx.Caller.Subject,
		AuthMethod:  reqCtx.Caller.AuthMethod,
		Method:      "tools/call",
		Tool:        actualTool,
		Group:       actualGroup,
		AgentID:     sess.AgentID,
		AgentAK:     protocol.RedactSecret(sess.AgentAK),
		Status:      "ok",
		DurationMs:  time.Since(started).Milliseconds(),
	})
	return FormatToolResult(res), nil
}

// FormatToolResult converts a protocol.ToolResultPayload to the MCP JSON-RPC response shape,
// transparently passing through downstream sub-MCP input_required elicitation.
func FormatToolResult(res protocol.ToolResultPayload) map[string]any {
	out := map[string]any{
		"content": res.Content,
		"isError": res.IsError,
	}
	if res.StructuredContent != nil {
		out["structuredContent"] = res.StructuredContent
	}
	if res.InputRequired != nil {
		out["status"] = "input_required"
		out["inputRequired"] = res.InputRequired
	}
	if len(res.Meta) > 0 {
		out["_meta"] = res.Meta
	}
	return out
}

func (s *Server) handleDescribeTools(reqCtx MCPRequestContext, args map[string]any) map[string]any {
	wantTool := strings.ToLower(strings.TrimSpace(stringArg(args, "tool")))
	wantGroup := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(stringArg(args, "group"))), "mcp_")
	wantQuery := strings.ToLower(strings.TrimSpace(stringArg(args, "query")))
	wantAK := strings.TrimSpace(stringArg(args, "agent_ak"))

	accesses := s.ResolveAccessList(reqCtx)
	toolsetFilter := makeToolsetSet(reqCtx.FilterToolsets)

	matches := make([]map[string]any, 0, 16)
	seen := make(map[string]bool)

	for _, acc := range accesses {
		if wantAK != "" && acc.Session.AgentAK != wantAK {
			continue
		}
		for _, td := range acc.Session.SnapshotTools() {
			if !acc.CanAccessGroup(td.Group) {
				continue
			}
			if err := s.policy.CheckToolAllowed(acc.Session.AgentID, td.Name, td.Group); err != nil {
				continue
			}
			tsName := td.Group
			if tsName == "" {
				tsName = "core"
			}
			if !allowToolset(toolsetFilter, tsName) {
				continue
			}
			if wantGroup != "" && strings.ToLower(td.Group) != wantGroup {
				continue
			}
			if wantTool != "" && !strings.Contains(strings.ToLower(td.Name), wantTool) {
				continue
			}
			if wantQuery != "" &&
				!strings.Contains(strings.ToLower(td.Name), wantQuery) &&
				!strings.Contains(strings.ToLower(td.Description), wantQuery) &&
				!strings.Contains(strings.ToLower(td.Group), wantQuery) {
				continue
			}
			key := td.Group + ":" + td.Name
			if seen[key] {
				continue
			}
			seen[key] = true
			entry := map[string]any{
				"name":        td.Name,
				"group":       td.Group,
				"description": td.Description,
				"inputSchema": td.InputSchema,
			}
			if td.Group != "" {
				entry["dispatch_tool"] = "mcp_" + td.Group
			}
			if td.Annotations != nil {
				entry["annotations"] = td.Annotations
			}
			matches = append(matches, entry)
		}
	}

	return map[string]any{"count": len(matches), "tools": matches}
}

func (s *Server) issueMRTRToken(callerSub, agentAK, tool, group, rule string) string {
	tok := "mrtr_" + protocol.RandomHex(12)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for k, v := range s.mrtrConfirmStore {
		if now.After(v.ExpiresAt) {
			delete(s.mrtrConfirmStore, k)
		}
	}
	s.mrtrConfirmStore[tok] = mrtrPendingConfirm{
		CallerSub: callerSub,
		AgentAK:   agentAK,
		Tool:      tool,
		Group:     group,
		Rule:      rule,
		ExpiresAt: now.Add(5 * time.Minute),
	}
	return tok
}

func (s *Server) consumeMRTRToken(tok, callerSub, agentAK, tool, group string) bool {
	if tok == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.mrtrConfirmStore[tok]
	if !ok {
		return false
	}
	if time.Now().After(entry.ExpiresAt) {
		delete(s.mrtrConfirmStore, tok)
		return false
	}
	if entry.CallerSub != callerSub || entry.AgentAK != agentAK || entry.Tool != tool || entry.Group != group {
		return false
	}
	delete(s.mrtrConfirmStore, tok)
	return true
}

// ResolveAccessList returns all online agents accessible to reqCtx.
func (s *Server) ResolveAccessList(reqCtx MCPRequestContext) []hub.AgentAccess {
	if reqCtx.DirectAK != "" {
		if acc, ok := s.hub.AccessForAgent(reqCtx.Caller, reqCtx.DirectAK); ok {
			return []hub.AgentAccess{acc}
		}
		return nil
	}
	return s.hub.VisibleAgents(reqCtx.Caller, reqCtx.FilterAKs)
}

// RecordAudit forwards an audit entry to the registered AuditRecorder if installed.
func (s *Server) RecordAudit(entry audit.Entry) {
	s.mu.RLock()
	rec := s.auditRecorder
	s.mu.RUnlock()
	if rec != nil {
		rec(entry)
	}
}

func makeToolsetSet(list []string) map[string]bool {
	if len(list) == 0 {
		return nil
	}
	m := make(map[string]bool, len(list))
	for _, s := range list {
		if s = strings.TrimSpace(s); s != "" {
			m[strings.TrimPrefix(s, "mcp_")] = true
		}
	}
	return m
}

func allowToolset(set map[string]bool, name string) bool {
	if len(set) == 0 {
		return true
	}
	return set[name]
}

func dedupeToolDefs(in []protocol.ToolDef) []protocol.ToolDef {
	seen := make(map[string]bool, len(in))
	out := make([]protocol.ToolDef, 0, len(in))
	for _, t := range in {
		if !seen[t.Name] {
			seen[t.Name] = true
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func firstLine(s string, maxLen int) string {
	s = strings.TrimSpace(s)
	if idx := strings.IndexByte(s, '\n'); idx >= 0 {
		s = s[:idx]
	}
	if len(s) > maxLen {
		return s[:maxLen-3] + "..."
	}
	return s
}

func cloneMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	b, err := json.Marshal(in)
	if err != nil {
		return nil
	}
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

func containsStr(slice []string, target string) bool {
	for _, s := range slice {
		if s == target {
			return true
		}
	}
	return false
}

func stringArg(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}
