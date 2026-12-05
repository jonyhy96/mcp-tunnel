package submcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jonyhy96/mcp-tunnel/internal/agent/ak"
	"github.com/jonyhy96/mcp-tunnel/pkg/protocol"
)

func clientVersion() string { return protocol.Version }

// FileConfig matches ~/.mcp-tunnel-agent/mcp_servers.json.
type FileConfig struct {
	MCPServers map[string]ServerConfig `json:"mcpServers"`
}

// ServerConfig configures a single local stdio or HTTP sub-MCP server.
type ServerConfig struct {
	Transport string            `json:"transport,omitempty"` // "stdio" or "http"
	Command   string            `json:"command,omitempty"`
	Args      []string          `json:"args,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	Cwd       string            `json:"cwd,omitempty"`
	URL       string            `json:"url,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Disabled  bool              `json:"disabled,omitempty"`
}

// Manager hosts and proxies local stdio and HTTP sub-MCP servers.
type Manager struct {
	configPath string
	logger     *log.Logger

	mu      sync.RWMutex
	clients map[string]client
	tools   []protocol.ToolDef
}

type client interface {
	DiscoverTools(ctx context.Context) ([]protocol.ToolDef, error)
	CallTool(ctx context.Context, name string, args map[string]any, delegationToken string, trace protocol.TraceContext) (protocol.ToolResultPayload, error)
	Close() error
}

// DefaultConfigPath returns <stateDir>/mcp_servers.json.
func DefaultConfigPath(stateDir string) string {
	if stateDir == "" {
		stateDir = ak.DefaultStateDir()
	}
	return filepath.Join(stateDir, "mcp_servers.json")
}

// NewManager loads mcp_servers.json (if present) and connects configured sub-MCP servers.
func NewManager(configPath string, logger *log.Logger) (*Manager, error) {
	if logger == nil {
		logger = log.New(os.Stderr, "[sub-mcp] ", log.LstdFlags)
	}
	m := &Manager{
		configPath: configPath,
		logger:     logger,
		clients:    make(map[string]client),
	}
	if configPath != "" {
		if err := m.LoadConfig(context.Background(), configPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	return m, nil
}

// LoadConfig reads a mcp_servers.json file and initializes all enabled servers.
func (m *Manager) LoadConfig(ctx context.Context, path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var cfg FileConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	return m.ApplyConfig(ctx, cfg)
}

// ApplyConfig starts/replaces all sub-MCP clients described in cfg and discovers their tools.
func (m *Manager) ApplyConfig(ctx context.Context, cfg FileConfig) error {
	newClients := make(map[string]client)
	for name, sc := range cfg.MCPServers {
		if sc.Disabled {
			continue
		}
		transport := strings.ToLower(strings.TrimSpace(sc.Transport))
		if transport == "" {
			if sc.URL != "" {
				transport = "http"
			} else {
				transport = "stdio"
			}
		}
		switch transport {
		case "stdio":
			if sc.Command == "" {
				m.logger.Printf("skipping sub-MCP %q: stdio transport requires command", name)
				continue
			}
			newClients[name] = newStdioClient(name, sc, m.logger)
		case "http", "streamable-http":
			if sc.URL == "" {
				m.logger.Printf("skipping sub-MCP %q: http transport requires url", name)
				continue
			}
			newClients[name] = newHTTPClient(name, sc)
		default:
			m.logger.Printf("skipping sub-MCP %q: unsupported transport %q", name, transport)
		}
	}

	m.mu.Lock()
	oldClients := m.clients
	m.clients = newClients
	m.mu.Unlock()
	for _, c := range oldClients {
		_ = c.Close()
	}

	return m.Refresh(ctx)
}

// Refresh re-discovers tool lists from all active sub-MCP servers.
func (m *Manager) Refresh(ctx context.Context) error {
	m.mu.RLock()
	snapshot := make(map[string]client, len(m.clients))
	for k, v := range m.clients {
		snapshot[k] = v
	}
	m.mu.RUnlock()

	names := make([]string, 0, len(snapshot))
	for k := range snapshot {
		names = append(names, k)
	}
	sort.Strings(names)

	allTools := make([]protocol.ToolDef, 0, 32)
	for _, group := range names {
		c := snapshot[group]
		discCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defs, err := c.DiscoverTools(discCtx)
		cancel()
		if err != nil {
			m.logger.Printf("sub-MCP %q discovery failed: %v", group, err)
			continue
		}
		for i := range defs {
			defs[i].Group = group
		}
		allTools = append(allTools, defs...)
	}

	m.mu.Lock()
	m.tools = allTools
	m.mu.Unlock()
	return nil
}

// Tools returns a snapshot of all discovered sub-MCP tools.
func (m *Manager) Tools() []protocol.ToolDef {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]protocol.ToolDef, len(m.tools))
	copy(out, m.tools)
	return out
}

// CallTool dispatches a tool call to the named sub-MCP group.
func (m *Manager) CallTool(ctx context.Context, group, name string, args map[string]any, delegationToken string, trace protocol.TraceContext) (protocol.ToolResultPayload, error) {
	m.mu.RLock()
	c, ok := m.clients[group]
	m.mu.RUnlock()
	if !ok {
		return protocol.ToolResultPayload{}, fmt.Errorf("sub-MCP server %q not found", group)
	}
	return c.CallTool(ctx, name, args, delegationToken, trace)
}

// Close gracefully terminates all stdio sub-MCP subprocesses.
func (m *Manager) Close() error {
	m.mu.Lock()
	clients := m.clients
	m.clients = make(map[string]client)
	m.mu.Unlock()
	for _, c := range clients {
		_ = c.Close()
	}
	return nil
}

type rpcReq struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int64  `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcResp struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int64           `json:"id,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Data    any    `json:"data,omitempty"`
	} `json:"error,omitempty"`
}

type stdioClient struct {
	name   string
	cfg    ServerConfig
	logger *log.Logger

	mu      sync.Mutex
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	stdout  *bufio.Reader
	running bool
	closed  bool
	nextID  atomic.Int64
}

func newStdioClient(name string, cfg ServerConfig, logger *log.Logger) *stdioClient {
	return &stdioClient{name: name, cfg: cfg, logger: logger}
}

func (c *stdioClient) ensureStartedLocked(ctx context.Context) error {
	if c.closed {
		return errors.New("sub-mcp client closed")
	}
	if c.running && c.cmd != nil && c.cmd.Process != nil {
		return nil
	}
	c.stopProcessLocked()

	cmd := exec.Command(c.cfg.Command, c.cfg.Args...)
	if c.cfg.Cwd != "" {
		cmd.Dir = c.cfg.Cwd
	}
	if len(c.cfg.Env) > 0 {
		env := os.Environ()
		for k, v := range c.cfg.Env {
			env = append(env, k+"="+v)
		}
		cmd.Env = env
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return err
	}
	cmd.Stderr = io.Discard

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start stdio sub-mcp %q: %w", c.name, err)
	}
	c.cmd = cmd
	c.stdin = stdin
	c.stdout = bufio.NewReaderSize(stdout, 64*1024)
	c.running = true

	_, err = c.rpcLocked(ctx, "initialize", map[string]any{
		"protocolVersion": "2025-11-25",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "mcp-tunnel-agent", "version": clientVersion()},
	})
	if err != nil {
		c.stopProcessLocked()
		return fmt.Errorf("initialize stdio sub-mcp %q: %w", c.name, err)
	}
	_ = c.notifyLocked("notifications/initialized", map[string]any{})
	return nil
}

func (c *stdioClient) stopProcessLocked() {
	c.running = false
	if c.stdin != nil {
		_ = c.stdin.Close()
		c.stdin = nil
	}
	if c.cmd != nil && c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
		_ = c.cmd.Wait()
		c.cmd = nil
	}
	c.stdout = nil
}

func (c *stdioClient) notifyLocked(method string, params any) error {
	b, err := json.Marshal(rpcReq{JSONRPC: "2.0", Method: method, Params: params})
	if err != nil {
		return err
	}
	_, err = c.stdin.Write(append(b, '\n'))
	return err
}

func (c *stdioClient) rpcLocked(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := c.nextID.Add(1)
	b, err := json.Marshal(rpcReq{JSONRPC: "2.0", ID: id, Method: method, Params: params})
	if err != nil {
		return nil, err
	}
	if _, err := c.stdin.Write(append(b, '\n')); err != nil {
		c.stopProcessLocked()
		return nil, err
	}

	type readRes struct {
		resp rpcResp
		err  error
	}
	ch := make(chan readRes, 1)
	go func(br *bufio.Reader) {
		for {
			line, err := br.ReadBytes('\n')
			if err != nil {
				ch <- readRes{err: err}
				return
			}
			line = bytes.TrimSpace(line)
			if len(line) == 0 {
				continue
			}
			var r rpcResp
			if err := json.Unmarshal(line, &r); err != nil {
				continue
			}
			if r.ID == 0 {
				continue
			}
			if r.ID == id {
				ch <- readRes{resp: r}
				return
			}
		}
	}(c.stdout)

	select {
	case <-ctx.Done():
		c.stopProcessLocked()
		return nil, ctx.Err()
	case rr := <-ch:
		if rr.err != nil {
			c.stopProcessLocked()
			return nil, rr.err
		}
		if rr.resp.Error != nil {
			return nil, fmt.Errorf("sub-mcp error (%d): %s", rr.resp.Error.Code, rr.resp.Error.Message)
		}
		return rr.resp.Result, nil
	}
}

func (c *stdioClient) callWithRestart(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := c.ensureStartedLocked(ctx); err != nil {
		return nil, err
	}
	res, err := c.rpcLocked(ctx, method, params)
	if err != nil && !c.closed && ctx.Err() == nil {
		c.logger.Printf("stdio sub-mcp %q crashed (%v); restarting...", c.name, err)
		if err2 := c.ensureStartedLocked(ctx); err2 != nil {
			return nil, err2
		}
		return c.rpcLocked(ctx, method, params)
	}
	return res, err
}

func (c *stdioClient) DiscoverTools(ctx context.Context) ([]protocol.ToolDef, error) {
	raw, err := c.callWithRestart(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Tools []protocol.ToolDef `json:"tools"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	return parsed.Tools, nil
}

func (c *stdioClient) CallTool(ctx context.Context, name string, args map[string]any, _ string, trace protocol.TraceContext) (protocol.ToolResultPayload, error) {
	params := map[string]any{"name": name, "arguments": args}
	if tp := trace.String(); tp != "" {
		params["_meta"] = map[string]any{"traceparent": tp, "tracestate": trace.TraceState}
	}
	raw, err := c.callWithRestart(ctx, "tools/call", params)
	if err != nil {
		return protocol.ToolResultPayload{}, err
	}
	return parseToolResult(raw)
}

func (c *stdioClient) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	c.stopProcessLocked()
	return nil
}

type httpClient struct {
	name   string
	cfg    ServerConfig
	client *http.Client
	nextID atomic.Int64

	mu        sync.RWMutex
	sessionID string
}

func newHTTPClient(name string, cfg ServerConfig) *httpClient {
	return &httpClient{
		name:   name,
		cfg:    cfg,
		client: &http.Client{Timeout: 60 * time.Second},
	}
}

func (h *httpClient) rpc(ctx context.Context, method string, params any, delegationToken string, trace protocol.TraceContext) (json.RawMessage, error) {
	id := h.nextID.Add(1)
	b, err := json.Marshal(rpcReq{JSONRPC: "2.0", ID: id, Method: method, Params: params})
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.cfg.URL, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2025-11-25")
	for k, v := range h.cfg.Headers {
		req.Header.Set(k, v)
	}
	if delegationToken != "" {
		req.Header.Set("Authorization", "Bearer "+delegationToken)
	}
	if tp := trace.String(); tp != "" {
		req.Header.Set("traceparent", tp)
		if trace.TraceState != "" {
			req.Header.Set("tracestate", trace.TraceState)
		}
	}
	h.mu.RLock()
	sid := h.sessionID
	h.mu.RUnlock()
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}

	resp, err := h.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if newSID := resp.Header.Get("Mcp-Session-Id"); newSID != "" {
		h.mu.Lock()
		h.sessionID = newSID
		h.mu.Unlock()
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http sub-mcp %q returned HTTP %d: %s", h.name, resp.StatusCode, strings.TrimSpace(string(body)))
	}

	payload := body
	if strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
		payload = extractSSEData(body)
	}
	var r rpcResp
	if err := json.Unmarshal(payload, &r); err != nil {
		return nil, fmt.Errorf("decode http sub-mcp response: %w", err)
	}
	if r.Error != nil {
		return nil, fmt.Errorf("http sub-mcp error (%d): %s", r.Error.Code, r.Error.Message)
	}
	return r.Result, nil
}

func extractSSEData(body []byte) []byte {
	lines := strings.Split(string(body), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "data:") {
			return []byte(strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	return body
}

func (h *httpClient) DiscoverTools(ctx context.Context) ([]protocol.ToolDef, error) {
	_, _ = h.rpc(ctx, "initialize", map[string]any{
		"protocolVersion": "2025-11-25",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "mcp-tunnel-agent", "version": clientVersion()},
	}, "", protocol.TraceContext{})

	raw, err := h.rpc(ctx, "tools/list", map[string]any{}, "", protocol.TraceContext{})
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Tools []protocol.ToolDef `json:"tools"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	return parsed.Tools, nil
}

func (h *httpClient) CallTool(ctx context.Context, name string, args map[string]any, delegationToken string, trace protocol.TraceContext) (protocol.ToolResultPayload, error) {
	raw, err := h.rpc(ctx, "tools/call", map[string]any{"name": name, "arguments": args}, delegationToken, trace)
	if err != nil {
		return protocol.ToolResultPayload{}, err
	}
	return parseToolResult(raw)
}

func (h *httpClient) Close() error { return nil }

func parseToolResult(raw json.RawMessage) (protocol.ToolResultPayload, error) {
	var res protocol.ToolResultPayload
	if err := json.Unmarshal(raw, &res); err != nil {
		return protocol.ToolResultPayload{}, err
	}
	var extra struct {
		Status        string                         `json:"status"`
		InputRequired *protocol.InputRequiredPayload `json:"input_required"`
	}
	_ = json.Unmarshal(raw, &extra)
	if res.InputRequired == nil && extra.InputRequired != nil {
		res.InputRequired = extra.InputRequired
	}
	if res.InputRequired != nil && res.InputRequired.Source == "" {
		res.InputRequired.Source = "sub_mcp"
	} else if extra.Status == "input_required" && res.InputRequired == nil {
		res.InputRequired = &protocol.InputRequiredPayload{
			Message: "Downstream sub-MCP requires human confirmation.",
			Source:  "sub_mcp",
		}
	}
	return res, nil
}
