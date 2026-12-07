package agent

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/jonyhy96/mcp-tunnel/internal/agent/ak"
	"github.com/jonyhy96/mcp-tunnel/internal/agent/bash"
	"github.com/jonyhy96/mcp-tunnel/internal/agent/cli"
	"github.com/jonyhy96/mcp-tunnel/internal/agent/codemode"
	"github.com/jonyhy96/mcp-tunnel/internal/agent/files"
	"github.com/jonyhy96/mcp-tunnel/internal/agent/lsp"
	"github.com/jonyhy96/mcp-tunnel/pkg/policy"
	"github.com/jonyhy96/mcp-tunnel/pkg/protocol"
)

// Version returns the active Agent build version (overridable via -ldflags).
func Version() string { return protocol.Version }

// Config configures the host Agent daemon.
type Config struct {
	GatewayWSURL string
	AgentID      string
	StateDir     string
	HubKey       string // If empty, reads HUB_KEY env var (>=16 chars) and scrubs it from process env.
	OwnerToken   string
	WorkDir      string
	SkillDirs    []string
	SubMCPConfig string
	EnableLSP    bool
	TLSConfig    *tls.Config
	Logger       *log.Logger
}

// ToolHandler executes a named tool on the Agent.
type ToolHandler func(ctx context.Context, call protocol.ToolCallPayload, trace protocol.TraceContext) protocol.ToolResultPayload

// SkillProvider handles SEP-2640 skill listing and file/directory reading.
type SkillProvider interface {
	ListSummaries() []protocol.SkillSummary
	ReadSkill(relPath string, isDir bool) protocol.SkillResultPayload
	ListTools() []protocol.ToolDef
	CallSkillTool(ctx context.Context, name string, args map[string]any) (protocol.ToolResultPayload, bool)
}

// SubMCPProvider manages local stdio/HTTP sub-MCP servers.
type SubMCPProvider interface {
	Tools() []protocol.ToolDef
	CallTool(ctx context.Context, group, name string, args map[string]any, delegationToken string, trace protocol.TraceContext) (protocol.ToolResultPayload, error)
	Close() error
}

// Agent runs on the target host and maintains an outbound reverse WebSocket tunnel to Gateway.
type Agent struct {
	cfg        Config
	identity   *ak.Identity
	ak         string
	hubKey     string
	ownerToken string
	startedAt  time.Time
	logger     *log.Logger

	jobs *bash.JobManager

	mu            sync.RWMutex
	conn          *protocol.WSConn
	connID        string
	customTools   map[string]protocol.ToolDef
	customHandler map[string]ToolHandler
	inflight      map[string]context.CancelFunc
	skillProvider SkillProvider
	subMCP        SubMCPProvider
	capabilities  []string
}

// ScrubHubKeyFromEnv reads HUB_KEY from the process environment (validating >=16 chars)
// and immediately erases it via os.Unsetenv so no child process can inherit it.
func ScrubHubKeyFromEnv() (string, error) {
	raw, ok := os.LookupEnv("HUB_KEY")
	_ = os.Unsetenv("HUB_KEY")
	if !ok || strings.TrimSpace(raw) == "" {
		return "", nil
	}
	raw = strings.TrimSpace(raw)
	if len(raw) < 16 {
		return "", errors.New("HUB_KEY must be at least 16 characters")
	}
	return raw, nil
}

// New creates a configured Agent, loads/creates its persistent AK, scrubs HUB_KEY from env,
// and reconciles persisted bash jobs.
func New(cfg Config) (*Agent, error) {
	if cfg.StateDir == "" {
		cfg.StateDir = ak.DefaultStateDir()
	}
	if cfg.Logger == nil {
		cfg.Logger = log.New(os.Stderr, "[agent] ", log.LstdFlags)
	}
	if cfg.AgentID == "" {
		h, _ := os.Hostname()
		if h == "" {
			h = "host"
		}
		cfg.AgentID = h
	}

	envHubKey, err := ScrubHubKeyFromEnv()
	if err != nil {
		return nil, err
	}
	hubKey := strings.TrimSpace(cfg.HubKey)
	if hubKey == "" {
		hubKey = envHubKey
	} else if len(hubKey) < 16 {
		return nil, errors.New("hub_key must be at least 16 characters")
	}

	ownerToken := strings.TrimSpace(cfg.OwnerToken)
	if ownerToken == "" {
		ownerToken = strings.TrimSpace(os.Getenv("MCP_TUNNEL_OWNER_TOKEN"))
		_ = os.Unsetenv("MCP_TUNNEL_OWNER_TOKEN")
	}

	id, err := ak.LoadOrCreateIdentity(cfg.StateDir)
	if err != nil {
		return nil, err
	}

	jm, err := bash.NewJobManager(cfg.StateDir, nil)
	if err != nil {
		return nil, err
	}

	return &Agent{
		cfg:           cfg,
		identity:      id,
		ak:            id.AK,
		hubKey:        hubKey,
		ownerToken:    ownerToken,
		startedAt:     time.Now(),
		logger:        cfg.Logger,
		jobs:          jm,
		customTools:   make(map[string]protocol.ToolDef),
		customHandler: make(map[string]ToolHandler),
		inflight:      make(map[string]context.CancelFunc),
		capabilities:  []string{"bash_jobs", "files"},
	}, nil
}

func (a *Agent) AK() string              { return a.ak }
func (a *Agent) AgentID() string         { return a.cfg.AgentID }
func (a *Agent) Jobs() *bash.JobManager  { return a.jobs }

// SetOutputFilter attaches an optional output compression filter to bash & CLI execution.
func (a *Agent) SetOutputFilter(f bash.OutputFilter) { a.jobs.SetOutputFilter(f) }

// RegisterTool registers an additional built-in tool.
func (a *Agent) RegisterTool(def protocol.ToolDef, handler ToolHandler) {
	a.mu.Lock()
	a.customTools[def.Name] = def
	a.customHandler[def.Name] = handler
	a.mu.Unlock()
}

// RegisterCLITool wires the controlled argv-only read-only CLI tool (`run_cli`).
func (a *Agent) RegisterCLITool(allowlist []policy.CLIRule) {
	a.RegisterTool(cli.ToolDef(), func(ctx context.Context, call protocol.ToolCallPayload, _ protocol.TraceContext) protocol.ToolResultPayload {
		return cli.Execute(ctx, call, allowlist, a.cfg.WorkDir, a.jobs.ApplyFilter)
	})
	a.AddCapability("run_cli")
}

// RegisterCodeModeTool wires `mcp_exec` (Code Mode over isolated Unix Domain Socket).
func (a *Agent) RegisterCodeModeTool() {
	a.RegisterTool(codemode.ToolDef(), func(ctx context.Context, call protocol.ToolCallPayload, trace protocol.TraceContext) protocol.ToolResultPayload {
		return codemode.Execute(ctx, a, call, trace)
	})
	a.AddCapability("code_mode")
}

// RegisterLSPTools wires `code_navigate`, `code_diagnose`, and `code_refactor`.
func (a *Agent) RegisterLSPTools(mgr *lsp.Manager) {
	if mgr == nil {
		mgr = lsp.NewManager(lsp.DefaultColdStartBudget)
	}
	for _, def := range lsp.ToolDefs() {
		d := def
		a.RegisterTool(d, func(ctx context.Context, call protocol.ToolCallPayload, _ protocol.TraceContext) protocol.ToolResultPayload {
			return mgr.ExecuteTool(ctx, call, a.cfg.WorkDir)
		})
	}
	a.AddCapability("lsp")
}

// AddCapability advertises an agent capability.
func (a *Agent) AddCapability(capName string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, existing := range a.capabilities {
		if existing == capName {
			return
		}
	}
	a.capabilities = append(a.capabilities, capName)
}

// SetSkillProvider installs the SEP-2640 skill provider.
func (a *Agent) SetSkillProvider(sp SkillProvider) {
	a.mu.Lock()
	a.skillProvider = sp
	a.mu.Unlock()
	if sp != nil {
		a.AddCapability("skills")
	}
}

// SetSubMCPProvider installs the local sub-MCP manager.
func (a *Agent) SetSubMCPProvider(p SubMCPProvider) {
	a.mu.Lock()
	a.subMCP = p
	a.mu.Unlock()
	if p != nil {
		a.AddCapability("sub_mcp")
	}
}

// Close shuts down the agent, its job manager, and any sub-MCP servers.
func (a *Agent) Close() error {
	a.jobs.Close()
	a.mu.Lock()
	conn := a.conn
	sub := a.subMCP
	for _, cancel := range a.inflight {
		cancel()
	}
	a.inflight = make(map[string]context.CancelFunc)
	a.mu.Unlock()

	if conn != nil {
		_ = conn.Close()
	}
	if sub != nil {
		_ = sub.Close()
	}
	return nil
}

const (
	defaultHeartbeatSec     = 20
	heartbeatReadMultiplier = 3
	defaultWSWriteTimeout   = 10 * time.Second
)

// Run connects to GatewayWSURL and maintains the tunnel with exponential backoff until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	const (
		initialBackoff = 500 * time.Millisecond
		maxBackoff     = 30 * time.Second
	)
	backoff := initialBackoff

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		attemptStart := time.Now()
		err := a.connectAndServe(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Since(attemptStart) >= 5*time.Second {
			backoff = initialBackoff
		}
		a.logger.Printf("tunnel disconnected (agent_id=%s ak=%s): %v; reconnecting in %s",
			a.cfg.AgentID, protocol.RedactSecret(a.ak), err, backoff)

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

// NotifyToolsUpdated pushes refreshed tool and skill manifests over the live WS connection.
func (a *Agent) NotifyToolsUpdated() error {
	a.mu.RLock()
	conn := a.conn
	a.mu.RUnlock()
	if conn == nil {
		return nil
	}
	f, err := protocol.NewFrame(protocol.FrameToolsUpdate, protocol.RandomHex(8), protocol.ToolsUpdatePayload{
		Tools:          a.AllTools(),
		SkillSummaries: a.SkillSummaries(),
	})
	if err != nil {
		return err
	}
	return conn.WriteJSON(f)
}

func (a *Agent) connectAndServe(ctx context.Context) error {
	hdr := http.Header{}
	hdr.Set("User-Agent", "mcp-tunnel-agent/"+Version())
	if a.ownerToken != "" {
		hdr.Set("Authorization", "Bearer "+a.ownerToken)
	}
	if a.hubKey != "" {
		hdr.Set("X-Hub-Key", a.hubKey)
	}

	conn, err := protocol.Dial(ctx, a.cfg.GatewayWSURL, &protocol.DialOptions{
		Headers:   hdr,
		TLSConfig: a.cfg.TLSConfig,
		Timeout:   15 * time.Second,
	})
	if err != nil {
		return fmt.Errorf("dial gateway: %w", err)
	}
	conn.SetWriteTimeout(defaultWSWriteTimeout)
	defer func() {
		_ = conn.Close()
		a.mu.Lock()
		if a.conn == conn {
			a.conn = nil
			a.connID = ""
		}
		a.mu.Unlock()
	}()

	// Step 1: Read Gateway's auth_challenge nonce and sign with our Ed25519 private key.
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	var chalFrame protocol.Frame
	if err := conn.ReadJSON(&chalFrame); err != nil {
		return fmt.Errorf("read auth_challenge: %w", err)
	}
	if chalFrame.Type != protocol.FrameAuthChallenge {
		return fmt.Errorf("expected auth_challenge, got %q", chalFrame.Type)
	}
	var chal protocol.AuthChallengePayload
	if err := chalFrame.DecodePayload(&chal); err != nil || chal.Nonce == "" {
		return fmt.Errorf("invalid auth_challenge payload: %w", err)
	}

	host, _ := os.Hostname()
	a.mu.RLock()
	caps := append([]string(nil), a.capabilities...)
	a.mu.RUnlock()

	reg := protocol.RegisterPayload{
		AgentID:            a.cfg.AgentID,
		AgentAK:            a.ak,
		PublicKey:          a.identity.PublicKeyB64(),
		ChallengeNonce:     chal.Nonce,
		ChallengeTimestamp: chal.Timestamp,
		ChallengeSignature: a.identity.SignChallenge(chal.Nonce, chal.Timestamp),
		OS:                 runtime.GOOS,
		Arch:               runtime.GOARCH,
		Hostname:           host,
		Version:            Version(),
		HubKey:             a.hubKey,
		OwnerToken:         a.ownerToken,
		Capabilities:       caps,
		Tools:              a.AllTools(),
		SkillSummaries:     a.SkillSummaries(),
	}
	regFrame, err := protocol.NewFrame(protocol.FrameRegister, protocol.RandomHex(12), reg)
	if err != nil {
		return err
	}
	if err := conn.WriteJSON(regFrame); err != nil {
		return fmt.Errorf("send register: %w", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	var ackFrame protocol.Frame
	if err := conn.ReadJSON(&ackFrame); err != nil {
		return fmt.Errorf("read register_ack: %w", err)
	}

	if ackFrame.Type != protocol.FrameRegisterAck {
		return fmt.Errorf("expected register_ack, got %q", ackFrame.Type)
	}
	var ack protocol.RegisterAckPayload
	if err := ackFrame.DecodePayload(&ack); err != nil {
		return fmt.Errorf("decode register_ack: %w", err)
	}
	if !ack.Accepted {
		return fmt.Errorf("registration rejected: %s", ack.Error)
	}

	hbSec := ack.HeartbeatSec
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

	refreshReadDeadline := func() {
		_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
	}
	refreshReadDeadline()
	conn.SetOnPong(func([]byte) {
		refreshReadDeadline()
	})
	conn.SetOnPing(func([]byte) {
		refreshReadDeadline()
	})

	a.mu.Lock()
	a.conn = conn
	a.connID = ack.ConnID
	a.mu.Unlock()

	a.logger.Printf("connected to gateway (agent_id=%s ak=%s conn_id=%s hb=%ds read_timeout=%s)",
		a.cfg.AgentID, protocol.RedactSecret(a.ak), ack.ConnID, hbSec, readTimeout)

	connCtx, connCancel := context.WithCancel(ctx)
	defer connCancel()

	go func() {
		<-connCtx.Done()
		_ = conn.Close()
	}()

	go func() {
		ticker := time.NewTicker(hbInterval)
		defer ticker.Stop()
		for {
			select {
			case <-connCtx.Done():
				return
			case <-ticker.C:
				if err := conn.Ping([]byte("hb")); err != nil {
					a.logger.Printf("heartbeat ping failed (agent_id=%s ak=%s): %v",
						a.cfg.AgentID, protocol.RedactSecret(a.ak), err)
					connCancel()
					return
				}
				hb, err := protocol.NewFrame(protocol.FrameHeartbeat, protocol.RandomHex(8), protocol.HeartbeatPayload{
					ActiveJobs: a.jobs.ActiveCount(),
					UptimeSec:  int64(time.Since(a.startedAt).Seconds()),
				})
				if err == nil {
					if err := conn.WriteJSON(hb); err != nil {
						a.logger.Printf("heartbeat write failed (agent_id=%s ak=%s): %v",
							a.cfg.AgentID, protocol.RedactSecret(a.ak), err)
						connCancel()
						return
					}
				}
			}
		}
	}()

	for {
		var f protocol.Frame
		if err := conn.ReadJSON(&f); err != nil {
			return err
		}
		refreshReadDeadline()
		switch f.Type {
		case protocol.FrameHeartbeatAck:
		case protocol.FrameCancel:
			var cp protocol.CancelPayload
			if err := f.DecodePayload(&cp); err == nil && cp.TargetRequestID != "" {
				a.cancelInflight(cp.TargetRequestID)
			}
		case protocol.FrameToolCall:
			go a.handleToolCall(connCtx, conn, f)
		case protocol.FrameSkillList:
			go a.handleSkillList(conn, f)
		case protocol.FrameSkillRead:
			go a.handleSkillRead(conn, f)
		case protocol.FrameJobList:
			go a.handleJobList(conn, f)
		case protocol.FrameJobCancel:
			go a.handleJobCancel(conn, f)
		}
	}
}

func (a *Agent) cancelInflight(reqID string) {
	a.mu.Lock()
	cancel, ok := a.inflight[reqID]
	delete(a.inflight, reqID)
	a.mu.Unlock()
	if ok && cancel != nil {
		cancel()
	}
}

func (a *Agent) handleToolCall(parentCtx context.Context, conn *protocol.WSConn, f protocol.Frame) {
	var call protocol.ToolCallPayload
	if err := f.DecodePayload(&call); err != nil {
		a.sendToolResult(conn, f.RequestID, f.TraceParent, f.TraceState, errorResult("invalid tool_call payload: "+err.Error()))
		return
	}

	callCtx, cancel := context.WithCancel(parentCtx)
	if call.TimeoutSec > 0 {
		callCtx, cancel = context.WithTimeout(parentCtx, time.Duration(call.TimeoutSec)*time.Second)
	}
	a.mu.Lock()
	a.inflight[f.RequestID] = cancel
	a.mu.Unlock()
	defer func() {
		cancel()
		a.mu.Lock()
		delete(a.inflight, f.RequestID)
		a.mu.Unlock()
	}()

	trace, _ := protocol.ParseTraceParent(f.TraceParent)
	trace.TraceState = f.TraceState

	res := a.ExecuteTool(callCtx, call, trace)
	a.sendToolResult(conn, f.RequestID, f.TraceParent, f.TraceState, res)
}

func (a *Agent) sendToolResult(conn *protocol.WSConn, reqID, traceParent, traceState string, res protocol.ToolResultPayload) {
	out, err := protocol.NewFrame(protocol.FrameToolResult, reqID, res)
	if err != nil {
		return
	}
	out.TraceParent = traceParent
	out.TraceState = traceState
	_ = conn.WriteJSON(out)
}

func (a *Agent) handleSkillList(conn *protocol.WSConn, f protocol.Frame) {
	out, err := protocol.NewFrame(protocol.FrameSkillResult, f.RequestID, protocol.SkillResultPayload{Skills: a.SkillSummaries()})
	if err == nil {
		_ = conn.WriteJSON(out)
	}
}

func (a *Agent) handleSkillRead(conn *protocol.WSConn, f protocol.Frame) {
	var req protocol.SkillReadPayload
	if err := f.DecodePayload(&req); err != nil {
		out, _ := protocol.NewFrame(protocol.FrameSkillResult, f.RequestID, protocol.SkillResultPayload{Error: err.Error()})
		_ = conn.WriteJSON(out)
		return
	}
	a.mu.RLock()
	sp := a.skillProvider
	a.mu.RUnlock()
	var res protocol.SkillResultPayload
	if sp == nil {
		res = protocol.SkillResultPayload{Error: "skills not configured on this agent"}
	} else {
		res = sp.ReadSkill(req.Path, req.IsDirectory)
	}
	out, err := protocol.NewFrame(protocol.FrameSkillResult, f.RequestID, res)
	if err == nil {
		_ = conn.WriteJSON(out)
	}
}

func (a *Agent) handleJobList(conn *protocol.WSConn, f protocol.Frame) {
	jobs := a.jobs.List()
	for i := range jobs {
		jobs[i].AgentAK = a.ak
		jobs[i].AgentID = a.cfg.AgentID
	}
	out, err := protocol.NewFrame(protocol.FrameJobResult, f.RequestID, protocol.JobResultPayload{Jobs: jobs})
	if err == nil {
		_ = conn.WriteJSON(out)
	}
}

func (a *Agent) handleJobCancel(conn *protocol.WSConn, f protocol.Frame) {
	var req protocol.JobCancelPayload
	if err := f.DecodePayload(&req); err != nil {
		out, _ := protocol.NewFrame(protocol.FrameJobResult, f.RequestID, protocol.JobResultPayload{Error: err.Error()})
		_ = conn.WriteJSON(out)
		return
	}
	cancelled, err := a.jobs.Cancel(req.JobID, "cancelled from admin/gateway")
	res := protocol.JobResultPayload{Cancelled: cancelled}
	if err != nil {
		res.Error = err.Error()
	}
	out, err := protocol.NewFrame(protocol.FrameJobResult, f.RequestID, res)
	if err == nil {
		_ = conn.WriteJSON(out)
	}
}

// SkillSummaries returns the agent's currently indexed SEP-2640 skills.
func (a *Agent) SkillSummaries() []protocol.SkillSummary {
	a.mu.RLock()
	sp := a.skillProvider
	a.mu.RUnlock()
	if sp == nil {
		return nil
	}
	return sp.ListSummaries()
}

// AllTools returns all built-in tools, custom registered tools, skill tools, and sub-MCP tools.
func (a *Agent) AllTools() []protocol.ToolDef {
	tools := builtinToolDefs()

	a.mu.RLock()
	for _, def := range a.customTools {
		tools = append(tools, def)
	}
	sp := a.skillProvider
	sub := a.subMCP
	a.mu.RUnlock()

	if sp != nil {
		tools = append(tools, sp.ListTools()...)
	}
	if sub != nil {
		tools = append(tools, sub.Tools()...)
	}
	return tools
}

// ExecuteTool dispatches a tool call locally (used both by WS tunnel and Code Mode).
func (a *Agent) ExecuteTool(ctx context.Context, call protocol.ToolCallPayload, trace protocol.TraceContext) protocol.ToolResultPayload {
	if call.Arguments == nil {
		call.Arguments = map[string]any{}
	}
	scope := files.Scope{
		WorkDir:      call.WorkDir,
		AllowedPaths: call.AllowedPaths,
		BlockedPaths: call.BlockedPaths,
	}
	if scope.WorkDir == "" {
		scope.WorkDir = a.cfg.WorkDir
	}

	if call.Group != "" {
		a.mu.RLock()
		sub := a.subMCP
		a.mu.RUnlock()
		if sub == nil {
			return errorResult(fmt.Sprintf("sub-MCP group %q is not available on this agent", call.Group))
		}
		res, err := sub.CallTool(ctx, call.Group, call.Tool, call.Arguments, call.DelegationToken, trace)
		if err != nil {
			return errorResult(err.Error())
		}
		return res
	}

	a.mu.RLock()
	customFn := a.customHandler[call.Tool]
	sp := a.skillProvider
	a.mu.RUnlock()
	if customFn != nil {
		return customFn(ctx, call, trace)
	}
	if sp != nil {
		if res, handled := sp.CallSkillTool(ctx, call.Tool, call.Arguments); handled {
			return res
		}
	}

	switch call.Tool {
	case "run_bash":
		cmdStr, _ := call.Arguments["command"].(string)
		cwd, _ := call.Arguments["cwd"].(string)
		asyncFlag, _ := call.Arguments["async"].(bool)
		autoAsync, _ := call.Arguments["auto_async"].(bool)
		timeoutSec := files.IntArg(call.Arguments, "timeout", 30)
		leaseSec := files.IntArg(call.Arguments, "lease_seconds", 300)
		resp, err := a.jobs.Run(ctx, bash.RunRequest{
			Command:      cmdStr,
			Cwd:          cwd,
			TimeoutSec:   timeoutSec,
			Async:        asyncFlag,
			AutoAsync:    autoAsync,
			LeaseSec:     leaseSec,
			WorkDir:      scope.WorkDir,
			AllowedPaths: scope.AllowedPaths,
			BlockedPaths: scope.BlockedPaths,
		})
		if err != nil {
			return errorResult(err.Error())
		}
		return jsonResult(resp, resp.Status == bash.StatusFailed || resp.Status == bash.StatusTimedOut)

	case "run_bash_poll":
		jobID, _ := call.Arguments["job_id"].(string)
		offset := int64(files.IntArg(call.Arguments, "offset", 0))
		tailLines := files.IntArg(call.Arguments, "tail_lines", 0)
		leaseSec := files.IntArg(call.Arguments, "lease_seconds", 0)
		resp, err := a.jobs.Poll(jobID, offset, tailLines, leaseSec)
		if err != nil {
			return errorResult(err.Error())
		}
		return jsonResult(resp, false)

	case "run_bash_cancel":
		jobID, _ := call.Arguments["job_id"].(string)
		cancelled, err := a.jobs.Cancel(jobID, "cancelled by tool call")
		if err != nil {
			return errorResult(err.Error())
		}
		return jsonResult(map[string]any{"job_id": jobID, "cancelled": cancelled}, false)

	case "run_bash_jobs":
		return jsonResult(map[string]any{"jobs": a.jobs.List()}, false)

	case "list_files":
		res, err := files.List(call.Arguments, scope)
		if err != nil {
			return errorResult(err.Error())
		}
		return jsonResult(res, false)

	case "read_file":
		res, err := files.Read(call.Arguments, scope)
		if err != nil {
			return errorResult(err.Error())
		}
		return jsonResult(res, false)

	case "write_file":
		res, err := files.Write(call.Arguments, scope)
		if err != nil {
			return errorResult(err.Error())
		}
		return jsonResult(res, false)

	case "str_replace":
		res, err := files.StrReplace(call.Arguments, scope)
		if err != nil {
			return errorResult(err.Error())
		}
		return jsonResult(res, false)

	default:
		return errorResult(fmt.Sprintf("unknown tool %q", call.Tool))
	}
}

func jsonResult(v any, isErr bool) protocol.ToolResultPayload {
	b, _ := json.MarshalIndent(v, "", "  ")
	return protocol.ToolResultPayload{
		Content:           []protocol.ContentBlock{{Type: "text", Text: string(b)}},
		IsError:           isErr,
		StructuredContent: v,
	}
}

func errorResult(msg string) protocol.ToolResultPayload {
	return protocol.ToolResultPayload{
		Content: []protocol.ContentBlock{{Type: "text", Text: msg}},
		IsError: true,
	}
}

func builtinToolDefs() []protocol.ToolDef {
	return []protocol.ToolDef{
		{
			Name:        "run_bash",
			Description: "Execute a bash command on the host (sync or async with job handle).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"command":       map[string]any{"type": "string", "description": "Shell command to execute."},
					"cwd":           map[string]any{"type": "string", "description": "Optional working directory."},
					"timeout":       map[string]any{"type": "integer", "description": "Timeout in seconds (default 30)."},
					"async":         map[string]any{"type": "boolean", "description": "Start immediately as an async job."},
					"auto_async":    map[string]any{"type": "boolean", "description": "Automatically promote to async job if sync timeout elapses."},
					"lease_seconds": map[string]any{"type": "integer", "description": "Lease TTL in seconds for async jobs (default 300)."},
				},
				"required": []string{"command"},
			},
			Annotations: &protocol.ToolAnnotations{ReadOnlyHint: protocol.BoolPtr(false), OpenWorldHint: protocol.BoolPtr(true)},
		},
		{
			Name:        "run_bash_poll",
			Description: "Poll an async bash job for incremental output (offset/tail_lines) and renew lease.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"job_id":        map[string]any{"type": "string"},
					"offset":        map[string]any{"type": "integer", "description": "Byte offset for incremental output."},
					"tail_lines":    map[string]any{"type": "integer", "description": "Read last N lines instead of offset."},
					"lease_seconds": map[string]any{"type": "integer", "description": "Renew job lease by N seconds."},
				},
				"required": []string{"job_id"},
			},
			Annotations: &protocol.ToolAnnotations{ReadOnlyHint: protocol.BoolPtr(true)},
		},
		{
			Name:        "run_bash_cancel",
			Description: "Terminate an async bash job and its entire process group (SIGKILL -pgid).",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{"job_id": map[string]any{"type": "string"}},
				"required":   []string{"job_id"},
			},
			Annotations: &protocol.ToolAnnotations{ReadOnlyHint: protocol.BoolPtr(false), DestructiveHint: protocol.BoolPtr(false)},
		},
		{
			Name:        "run_bash_jobs",
			Description: "List active and persisted host bash jobs.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
			Annotations: &protocol.ToolAnnotations{ReadOnlyHint: protocol.BoolPtr(true)},
		},
		{
			Name:        "list_files",
			Description: "List files and directories on the host.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":           map[string]any{"type": "string"},
					"recursive":      map[string]any{"type": "boolean"},
					"max_depth":      map[string]any{"type": "integer"},
					"max_entries":    map[string]any{"type": "integer"},
					"include_hidden": map[string]any{"type": "boolean"},
				},
			},
			Annotations: &protocol.ToolAnnotations{ReadOnlyHint: protocol.BoolPtr(true)},
		},
		{
			Name:        "read_file",
			Description: "Read a file by numbered line range (start_line/end_line) or byte chunk (offset/length + optional base64).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":       map[string]any{"type": "string"},
					"start_line": map[string]any{"type": "integer"},
					"end_line":   map[string]any{"type": "integer"},
					"offset":     map[string]any{"type": "integer"},
					"length":     map[string]any{"type": "integer"},
					"base64":     map[string]any{"type": "boolean"},
				},
				"required": []string{"path"},
			},
			Annotations: &protocol.ToolAnnotations{ReadOnlyHint: protocol.BoolPtr(true)},
		},
		{
			Name:        "write_file",
			Description: "Write a file atomically (preserving permissions) or append chunks (append=true, optional base64).",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":        map[string]any{"type": "string"},
					"content":     map[string]any{"type": "string"},
					"base64":      map[string]any{"type": "boolean"},
					"append":      map[string]any{"type": "boolean"},
					"create_dirs": map[string]any{"type": "boolean"},
					"mode":        map[string]any{"type": "string"},
				},
				"required": []string{"path", "content"},
			},
			Annotations: &protocol.ToolAnnotations{ReadOnlyHint: protocol.BoolPtr(false), IdempotentHint: protocol.BoolPtr(true)},
		},
		{
			Name:        "str_replace",
			Description: "Perform exact string replacement inside a file while preserving permissions.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":        map[string]any{"type": "string"},
					"old_str":     map[string]any{"type": "string"},
					"new_str":     map[string]any{"type": "string"},
					"replace_all": map[string]any{"type": "boolean"},
				},
				"required": []string{"path", "old_str", "new_str"},
			},
			Annotations: &protocol.ToolAnnotations{ReadOnlyHint: protocol.BoolPtr(false)},
		},
	}
}
