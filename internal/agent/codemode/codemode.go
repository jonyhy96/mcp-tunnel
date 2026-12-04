package codemode

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/mcp-tunnel/mcp-tunnel/internal/agent/bash"
	"github.com/mcp-tunnel/mcp-tunnel/internal/agent/files"
	"github.com/mcp-tunnel/mcp-tunnel/pkg/protocol"
)

const (
	defaultTimeout  = 30 * time.Second
	maxTimeout      = 120 * time.Second
	defaultMaxCalls = 32
	hardMaxCalls    = 64
)

// hardDeniedTools are unconditionally blocked in Code Mode regardless of annotations.
var hardDeniedTools = map[string]bool{
	"run_bash":        true,
	"run_bash_cancel": true,
	"write_file":      true,
	"str_replace":     true,
	"mcp_exec":        true,
	"code_refactor":   true,
}

// Executor decouples Code Mode from internal/agent to avoid circular dependencies.
type Executor interface {
	AllTools() []protocol.ToolDef
	ExecuteTool(ctx context.Context, call protocol.ToolCallPayload, trace protocol.TraceContext) protocol.ToolResultPayload
}

// ToolDef returns the MCP tool definition for `mcp_exec` (Code Mode).
func ToolDef() protocol.ToolDef {
	return protocol.ToolDef{
		Name: "mcp_exec",
		Description: "Code Mode: run a read-only Python or Node.js orchestration script locally on the host. " +
			"The injected `mcp` helper provides mcp.list_tools(group=None), mcp.call(tool, args, group=None), " +
			"and concurrent mcp.call_many(calls). Only read-only tools are permitted; all write/destructive tools are hard-blocked.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"language":        map[string]any{"type": "string", "enum": []string{"python", "node"}, "description": "Script runtime: 'python' or 'node'."},
				"script":          map[string]any{"type": "string", "description": "Orchestration script source code."},
				"timeout_seconds": map[string]any{"type": "integer", "description": "Execution timeout in seconds (default 30, max 120)."},
				"max_calls":       map[string]any{"type": "integer", "description": "Max sub-tool calls allowed (default 32, max 64)."},
			},
			"required": []string{"language", "script"},
		},
		Annotations: &protocol.ToolAnnotations{
			ReadOnlyHint:    protocol.BoolPtr(true),
			DestructiveHint: protocol.BoolPtr(false),
		},
	}
}

// Execute runs a read-only Python or Node.js script over a per-call 0600 Unix Domain Socket.
func Execute(ctx context.Context, execHost Executor, call protocol.ToolCallPayload, trace protocol.TraceContext) protocol.ToolResultPayload {
	lang := strings.ToLower(strings.TrimSpace(stringArg(call.Arguments, "language")))
	script := stringArg(call.Arguments, "script")
	if script == "" {
		return errorResult("mcp_exec requires a non-empty script")
	}
	if lang != "python" && lang != "node" {
		return errorResult("mcp_exec language must be 'python' or 'node'")
	}

	timeoutSec := files.IntArg(call.Arguments, "timeout_seconds", int(defaultTimeout.Seconds()))
	if timeoutSec <= 0 {
		timeoutSec = int(defaultTimeout.Seconds())
	}
	if timeoutSec > int(maxTimeout.Seconds()) {
		timeoutSec = int(maxTimeout.Seconds())
	}
	maxCalls := files.IntArg(call.Arguments, "max_calls", defaultMaxCalls)
	if maxCalls <= 0 {
		maxCalls = defaultMaxCalls
	}
	if maxCalls > hardMaxCalls {
		maxCalls = hardMaxCalls
	}

	res, err := run(ctx, execHost, lang, script, time.Duration(timeoutSec)*time.Second, maxCalls, call, trace)
	if err != nil {
		return errorResult(err.Error())
	}
	b, _ := json.MarshalIndent(res, "", "  ")
	return protocol.ToolResultPayload{
		Content:           []protocol.ContentBlock{{Type: "text", Text: string(b)}},
		IsError:           res["exit_code"].(int) != 0,
		StructuredContent: res,
	}
}

func isToolAllowed(execHost Executor, toolName, group string) (protocol.ToolDef, error) {
	if group == "" && hardDeniedTools[toolName] {
		return protocol.ToolDef{}, fmt.Errorf("code mode security guard: tool %q is not read-only and is hard-blocked", toolName)
	}
	for _, td := range execHost.AllTools() {
		if td.Name == toolName && td.Group == group {
			if td.Annotations == nil || !td.Annotations.IsReadOnly() {
				return protocol.ToolDef{}, fmt.Errorf("code mode security guard: tool %q (group=%q) is not marked readOnlyHint=true and is hard-blocked", toolName, group)
			}
			if td.Annotations.IsDestructive() {
				return protocol.ToolDef{}, fmt.Errorf("code mode security guard: destructive tool %q is hard-blocked", toolName)
			}
			return td, nil
		}
	}
	return protocol.ToolDef{}, fmt.Errorf("code mode: unknown tool %q (group=%q)", toolName, group)
}

func run(ctx context.Context, execHost Executor, lang, script string, timeout time.Duration, maxCalls int, parentCall protocol.ToolCallPayload, trace protocol.TraceContext) (map[string]any, error) {
	tmpDir, err := os.MkdirTemp("", "mcp-exec-*")
	if err != nil {
		return nil, fmt.Errorf("create code mode temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	_ = os.Chmod(tmpDir, 0700)

	sockPath := filepath.Join(tmpDir, "mcp.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix socket: %w", err)
	}
	_ = os.Chmod(sockPath, 0600)

	var callCounter atomic.Int64
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	execOne := func(callCtx context.Context, toolName, group string, args map[string]any) map[string]any {
		if int(callCounter.Add(1)) > maxCalls {
			return map[string]any{"isError": true, "error": fmt.Sprintf("code mode max_calls limit (%d) exceeded", maxCalls)}
		}
		if _, err := isToolAllowed(execHost, toolName, group); err != nil {
			return map[string]any{"isError": true, "error": err.Error()}
		}
		subCall := protocol.ToolCallPayload{
			Tool:            toolName,
			Group:           group,
			Arguments:       args,
			CallerSub:       parentCall.CallerSub,
			DelegationToken: parentCall.DelegationToken,
			WorkDir:         parentCall.WorkDir,
			AllowedPaths:    parentCall.AllowedPaths,
			BlockedPaths:    parentCall.BlockedPaths,
		}
		res := execHost.ExecuteTool(callCtx, subCall, trace.Child())
		if res.InputRequired != nil {
			return map[string]any{"isError": true, "error": "code mode security guard: tool requires human confirmation (MRTR) and is blocked"}
		}
		return map[string]any{
			"isError":           res.IsError,
			"content":           res.Content,
			"structuredContent": res.StructuredContent,
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/list_tools", func(w http.ResponseWriter, r *http.Request) {
		groupFilter := strings.TrimSpace(r.URL.Query().Get("group"))
		all := execHost.AllTools()
		allowed := make([]map[string]any, 0, len(all))
		for _, td := range all {
			if groupFilter != "" && td.Group != groupFilter {
				continue
			}
			if _, err := isToolAllowed(execHost, td.Name, td.Group); err != nil {
				continue
			}
			allowed = append(allowed, map[string]any{
				"name":        td.Name,
				"group":       td.Group,
				"description": td.Description,
				"inputSchema": td.InputSchema,
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"tools": allowed})
	})

	mux.HandleFunc("/call", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Tool      string         `json:"tool"`
			Group     string         `json:"group"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"isError": true, "error": "invalid json"})
			return
		}
		out := execOne(r.Context(), req.Tool, req.Group, req.Arguments)
		w.Header().Set("Content-Type", "application/json")
		if out["isError"] == true && out["error"] != nil {
			w.WriteHeader(http.StatusForbidden)
		}
		_ = json.NewEncoder(w).Encode(out)
	})

	mux.HandleFunc("/call_many", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Calls []struct {
				Tool      string         `json:"tool"`
				Group     string         `json:"group"`
				Arguments map[string]any `json:"arguments"`
			} `json:"calls"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"isError": true, "error": "invalid json"})
			return
		}
		results := make([]map[string]any, len(req.Calls))
		var wg sync.WaitGroup
		for i, c := range req.Calls {
			wg.Add(1)
			go func(idx int, tool, group string, args map[string]any) {
				defer wg.Done()
				results[idx] = execOne(r.Context(), tool, group, args)
			}(i, c.Tool, c.Group, c.Arguments)
		}
		wg.Wait()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	})

	httpSrv := &http.Server{Handler: mux}
	go func() { _ = httpSrv.Serve(ln) }()
	defer func() {
		_ = httpSrv.Close()
		_ = ln.Close()
	}()

	var cmd *exec.Cmd
	switch lang {
	case "python":
		helperPath := filepath.Join(tmpDir, "mcp.py")
		if err := os.WriteFile(helperPath, []byte(pythonMCPHelper), 0600); err != nil {
			return nil, err
		}
		scriptPath := filepath.Join(tmpDir, "user_script.py")
		wrapper := fmt.Sprintf("import sys\nsys.path.insert(0, %q)\nimport mcp\n", tmpDir) + script + "\n"
		if err := os.WriteFile(scriptPath, []byte(wrapper), 0600); err != nil {
			return nil, err
		}
		pyBin := "python3"
		if _, err := exec.LookPath(pyBin); err != nil {
			pyBin = "python"
		}
		cmd = exec.Command(pyBin, "-I", scriptPath)
		cmd.Env = append(safeSubprocessEnv(), "MCP_EXEC_SOCK="+sockPath)

	case "node":
		helperPath := filepath.Join(tmpDir, "mcp_helper.js")
		if err := os.WriteFile(helperPath, []byte(nodeMCPHelper), 0600); err != nil {
			return nil, err
		}
		scriptPath := filepath.Join(tmpDir, "user_script.js")
		wrapper := "const mcp = require(" + fmt.Sprintf("%q", helperPath) + ");\n(async () => {\n" + script + "\n})().catch(e => { console.error(e && e.stack ? e.stack : String(e)); process.exit(1); });\n"
		if err := os.WriteFile(scriptPath, []byte(wrapper), 0600); err != nil {
			return nil, err
		}
		cmd = exec.Command("node", scriptPath)
		cmd.Env = append(safeSubprocessEnv(), "MCP_EXEC_SOCK="+sockPath)
	}

	if parentCall.WorkDir != "" {
		cmd.Dir = parentCall.WorkDir
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = bash.NewLimitedWriter(&stdoutBuf, bash.MaxSyncOutputBytes)
	cmd.Stderr = bash.NewLimitedWriter(&stderrBuf, bash.MaxSyncOutputBytes)

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start %s runtime: %w", lang, err)
	}
	pgid := cmd.Process.Pid
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	var waitErr error
	timedOut := false
	select {
	case waitErr = <-waitCh:
	case <-runCtx.Done():
		timedOut = errors.Is(runCtx.Err(), context.DeadlineExceeded)
		_ = bash.KillProcessGroup(pgid)
		waitErr = <-waitCh
	}

	exitCode := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return map[string]any{
		"language":  lang,
		"exit_code": exitCode,
		"timed_out": timedOut,
		"sub_calls": callCounter.Load(),
		"stdout":    stdoutBuf.String(),
		"stderr":    stderrBuf.String(),
	}, nil
}

func safeSubprocessEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "HUB_KEY=") || strings.HasPrefix(kv, "MCP_TUNNEL_") {
			continue
		}
		env = append(env, kv)
	}
	return env
}

func stringArg(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}

func errorResult(msg string) protocol.ToolResultPayload {
	return protocol.ToolResultPayload{
		Content: []protocol.ContentBlock{{Type: "text", Text: msg}},
		IsError: true,
	}
}

const pythonMCPHelper = `import http.client
import json
import os
import socket
import urllib.parse

_SOCK = os.environ["MCP_EXEC_SOCK"]

class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, sock_path):
        super().__init__("localhost")
        self._sock_path = sock_path
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(self._sock_path)

def _req(method, path, body=None):
    conn = _UnixHTTPConnection(_SOCK)
    headers = {"Content-Type": "application/json"}
    data = json.dumps(body).encode("utf-8") if body is not None else None
    conn.request(method, path, body=data, headers=headers)
    resp = conn.getresponse()
    raw = resp.read().decode("utf-8")
    conn.close()
    parsed = json.loads(raw) if raw else {}
    if resp.status >= 400:
        raise RuntimeError(parsed.get("error") or f"HTTP {resp.status}")
    return parsed

def list_tools(group=None):
    q = f"?group={urllib.parse.quote(group)}" if group else ""
    return _req("GET", "/list_tools" + q).get("tools", [])

def call(tool, arguments=None, group=""):
    return _req("POST", "/call", {"tool": tool, "group": group or "", "arguments": arguments or {}})

def call_many(calls):
    norm = []
    for c in calls:
        norm.append({
            "tool": c["tool"],
            "group": c.get("group", ""),
            "arguments": c.get("arguments", {}),
        })
    return _req("POST", "/call_many", {"calls": norm}).get("results", [])
`

const nodeMCPHelper = `const http = require("http");
const SOCK = process.env.MCP_EXEC_SOCK;

function req(method, path, body) {
  return new Promise((resolve, reject) => {
    const payload = body !== undefined ? Buffer.from(JSON.stringify(body), "utf8") : null;
    const opts = {
      socketPath: SOCK,
      path,
      method,
      headers: payload ? { "Content-Type": "application/json", "Content-Length": payload.length } : {}
    };
    const r = http.request(opts, (res) => {
      let data = "";
      res.on("data", (chunk) => { data += chunk; });
      res.on("end", () => {
        let parsed = {};
        try { parsed = data ? JSON.parse(data) : {}; } catch (e) {}
        if (res.statusCode >= 400) {
          return reject(new Error(parsed.error || ("HTTP " + res.statusCode)));
        }
        resolve(parsed);
      });
    });
    r.on("error", reject);
    if (payload) r.write(payload);
    r.end();
  });
}

module.exports = {
  async list_tools(group) {
    const q = group ? ("?group=" + encodeURIComponent(group)) : "";
    const res = await req("GET", "/list_tools" + q);
    return res.tools || [];
  },
  async call(tool, argumentsObj, group) {
    return await req("POST", "/call", { tool, group: group || "", arguments: argumentsObj || {} });
  },
  async call_many(calls) {
    const norm = calls.map(c => ({ tool: c.tool, group: c.group || "", arguments: c.arguments || {} }));
    const res = await req("POST", "/call_many", { calls: norm });
    return res.results || [];
  }
};
`
