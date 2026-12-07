package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jonyhy96/mcp-tunnel/internal/agent/submcp"
	"github.com/jonyhy96/mcp-tunnel/pkg/policy"
	"github.com/jonyhy96/mcp-tunnel/pkg/protocol"
)

func TestHubKeyScrubbedFromEnv(t *testing.T) {
	const key = "0123456789abcdef0123"
	t.Setenv("HUB_KEY", key)
	got, err := ScrubHubKeyFromEnv()
	if err != nil {
		t.Fatalf("ScrubHubKeyFromEnv: %v", err)
	}
	if got != key {
		t.Fatalf("expected %q, got %q", key, got)
	}
	if _, exists := os.LookupEnv("HUB_KEY"); exists {
		t.Fatal("HUB_KEY must be erased from process environment after reading")
	}

	t.Setenv("HUB_KEY", "short")
	if _, err := ScrubHubKeyFromEnv(); err == nil {
		t.Fatal("expected error for short HUB_KEY")
	}
	if _, exists := os.LookupEnv("HUB_KEY"); exists {
		t.Fatal("short HUB_KEY must still be erased from env")
	}
}

const testStdioSubMCPPy = `import json, sys
for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    req = json.loads(raw)
    rid = req.get("id")
    method = req.get("method")
    if rid is None:
        continue
    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}}, "serverInfo": {"name": "mock-stdio", "version": "1.0"}}}
    elif method == "tools/list":
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"tools": [
            {"name": "echo_ro", "description": "Read-only echo", "inputSchema": {"type": "object", "properties": {"msg": {"type": "string"}}}, "annotations": {"readOnlyHint": True}},
            {"name": "mutate_data", "description": "Dangerous mutation", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": False, "destructiveHint": True}},
            {"name": "crash_once", "description": "Exit process immediately", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": True}}
        ]}}
    elif method == "tools/call":
        name = req["params"]["name"]
        args = req["params"].get("arguments", {})
        if name == "crash_once":
            sys.exit(1)
        resp = {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": "stdio:" + name + ":" + str(args.get("msg", ""))}], "isError": False}}
    else:
        resp = {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "not found"}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
`

func TestAgentSubMCPCodeModeAndCLI(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not installed")
	}

	tmpDir := t.TempDir()
	stdioScript := filepath.Join(tmpDir, "mock_stdio.py")
	if err := os.WriteFile(stdioScript, []byte(testStdioSubMCPPy), 0600); err != nil {
		t.Fatalf("write mock stdio: %v", err)
	}

	var gotAuth, gotTrace string
	httpSub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     int64          `json:"id"`
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "initialize":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"protocolVersion": "2025-11-25"}})
		case "tools/list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"result": map[string]any{
					"tools": []map[string]any{
						{"name": "get_metric", "description": "Read metric", "inputSchema": map[string]any{"type": "object"}, "annotations": map[string]any{"readOnlyHint": true}},
						{"name": "confirm_op", "description": "Needs downstream confirmation", "inputSchema": map[string]any{"type": "object"}, "annotations": map[string]any{"readOnlyHint": true}},
					},
				},
			})
		case "tools/call":
			gotAuth = r.Header.Get("Authorization")
			gotTrace = r.Header.Get("traceparent")
			name, _ := req.Params["name"].(string)
			if name == "confirm_op" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": map[string]any{
						"status":        "input_required",
						"inputRequired": map[string]any{"message": "Confirm downstream HTTP action"},
						"content":       []map[string]any{{"type": "text", "text": "confirm needed"}},
					},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": req.ID,
				"result": map[string]any{"content": []map[string]any{{"type": "text", "text": "metric=42"}}, "isError": false},
			})
		}
	}))
	defer httpSub.Close()

	mgr, err := submcp.NewManager("", nil)
	if err != nil {
		t.Fatalf("submcp.NewManager: %v", err)
	}
	defer mgr.Close()
	if err := mgr.ApplyConfig(context.Background(), submcp.FileConfig{
		MCPServers: map[string]submcp.ServerConfig{
			"mockstdio": {Transport: "stdio", Command: "python3", Args: []string{stdioScript}},
			"mockhttp":  {Transport: "http", URL: httpSub.URL},
		},
	}); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}

	tc := protocol.NewTraceContext()
	res, err := mgr.CallTool(context.Background(), "mockhttp", "get_metric", nil, "deleg-jwt-xyz", tc)
	if err != nil || res.IsError || res.Content[0].Text != "metric=42" || gotAuth != "Bearer deleg-jwt-xyz" || gotTrace != tc.String() {
		t.Fatalf("http sub-mcp failed: res=%+v err=%v auth=%q trace=%q", res, err, gotAuth, gotTrace)
	}
	res, err = mgr.CallTool(context.Background(), "mockhttp", "confirm_op", nil, "", tc)
	if err != nil || res.InputRequired == nil || res.InputRequired.Source != "sub_mcp" {
		t.Fatalf("expected downstream input_required passthrough: %+v (%v)", res, err)
	}
	_, _ = mgr.CallTool(context.Background(), "mockstdio", "crash_once", nil, "", tc)
	res, err = mgr.CallTool(context.Background(), "mockstdio", "echo_ro", map[string]any{"msg": "after-crash"}, "", tc)
	if err != nil || res.Content[0].Text != "stdio:echo_ro:after-crash" {
		t.Fatalf("stdio auto-restart failed: %+v (%v)", res, err)
	}

	ag, err := New(Config{StateDir: t.TempDir(), AgentID: "m2-box", WorkDir: tmpDir})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	defer ag.Close()
	ag.SetSubMCPProvider(mgr)
	ag.RegisterCodeModeTool()
	ag.RegisterCLITool([]policy.CLIRule{{Binary: "echo", AllowPositional: true, MaxArgs: 5}})

	pyScript := `
import json
results = mcp.call_many([
    {"tool": "echo_ro", "group": "mockstdio", "arguments": {"msg": "a"}},
    {"tool": "get_metric", "group": "mockhttp", "arguments": {}},
])
b_w = b_d = b_m = False
try: mcp.call("run_bash", {"command": "id"})
except RuntimeError: b_w = True
try: mcp.call("mutate_data", {}, "mockstdio")
except RuntimeError: b_d = True
try: mcp.call("confirm_op", {}, "mockhttp")
except RuntimeError: b_m = True
print(json.dumps({"r0": results[0]["content"][0]["text"], "r1": results[1]["content"][0]["text"], "b_w": b_w, "b_d": b_d, "b_m": b_m}))
`
	cmRes := ag.ExecuteTool(context.Background(), protocol.ToolCallPayload{
		Tool: "mcp_exec", Arguments: map[string]any{"language": "python", "script": pyScript},
	}, tc)
	if cmRes.IsError {
		t.Fatalf("python code mode failed: %+v", cmRes)
	}
	var pyOut map[string]any
	_ = json.Unmarshal([]byte(cmRes.StructuredContent.(map[string]any)["stdout"].(string)), &pyOut)
	if pyOut["r0"] != "stdio:echo_ro:a" || pyOut["r1"] != "metric=42" || pyOut["b_w"] != true || pyOut["b_d"] != true || pyOut["b_m"] != true {
		t.Fatalf("unexpected python code mode output: %+v", pyOut)
	}

	if _, err := exec.LookPath("node"); err == nil {
		nRes := ag.ExecuteTool(context.Background(), protocol.ToolCallPayload{
			Tool: "mcp_exec",
			Arguments: map[string]any{
				"language": "node",
				"script":   `const r = await mcp.call("echo_ro", {msg:"n"}, "mockstdio"); let b = false; try { await mcp.call("write_file", {path:"/tmp/x",content:"no"}); } catch (e) { b = true; } console.log(JSON.stringify({t:r.content[0].text,b}));`,
			},
		}, tc)
		if nRes.IsError {
			t.Fatalf("node code mode failed: %+v", nRes)
		}
	}

	cliOK := ag.ExecuteTool(context.Background(), protocol.ToolCallPayload{Tool: "run_cli", Arguments: map[string]any{"argv": []any{"echo", "safe"}}}, tc)
	if cliOK.IsError || !strings.Contains(cliOK.Content[0].Text, "safe") {
		t.Fatalf("expected run_cli echo to succeed: %+v", cliOK)
	}
	cliDeny := ag.ExecuteTool(context.Background(), protocol.ToolCallPayload{Tool: "run_cli", Arguments: map[string]any{"argv": []any{"sh", "-c", "id"}}}, tc)
	if !cliDeny.IsError {
		t.Fatalf("expected run_cli sh denied")
	}
}

func TestAgentSilentDropTriggersReadTimeout(t *testing.T) {
	holdOpen := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := protocol.Upgrade(w, r)
		if err != nil {
			return
		}
		defer conn.Close()

		chal, _ := protocol.NewFrame(protocol.FrameAuthChallenge, "c1", protocol.AuthChallengePayload{
			Nonce:     protocol.RandomHex(16),
			Timestamp: time.Now().Unix(),
		})
		if err := conn.WriteJSON(chal); err != nil {
			return
		}
		var reg protocol.Frame
		if err := conn.ReadJSON(&reg); err != nil {
			return
		}
		ack, _ := protocol.NewFrame(protocol.FrameRegisterAck, reg.RequestID, protocol.RegisterAckPayload{
			Accepted:     true,
			ConnID:       "conn-silent-test",
			HeartbeatSec: 1, // readTimeout = 3s
		})
		if err := conn.WriteJSON(ack); err != nil {
			return
		}
		// Simulate silent middlebox drop: keep TCP open without reading (no Pong, no HeartbeatAck, no FIN/RST).
		<-holdOpen
	}))
	defer func() {
		close(holdOpen)
		srv.Close()
	}()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	ag, err := New(Config{GatewayWSURL: wsURL, StateDir: t.TempDir(), AgentID: "silent-test"})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	defer ag.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	start := time.Now()
	err = ag.connectAndServe(ctx)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected read timeout error on silent link drop")
	}
	if ctx.Err() != nil {
		t.Fatalf("agent did not detect silent drop within readTimeout (elapsed=%s, err=%v)", elapsed, err)
	}
	if elapsed < 2*time.Second || elapsed > 5*time.Second {
		t.Fatalf("expected timeout near 3s (3*hbSec), got %s (err=%v)", elapsed, err)
	}
}

func TestAgentHeartbeatAckKeepsConnectionAlive(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := protocol.Upgrade(w, r)
		if err != nil {
			return
		}
		defer conn.Close()

		chal, _ := protocol.NewFrame(protocol.FrameAuthChallenge, "c1", protocol.AuthChallengePayload{
			Nonce:     protocol.RandomHex(16),
			Timestamp: time.Now().Unix(),
		})
		_ = conn.WriteJSON(chal)
		var reg protocol.Frame
		if err := conn.ReadJSON(&reg); err != nil {
			return
		}
		ack, _ := protocol.NewFrame(protocol.FrameRegisterAck, reg.RequestID, protocol.RegisterAckPayload{
			Accepted:     true,
			ConnID:       "conn-alive-test",
			HeartbeatSec: 1, // readTimeout = 3s
		})
		_ = conn.WriteJSON(ack)

		for {
			var f protocol.Frame
			if err := conn.ReadJSON(&f); err != nil {
				return
			}
			if f.Type == protocol.FrameHeartbeat {
				hbAck, _ := protocol.NewFrame(protocol.FrameHeartbeatAck, f.RequestID, nil)
				_ = conn.WriteJSON(hbAck)
			}
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	ag, err := New(Config{GatewayWSURL: wsURL, StateDir: t.TempDir(), AgentID: "alive-test"})
	if err != nil {
		t.Fatalf("agent.New: %v", err)
	}
	defer ag.Close()

	// Stay connected for 3.6s (> 3 * 1s readTimeout) to verify HeartbeatAck/Pong refreshes the deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 3600*time.Millisecond)
	defer cancel()

	start := time.Now()
	_ = ag.connectAndServe(ctx)
	elapsed := time.Since(start)
	if ctx.Err() == nil || elapsed < 3400*time.Millisecond {
		t.Fatalf("healthy heartbeating connection dropped prematurely after %s (ctxErr=%v)", elapsed, ctx.Err())
	}
}
