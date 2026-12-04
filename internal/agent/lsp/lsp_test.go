package lsp

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mcp-tunnel/mcp-tunnel/pkg/protocol"
)

const mockLSPPy = `import json, sys, time

SLOW_INIT = "--slow-init" in sys.argv

def read_msg():
    content_len = 0
    while True:
        line = sys.stdin.buffer.readline()
        if not line:
            return None
        s = line.decode("utf-8").strip()
        if s == "":
            break
        if s.lower().startswith("content-length:"):
            content_len = int(s.split(":", 1)[1].strip())
    if content_len <= 0:
        return None
    body = sys.stdin.buffer.read(content_len)
    return json.loads(body.decode("utf-8"))

def write_msg(obj):
    raw = json.dumps(obj).encode("utf-8")
    sys.stdout.buffer.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("utf-8") + raw)
    sys.stdout.buffer.flush()

while True:
    msg = read_msg()
    if msg is None:
        break
    method = msg.get("method")
    mid = msg.get("id")
    params = msg.get("params") or {}
    if method == "initialize":
        if SLOW_INIT:
            time.sleep(2.0)
        write_msg({"jsonrpc": "2.0", "id": mid, "result": {"capabilities": {"hoverProvider": True, "definitionProvider": True}}})
    elif method == "textDocument/didOpen":
        uri = params["textDocument"]["uri"]
        write_msg({"jsonrpc": "2.0", "method": "textDocument/publishDiagnostics", "params": {
            "uri": uri,
            "diagnostics": [{"severity": 2, "message": "mock warning: unused var"}]
        }})
    elif method == "textDocument/documentSymbol":
        write_msg({"jsonrpc": "2.0", "id": mid, "result": [
            {
                "name": "Greet",
                "kind": 12,
                "range": {"start": {"line": 2, "character": 0}, "end": {"line": 4, "character": 1}},
                "selectionRange": {"start": {"line": 2, "character": 5}, "end": {"line": 2, "character": 10}},
            }
        ]})
    elif method == "textDocument/hover":
        write_msg({"jsonrpc": "2.0", "id": mid, "result": {"contents": "func Greet(name string) string"}})
    elif method == "textDocument/definition":
        uri = params["textDocument"]["uri"]
        write_msg({"jsonrpc": "2.0", "id": mid, "result": [{"uri": uri, "range": {"start": {"line": 2, "character": 5}, "end": {"line": 2, "character": 10}}}]})
    elif method == "textDocument/references":
        uri = params["textDocument"]["uri"]
        write_msg({"jsonrpc": "2.0", "id": mid, "result": [{"uri": uri, "range": {"start": {"line": 2, "character": 5}, "end": {"line": 2, "character": 10}}}]})
    elif method == "textDocument/diagnostic":
        write_msg({"jsonrpc": "2.0", "id": mid, "result": {"kind": "full", "items": [{"severity": 2, "message": "mock pull diagnostic"}]}})
    elif method == "textDocument/rename":
        uri = params["textDocument"]["uri"]
        new_name = params["newName"]
        write_msg({"jsonrpc": "2.0", "id": mid, "result": {"changes": {
            uri: [{"range": {"start": {"line": 2, "character": 5}, "end": {"line": 2, "character": 10}}, "newText": new_name}]
        }}})
    elif method == "textDocument/formatting":
        write_msg({"jsonrpc": "2.0", "id": mid, "result": []})
    elif mid is not None:
        write_msg({"jsonrpc": "2.0", "id": mid, "result": None})
`

func TestLSPToolsNavigateDiagnoseRefactorAndColdStartBudget(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 required for mock LSP server")
	}

	ws := t.TempDir()
	mockScript := filepath.Join(ws, "mock_lsp.py")
	if err := os.WriteFile(mockScript, []byte(mockLSPPy), 0600); err != nil {
		t.Fatalf("write mock_lsp.py: %v", err)
	}
	goFile := filepath.Join(ws, "main.go")
	origSrc := "package main\n\nfunc Greet(name string) string {\n\treturn \"hi \" + name\n}\n"
	if err := os.WriteFile(goFile, []byte(origSrc), 0640); err != nil {
		t.Fatalf("write main.go: %v", err)
	}

	mgr := NewManager(3 * time.Second)
	defer mgr.Close()
	mgr.SetServerSpec("go", ServerSpec{Language: "go", Command: "python3", Args: []string{mockScript}})

	var wg sync.WaitGroup
	for _, action := range []string{"hover", "symbol_body", "definition", "references", "find"} {
		wg.Add(1)
		go func(act string) {
			defer wg.Done()
			res := mgr.ExecuteTool(context.Background(), protocol.ToolCallPayload{
				Tool:      "code_navigate",
				Arguments: map[string]any{"action": act, "path": goFile, "symbol": "Greet"},
			}, ws)
			if res.IsError {
				t.Errorf("code_navigate %s failed: %+v", act, res)
			}
			if act == "symbol_body" && !strings.Contains(res.Content[0].Text, "func Greet") {
				t.Errorf("unexpected symbol_body: %s", res.Content[0].Text)
			}
		}(action)
	}
	wg.Wait()

	diag := mgr.ExecuteTool(context.Background(), protocol.ToolCallPayload{
		Tool:      "code_diagnose",
		Arguments: map[string]any{"path": goFile},
	}, ws)
	if diag.IsError || !strings.Contains(diag.Content[0].Text, "mock pull diagnostic") {
		t.Fatalf("code_diagnose failed: %+v", diag)
	}

	ren := mgr.ExecuteTool(context.Background(), protocol.ToolCallPayload{
		Tool:      "code_refactor",
		Arguments: map[string]any{"action": "rename", "path": goFile, "symbol": "Greet", "new_name": "Hello"},
	}, ws)
	if ren.IsError {
		t.Fatalf("code_refactor rename failed: %+v", ren)
	}
	updated, _ := os.ReadFile(goFile)
	if !strings.Contains(string(updated), "func Hello(name string)") {
		t.Fatalf("expected Greet renamed to Hello, got:\n%s", updated)
	}
	st, _ := os.Stat(goFile)
	if st.Mode().Perm() != 0640 {
		t.Fatalf("expected file mode 0640 preserved after rename, got %04o", st.Mode().Perm())
	}

	slowMgr := NewManager(200 * time.Millisecond)
	defer slowMgr.Close()
	slowMgr.SetServerSpec("python", ServerSpec{Language: "python", Command: "python3", Args: []string{mockScript, "--slow-init"}})
	pyFile := filepath.Join(ws, "app.py")
	_ = os.WriteFile(pyFile, []byte("def x(): pass\n"), 0644)

	start := time.Now()
	_, err := slowMgr.Navigate(context.Background(), protocol.ToolCallPayload{
		Arguments: map[string]any{"action": "find", "path": pyFile},
	}, ws)
	elapsed := time.Since(start)
	if err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatalf("expected cold-start budget timeout error, got err=%v", err)
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("cold-start budget did not bound latency: took %s", elapsed)
	}
}
