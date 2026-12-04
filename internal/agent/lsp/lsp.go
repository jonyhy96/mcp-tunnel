package lsp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mcp-tunnel/mcp-tunnel/internal/agent/files"
	"github.com/mcp-tunnel/mcp-tunnel/pkg/protocol"
)

const DefaultColdStartBudget = 8 * time.Second

// ServerSpec defines how to launch a language server for a language family.
type ServerSpec struct {
	Language string
	Command  string
	Args     []string
}

// Manager manages language server processes with cold-start timeout budgets
// and concurrency-safe JSON-RPC multiplexing.
type Manager struct {
	coldStartBudget time.Duration
	specs           map[string][]ServerSpec

	mu      sync.Mutex
	clients map[string]*lspClient
}

// NewManager returns a Manager configured for Go (gopls), TS/JS (vtsls / typescript-language-server),
// and Python (pyright-langserver).
func NewManager(coldStartBudget time.Duration) *Manager {
	if coldStartBudget <= 0 {
		coldStartBudget = DefaultColdStartBudget
	}
	return &Manager{
		coldStartBudget: coldStartBudget,
		specs: map[string][]ServerSpec{
			"go":         {{Language: "go", Command: "gopls", Args: []string{"serve"}}},
			"typescript": {{Language: "typescript", Command: "vtsls", Args: []string{"--stdio"}}, {Language: "typescript", Command: "typescript-language-server", Args: []string{"--stdio"}}},
			"python":     {{Language: "python", Command: "pyright-langserver", Args: []string{"--stdio"}}},
		},
		clients: make(map[string]*lspClient),
	}
}

// SetServerSpec overrides the launch command for a language.
func (m *Manager) SetServerSpec(lang string, specs ...ServerSpec) {
	m.mu.Lock()
	m.specs[lang] = specs
	m.mu.Unlock()
}

// Close shuts down all running language server processes.
func (m *Manager) Close() {
	m.mu.Lock()
	clients := m.clients
	m.clients = make(map[string]*lspClient)
	m.mu.Unlock()
	for _, c := range clients {
		c.close()
	}
}

// ToolDefs returns the MCP tool definitions for code_navigate, code_diagnose, and code_refactor.
func ToolDefs() []protocol.ToolDef {
	return []protocol.ToolDef{
		{
			Name:        "code_navigate",
			Description: "Semantic code navigation via LSP: find, references, implementations, definition, symbol_body, hover. Supports locating by symbol name or line/character.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":    map[string]any{"type": "string", "enum": []string{"find", "references", "implementations", "definition", "symbol_body", "hover"}},
					"path":      map[string]any{"type": "string", "description": "Source file path (required except workspace find)."},
					"workspace": map[string]any{"type": "string", "description": "Workspace root directory."},
					"symbol":    map[string]any{"type": "string", "description": "Symbol name to locate automatically."},
					"line":      map[string]any{"type": "integer", "description": "0-based line index (optional if symbol given)."},
					"character": map[string]any{"type": "integer", "description": "0-based character offset."},
					"language":  map[string]any{"type": "string", "description": "Optional explicit language (go, typescript, python)."},
				},
				"required": []string{"action"},
			},
			Annotations: &protocol.ToolAnnotations{ReadOnlyHint: protocol.BoolPtr(true)},
		},
		{
			Name:        "code_diagnose",
			Description: "Collect compiler/type diagnostics for a single file or workspace via LSP.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":      map[string]any{"type": "string", "description": "File path to diagnose (optional for workspace)."},
					"workspace": map[string]any{"type": "string", "description": "Workspace root directory."},
					"language":  map[string]any{"type": "string", "description": "Language when diagnosing workspace without path."},
				},
			},
			Annotations: &protocol.ToolAnnotations{ReadOnlyHint: protocol.BoolPtr(true)},
		},
		{
			Name:        "code_refactor",
			Description: "Semantic code refactoring via LSP: rename, edit_symbol, format, code_action.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"action":    map[string]any{"type": "string", "enum": []string{"rename", "edit_symbol", "format", "code_action"}},
					"path":      map[string]any{"type": "string"},
					"workspace": map[string]any{"type": "string"},
					"symbol":    map[string]any{"type": "string", "description": "Symbol name to rename or edit."},
					"new_name":  map[string]any{"type": "string", "description": "New identifier name (for rename)."},
					"new_body":  map[string]any{"type": "string", "description": "Replacement source code (for edit_symbol)."},
					"line":      map[string]any{"type": "integer"},
					"character": map[string]any{"type": "integer"},
				},
				"required": []string{"action", "path"},
			},
			Annotations: &protocol.ToolAnnotations{ReadOnlyHint: protocol.BoolPtr(false)},
		},
	}
}

// ExecuteTool dispatches code_navigate, code_diagnose, or code_refactor.
func (m *Manager) ExecuteTool(ctx context.Context, call protocol.ToolCallPayload, defaultWorkDir string) protocol.ToolResultPayload {
	var (
		res map[string]any
		err error
	)
	switch call.Tool {
	case "code_navigate":
		res, err = m.Navigate(ctx, call, defaultWorkDir)
	case "code_diagnose":
		res, err = m.Diagnose(ctx, call, defaultWorkDir)
	case "code_refactor":
		res, err = m.Refactor(ctx, call, defaultWorkDir)
	default:
		err = fmt.Errorf("unknown lsp tool %q", call.Tool)
	}
	if err != nil {
		return protocol.ToolResultPayload{
			Content: []protocol.ContentBlock{{Type: "text", Text: err.Error()}},
			IsError: true,
		}
	}
	b, _ := json.MarshalIndent(res, "", "  ")
	return protocol.ToolResultPayload{
		Content:           []protocol.ContentBlock{{Type: "text", Text: string(b)}},
		StructuredContent: res,
	}
}

func detectLanguage(filePath string) string {
	switch strings.ToLower(filepath.Ext(filePath)) {
	case ".go":
		return "go"
	case ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs":
		return "typescript"
	case ".py":
		return "python"
	default:
		return ""
	}
}

func (m *Manager) getOrStartClient(ctx context.Context, lang, rootDir string) (*lspClient, error) {
	if lang == "" {
		return nil, errors.New("unsupported file language for LSP (supported: .go, .ts/.js, .py)")
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return nil, err
	}
	key := lang + "|" + absRoot

	m.mu.Lock()
	if existing, ok := m.clients[key]; ok {
		m.mu.Unlock()
		if err := existing.waitReady(ctx, m.coldStartBudget); err != nil {
			return nil, err
		}
		return existing, nil
	}
	candidates := m.specs[lang]
	var chosen *ServerSpec
	for i := range candidates {
		if _, err := exec.LookPath(candidates[i].Command); err == nil {
			chosen = &candidates[i]
			break
		}
	}
	if chosen == nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("no LSP server binary installed for %s", lang)
	}
	cl := newLSPClient(*chosen, absRoot)
	m.clients[key] = cl
	m.mu.Unlock()

	if err := cl.start(m.coldStartBudget); err != nil {
		m.mu.Lock()
		if m.clients[key] == cl {
			delete(m.clients, key)
		}
		m.mu.Unlock()
		cl.close()
		return nil, err
	}
	if err := cl.waitReady(ctx, m.coldStartBudget); err != nil {
		return nil, err
	}
	return cl, nil
}

type lspMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int64          `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error,omitempty"`
}

type lspClient struct {
	spec    ServerSpec
	rootDir string

	writeMu sync.Mutex
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	nextID  atomic.Int64

	pendMu  sync.Mutex
	pending map[int64]chan lspMessage

	diagMu      sync.RWMutex
	diagnostics map[string][]map[string]any

	openMu   sync.Mutex
	openDocs map[string]int

	readyCh  chan struct{}
	readyErr error
	onceInit sync.Once
	closed   atomic.Bool
}

func newLSPClient(spec ServerSpec, rootDir string) *lspClient {
	return &lspClient{
		spec:        spec,
		rootDir:     rootDir,
		pending:     make(map[int64]chan lspMessage),
		diagnostics: make(map[string][]map[string]any),
		openDocs:    make(map[string]int),
		readyCh:     make(chan struct{}),
	}
}

func (c *lspClient) start(budget time.Duration) error {
	cmd := exec.Command(c.spec.Command, c.spec.Args...)
	cmd.Dir = c.rootDir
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
		return fmt.Errorf("start lsp %s: %w", c.spec.Command, err)
	}
	c.cmd = cmd
	c.stdin = stdin

	go c.readLoop(bufio.NewReaderSize(stdout, 64*1024))

	go func() {
		defer c.onceInit.Do(func() { close(c.readyCh) })
		initCtx, cancel := context.WithTimeout(context.Background(), budget)
		defer cancel()
		_, err := c.call(initCtx, "initialize", map[string]any{
			"processId": os.Getpid(),
			"rootUri":   fileURI(c.rootDir),
			"capabilities": map[string]any{
				"textDocument": map[string]any{
					"documentSymbol":     map[string]any{"hierarchicalDocumentSymbolSupport": true},
					"publishDiagnostics": map[string]any{},
					"rename":             map[string]any{"prepareSupport": false},
					"formatting":         map[string]any{},
					"codeAction":         map[string]any{},
				},
				"workspace": map[string]any{"symbol": map[string]any{}},
			},
		})
		if err != nil {
			c.readyErr = fmt.Errorf("lsp cold-start initialize exceeded budget (%s): %w", budget, err)
			c.close()
			return
		}
		_ = c.notify("initialized", map[string]any{})
	}()

	return nil
}

func (c *lspClient) waitReady(ctx context.Context, budget time.Duration) error {
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case <-c.readyCh:
		return c.readyErr
	case <-timer.C:
		return fmt.Errorf("lsp %s cold-start timeout budget (%s) exceeded", c.spec.Command, budget)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *lspClient) close() {
	if !c.closed.CompareAndSwap(false, true) {
		return
	}
	c.writeMu.Lock()
	if c.stdin != nil {
		_ = c.stdin.Close()
	}
	c.writeMu.Unlock()
	if c.cmd != nil && c.cmd.Process != nil {
		_ = c.cmd.Process.Kill()
		_ = c.cmd.Wait()
	}
	c.pendMu.Lock()
	for id, ch := range c.pending {
		close(ch)
		delete(c.pending, id)
	}
	c.pendMu.Unlock()
}

func (c *lspClient) readLoop(br *bufio.Reader) {
	defer c.close()
	for {
		contentLen := -1
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimRight(line, "\r\n")
			if line == "" {
				break
			}
			if strings.HasPrefix(strings.ToLower(line), "content-length:") {
				v := strings.TrimSpace(line[len("content-length:"):])
				if n, err := strconv.Atoi(v); err == nil {
					contentLen = n
				}
			}
		}
		if contentLen <= 0 || contentLen > 32*1024*1024 {
			continue
		}
		body := make([]byte, contentLen)
		if _, err := io.ReadFull(br, body); err != nil {
			return
		}
		var msg lspMessage
		if err := json.Unmarshal(body, &msg); err != nil {
			continue
		}
		if msg.ID != nil && msg.Method == "" {
			c.pendMu.Lock()
			ch, ok := c.pending[*msg.ID]
			if ok {
				delete(c.pending, *msg.ID)
			}
			c.pendMu.Unlock()
			if ok {
				ch <- msg
				close(ch)
			}
		} else if msg.Method == "textDocument/publishDiagnostics" {
			var p struct {
				URI         string           `json:"uri"`
				Diagnostics []map[string]any `json:"diagnostics"`
			}
			if json.Unmarshal(msg.Params, &p) == nil && p.URI != "" {
				c.diagMu.Lock()
				c.diagnostics[p.URI] = p.Diagnostics
				c.diagMu.Unlock()
			}
		}
	}
}

func (c *lspClient) sendRaw(v any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "Content-Length: %d\r\n\r\n", len(body))
	buf.Write(body)

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() || c.stdin == nil {
		return errors.New("lsp client closed")
	}
	_, err = c.stdin.Write(buf.Bytes())
	return err
}

func (c *lspClient) notify(method string, params any) error {
	raw, _ := json.Marshal(params)
	return c.sendRaw(lspMessage{JSONRPC: "2.0", Method: method, Params: raw})
}

func (c *lspClient) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := c.nextID.Add(1)
	raw, _ := json.Marshal(params)
	ch := make(chan lspMessage, 1)

	c.pendMu.Lock()
	if c.closed.Load() {
		c.pendMu.Unlock()
		return nil, errors.New("lsp client closed")
	}
	c.pending[id] = ch
	c.pendMu.Unlock()

	if err := c.sendRaw(lspMessage{JSONRPC: "2.0", ID: &id, Method: method, Params: raw}); err != nil {
		c.pendMu.Lock()
		delete(c.pending, id)
		c.pendMu.Unlock()
		return nil, err
	}

	select {
	case resp, ok := <-ch:
		if !ok {
			return nil, errors.New("lsp server exited")
		}
		if resp.Error != nil {
			return nil, fmt.Errorf("lsp error (%d): %s", resp.Error.Code, resp.Error.Message)
		}
		return resp.Result, nil
	case <-ctx.Done():
		c.pendMu.Lock()
		delete(c.pending, id)
		c.pendMu.Unlock()
		return nil, ctx.Err()
	}
}

func (c *lspClient) ensureOpen(filePath string) (string, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return "", err
	}
	uri := fileURI(filePath)
	c.openMu.Lock()
	ver := c.openDocs[uri]
	if ver == 0 {
		c.openDocs[uri] = 1
		c.openMu.Unlock()
		_ = c.notify("textDocument/didOpen", map[string]any{
			"textDocument": map[string]any{
				"uri":        uri,
				"languageId": c.spec.Language,
				"version":    1,
				"text":       string(data),
			},
		})
		return uri, nil
	}
	ver++
	c.openDocs[uri] = ver
	c.openMu.Unlock()
	_ = c.notify("textDocument/didChange", map[string]any{
		"textDocument":   map[string]any{"uri": uri, "version": ver},
		"contentChanges": []map[string]any{{"text": string(data)}},
	})
	return uri, nil
}

type lspRange struct {
	Start struct {
		Line      int `json:"line"`
		Character int `json:"character"`
	} `json:"start"`
	End struct {
		Line      int `json:"line"`
		Character int `json:"character"`
	} `json:"end"`
}

type lspSymbol struct {
	Name           string   `json:"name"`
	Kind           int      `json:"kind"`
	Range          lspRange `json:"range"`
	SelectionRange lspRange `json:"selectionRange"`
	Location       *struct {
		URI   string   `json:"uri"`
		Range lspRange `json:"range"`
	} `json:"location,omitempty"`
	Children []lspSymbol `json:"children,omitempty"`
}

func resolveContext(call protocol.ToolCallPayload, defaultWorkDir string) (filePath, workspace, lang string, scope files.Scope, err error) {
	scope = files.Scope{
		WorkDir:      call.WorkDir,
		AllowedPaths: call.AllowedPaths,
		BlockedPaths: call.BlockedPaths,
	}
	if scope.WorkDir == "" {
		scope.WorkDir = defaultWorkDir
	}
	rawPath := stringArg(call.Arguments, "path")
	if rawPath != "" {
		filePath, err = files.ResolveScopedPath(rawPath, scope)
		if err != nil {
			return "", "", "", scope, err
		}
	}
	workspace = stringArg(call.Arguments, "workspace")
	if workspace != "" {
		workspace, err = files.ResolveScopedPath(workspace, scope)
		if err != nil {
			return "", "", "", scope, err
		}
	} else if filePath != "" {
		workspace = filepath.Dir(filePath)
	} else if scope.WorkDir != "" {
		workspace = scope.WorkDir
	} else {
		workspace, _ = os.Getwd()
	}

	lang = strings.ToLower(strings.TrimSpace(stringArg(call.Arguments, "language")))
	if lang == "" && filePath != "" {
		lang = detectLanguage(filePath)
	}
	return filePath, workspace, lang, scope, nil
}

func findSymbolInDoc(ctx context.Context, cl *lspClient, uri, symName string) (*lspSymbol, error) {
	raw, err := cl.call(ctx, "textDocument/documentSymbol", map[string]any{
		"textDocument": map[string]any{"uri": uri},
	})
	if err != nil {
		return nil, err
	}
	var syms []lspSymbol
	if err := json.Unmarshal(raw, &syms); err != nil {
		return nil, err
	}
	var search func(list []lspSymbol) *lspSymbol
	search = func(list []lspSymbol) *lspSymbol {
		for i := range list {
			if list[i].Name == symName {
				s := list[i]
				return &s
			}
			if found := search(list[i].Children); found != nil {
				return found
			}
		}
		return nil
	}
	if found := search(syms); found != nil {
		return found, nil
	}
	return nil, fmt.Errorf("symbol %q not found in document", symName)
}

func resolvePosition(ctx context.Context, cl *lspClient, uri string, args map[string]any) (line, char int, sym *lspSymbol, err error) {
	if symName := stringArg(args, "symbol"); symName != "" {
		sym, err = findSymbolInDoc(ctx, cl, uri, symName)
		if err != nil {
			return 0, 0, nil, err
		}
		r := sym.SelectionRange
		if r.Start.Line == 0 && r.End.Line == 0 && sym.Range.End.Line > 0 {
			r = sym.Range
		} else if sym.Location != nil {
			r = sym.Location.Range
		}
		return r.Start.Line, r.Start.Character, sym, nil
	}
	return files.IntArg(args, "line", 0), files.IntArg(args, "character", 0), nil, nil
}

// Navigate implements `code_navigate`.
func (m *Manager) Navigate(ctx context.Context, call protocol.ToolCallPayload, defaultWorkDir string) (map[string]any, error) {
	action := stringArg(call.Arguments, "action")
	filePath, workspace, lang, _, err := resolveContext(call, defaultWorkDir)
	if err != nil {
		return nil, err
	}
	cl, err := m.getOrStartClient(ctx, lang, workspace)
	if err != nil {
		return nil, err
	}

	if action == "find" && filePath == "" {
		query := stringArg(call.Arguments, "symbol")
		raw, err := cl.call(ctx, "workspace/symbol", map[string]any{"query": query})
		if err != nil {
			return nil, err
		}
		var out any
		_ = json.Unmarshal(raw, &out)
		return map[string]any{"action": "find", "symbols": out}, nil
	}
	if filePath == "" {
		return nil, errors.New("path is required for action " + action)
	}
	uri, err := cl.ensureOpen(filePath)
	if err != nil {
		return nil, err
	}

	if action == "find" {
		raw, err := cl.call(ctx, "textDocument/documentSymbol", map[string]any{"textDocument": map[string]any{"uri": uri}})
		if err != nil {
			return nil, err
		}
		var out any
		_ = json.Unmarshal(raw, &out)
		return map[string]any{"action": "find", "path": filePath, "symbols": out}, nil
	}

	line, char, sym, err := resolvePosition(ctx, cl, uri, call.Arguments)
	if err != nil {
		return nil, err
	}

	if action == "symbol_body" {
		if sym == nil {
			return nil, errors.New("symbol_body requires a valid 'symbol' parameter")
		}
		r := sym.Range
		if sym.Location != nil && r.End.Line == 0 {
			r = sym.Location.Range
		}
		content, err := os.ReadFile(filePath)
		if err != nil {
			return nil, err
		}
		lines := strings.Split(string(content), "\n")
		start, end := r.Start.Line, r.End.Line
		if start < 0 {
			start = 0
		}
		if end >= len(lines) {
			end = len(lines) - 1
		}
		return map[string]any{
			"action":     "symbol_body",
			"symbol":     sym.Name,
			"path":       filePath,
			"start_line": start + 1,
			"end_line":   end + 1,
			"body":       strings.Join(lines[start:end+1], "\n"),
		}, nil
	}

	posParams := map[string]any{
		"textDocument": map[string]any{"uri": uri},
		"position":     map[string]any{"line": line, "character": char},
	}
	var method string
	switch action {
	case "definition":
		method = "textDocument/definition"
	case "references":
		method = "textDocument/references"
		posParams["context"] = map[string]any{"includeDeclaration": true}
	case "implementations":
		method = "textDocument/implementation"
	case "hover":
		method = "textDocument/hover"
	default:
		return nil, fmt.Errorf("unsupported code_navigate action %q", action)
	}

	raw, err := cl.call(ctx, method, posParams)
	if err != nil {
		return nil, err
	}
	var result any
	_ = json.Unmarshal(raw, &result)
	return map[string]any{
		"action":    action,
		"path":      filePath,
		"line":      line,
		"character": char,
		"result":    result,
	}, nil
}

// Diagnose implements `code_diagnose`.
func (m *Manager) Diagnose(ctx context.Context, call protocol.ToolCallPayload, defaultWorkDir string) (map[string]any, error) {
	filePath, workspace, lang, _, err := resolveContext(call, defaultWorkDir)
	if err != nil {
		return nil, err
	}
	cl, err := m.getOrStartClient(ctx, lang, workspace)
	if err != nil {
		return nil, err
	}

	if filePath != "" {
		uri, err := cl.ensureOpen(filePath)
		if err != nil {
			return nil, err
		}
		pullCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		raw, err := cl.call(pullCtx, "textDocument/diagnostic", map[string]any{"textDocument": map[string]any{"uri": uri}})
		cancel()
		if err == nil && len(raw) > 0 {
			var doc struct {
				Items []map[string]any `json:"items"`
			}
			if json.Unmarshal(raw, &doc) == nil {
				return map[string]any{"path": filePath, "diagnostics": doc.Items}, nil
			}
		}
		time.Sleep(80 * time.Millisecond)
		cl.diagMu.RLock()
		diags := cl.diagnostics[uri]
		cl.diagMu.RUnlock()
		return map[string]any{"path": filePath, "diagnostics": diags}, nil
	}

	cl.diagMu.RLock()
	all := make(map[string][]map[string]any, len(cl.diagnostics))
	for k, v := range cl.diagnostics {
		all[k] = v
	}
	cl.diagMu.RUnlock()
	return map[string]any{"workspace": workspace, "diagnostics": all}, nil
}

type textEdit struct {
	Range   lspRange `json:"range"`
	NewText string   `json:"newText"`
}

// Refactor implements `code_refactor`.
func (m *Manager) Refactor(ctx context.Context, call protocol.ToolCallPayload, defaultWorkDir string) (map[string]any, error) {
	action := stringArg(call.Arguments, "action")
	filePath, workspace, lang, scope, err := resolveContext(call, defaultWorkDir)
	if err != nil {
		return nil, err
	}
	if filePath == "" {
		return nil, errors.New("path is required for code_refactor")
	}
	cl, err := m.getOrStartClient(ctx, lang, workspace)
	if err != nil {
		return nil, err
	}
	uri, err := cl.ensureOpen(filePath)
	if err != nil {
		return nil, err
	}

	switch action {
	case "rename":
		newName := stringArg(call.Arguments, "new_name")
		if newName == "" {
			return nil, errors.New("rename requires new_name")
		}
		line, char, _, err := resolvePosition(ctx, cl, uri, call.Arguments)
		if err != nil {
			return nil, err
		}
		raw, err := cl.call(ctx, "textDocument/rename", map[string]any{
			"textDocument": map[string]any{"uri": uri},
			"position":     map[string]any{"line": line, "character": char},
			"newName":      newName,
		})
		if err != nil {
			return nil, err
		}
		var wsEdit struct {
			Changes map[string][]textEdit `json:"changes"`
		}
		if err := json.Unmarshal(raw, &wsEdit); err != nil {
			return nil, err
		}
		modified, err := applyWorkspaceChanges(wsEdit.Changes, scope)
		if err != nil {
			return nil, err
		}
		return map[string]any{"action": "rename", "new_name": newName, "modified_files": modified}, nil

	case "edit_symbol":
		newBody, ok := call.Arguments["new_body"].(string)
		if !ok {
			return nil, errors.New("edit_symbol requires new_body")
		}
		_, _, sym, err := resolvePosition(ctx, cl, uri, call.Arguments)
		if err != nil || sym == nil {
			return nil, errors.New("edit_symbol requires a valid symbol")
		}
		r := sym.Range
		if sym.Location != nil && r.End.Line == 0 {
			r = sym.Location.Range
		}
		if err := applyFileEdits(filePath, []textEdit{{Range: r, NewText: newBody}}); err != nil {
			return nil, err
		}
		return map[string]any{"action": "edit_symbol", "symbol": sym.Name, "path": filePath, "applied": true}, nil

	case "format":
		raw, err := cl.call(ctx, "textDocument/formatting", map[string]any{
			"textDocument": map[string]any{"uri": uri},
			"options":      map[string]any{"tabSize": 4, "insertSpaces": false},
		})
		if err != nil {
			return nil, err
		}
		var edits []textEdit
		if err := json.Unmarshal(raw, &edits); err != nil {
			return nil, err
		}
		if err := applyFileEdits(filePath, edits); err != nil {
			return nil, err
		}
		return map[string]any{"action": "format", "path": filePath, "edits_applied": len(edits)}, nil

	case "code_action":
		line, char, _, err := resolvePosition(ctx, cl, uri, call.Arguments)
		if err != nil {
			return nil, err
		}
		raw, err := cl.call(ctx, "textDocument/codeAction", map[string]any{
			"textDocument": map[string]any{"uri": uri},
			"range": map[string]any{
				"start": map[string]any{"line": line, "character": char},
				"end":   map[string]any{"line": line, "character": char},
			},
			"context": map[string]any{"diagnostics": []any{}},
		})
		if err != nil {
			return nil, err
		}
		var actions any
		_ = json.Unmarshal(raw, &actions)
		return map[string]any{"action": "code_action", "path": filePath, "actions": actions}, nil

	default:
		return nil, fmt.Errorf("unsupported code_refactor action %q", action)
	}
}

func applyWorkspaceChanges(changes map[string][]textEdit, scope files.Scope) ([]string, error) {
	var modified []string
	for rawURI, edits := range changes {
		fp, err := uriToPath(rawURI)
		if err != nil {
			return nil, err
		}
		checked, err := files.ResolveScopedPath(fp, scope)
		if err != nil {
			return nil, err
		}
		if err := applyFileEdits(checked, edits); err != nil {
			return nil, err
		}
		modified = append(modified, checked)
	}
	sort.Strings(modified)
	return modified, nil
}

func applyFileEdits(filePath string, edits []textEdit) error {
	if len(edits) == 0 {
		return nil
	}
	st, err := os.Stat(filePath)
	if err != nil {
		return err
	}
	origBytes, err := os.ReadFile(filePath)
	if err != nil {
		return err
	}
	text := string(origBytes)

	sorted := append([]textEdit(nil), edits...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Range.Start.Line != sorted[j].Range.Start.Line {
			return sorted[i].Range.Start.Line > sorted[j].Range.Start.Line
		}
		return sorted[i].Range.Start.Character > sorted[j].Range.Start.Character
	})

	for _, e := range sorted {
		startOff := lineCharToOffset(text, e.Range.Start.Line, e.Range.Start.Character)
		endOff := lineCharToOffset(text, e.Range.End.Line, e.Range.End.Character)
		if startOff > endOff {
			startOff, endOff = endOff, startOff
		}
		text = text[:startOff] + e.NewText + text[endOff:]
	}
	return files.AtomicWriteFile(filePath, []byte(text), st.Mode().Perm())
}

func lineCharToOffset(text string, line, char int) int {
	curLine, idx := 0, 0
	for idx < len(text) && curLine < line {
		if text[idx] == '\n' {
			curLine++
		}
		idx++
	}
	col := 0
	for idx < len(text) && text[idx] != '\n' && col < char {
		idx++
		col++
	}
	return idx
}

func fileURI(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		abs = p
	}
	return (&url.URL{Scheme: "file", Path: filepath.ToSlash(abs)}).String()
}

func uriToPath(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "file" {
		return "", fmt.Errorf("invalid file URI %q", raw)
	}
	return filepath.FromSlash(u.Path), nil
}

func stringArg(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}
