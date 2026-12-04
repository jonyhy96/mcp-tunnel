package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mcp-tunnel/mcp-tunnel/internal/agent"
	"github.com/mcp-tunnel/mcp-tunnel/pkg/policy"
	"github.com/mcp-tunnel/mcp-tunnel/pkg/protocol"
)

func mcpPost(t *testing.T, url, token, hubKey string, body map[string]any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("MCP-Protocol-Version", "2025-11-25")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if hubKey != "" {
		req.Header.Set("X-Hub-Key", hubKey)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("http post: %v", err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestGatewayAgentTunnelRoutingAndIsolation(t *testing.T) {
	polCfg := policy.DefaultConfig()
	polCfg.Agents["dev-box"] = &policy.AgentPolicy{DeniedTools: []string{"write_file"}}
	eng, err := policy.NewEngine(polCfg)
	if err != nil {
		t.Fatalf("policy engine: %v", err)
	}

	gw, err := NewServer(Config{APIToken: "test-api-token-123", PolicyEngine: eng, DefaultGrouped: true})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(gw)
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/agent/ws"

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ag1, _ := agent.New(agent.Config{GatewayWSURL: wsURL, AgentID: "dev-box", StateDir: t.TempDir()})
	defer ag1.Close()
	ag2, _ := agent.New(agent.Config{GatewayWSURL: wsURL, AgentID: "dev-box", StateDir: t.TempDir()})
	defer ag2.Close()
	const privateHubKey = "my-private-hub-key-987654321"
	ag3, _ := agent.New(agent.Config{GatewayWSURL: wsURL, AgentID: "secret-box", StateDir: t.TempDir(), HubKey: privateHubKey})
	defer ag3.Close()

	go func() { _ = ag1.Run(ctx) }()
	go func() { _ = ag2.Run(ctx) }()
	go func() { _ = ag3.Run(ctx) }()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(gw.Hub().AllAgents()) == 3 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if len(gw.Hub().AllAgents()) != 3 {
		t.Fatalf("expected 3 agents registered, got %d", len(gw.Hub().AllAgents()))
	}

	if code, _ := mcpPost(t, ts.URL+"/mcp", "", "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ping"}); code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", code)
	}

	_, resp := mcpPost(t, ts.URL+"/mcp", "test-api-token-123", "", map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "list_agents", "arguments": map[string]any{}},
	})
	agents := resp["result"].(map[string]any)["structuredContent"].(map[string]any)["agents"].([]any)
	if len(agents) != 2 {
		t.Fatalf("expected 2 non-hub-key agents, got %d", len(agents))
	}

	_, resp = mcpPost(t, ts.URL+"/mcp/v3", "", privateHubKey, map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": "list_agents", "arguments": map[string]any{}},
	})
	agents = resp["result"].(map[string]any)["structuredContent"].(map[string]any)["agents"].([]any)
	if len(agents) != 1 || agents[0].(map[string]any)["agent_ak"].(string) != ag3.AK() {
		t.Fatalf("expected only ag3 with hub_key, got %+v", agents)
	}

	_, resp = mcpPost(t, ts.URL+"/mcp?agents="+ag1.AK(), "test-api-token-123", "", map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{"name": "list_agents", "arguments": map[string]any{}},
	})
	agents = resp["result"].(map[string]any)["structuredContent"].(map[string]any)["agents"].([]any)
	if len(agents) != 1 || agents[0].(map[string]any)["agent_ak"].(string) != ag1.AK() {
		t.Fatalf("expected ?agents= filter to return only ag1")
	}

	_, resp = mcpPost(t, ts.URL+"/mcp/"+ag1.AK(), "test-api-token-123", "", map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "tools/call",
		"params": map[string]any{"name": "run_bash", "arguments": map[string]any{"command": "echo direct-ok"}},
	})
	if resp["error"] != nil || !strings.Contains(resp["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string), "direct-ok") {
		t.Fatalf("direct /mcp/{ak} call failed: %+v", resp)
	}

	_, resp = mcpPost(t, ts.URL+"/mcp/"+ag1.AK(), "test-api-token-123", "", map[string]any{
		"jsonrpc": "2.0", "id": 6, "method": "tools/call",
		"params": map[string]any{"name": "write_file", "arguments": map[string]any{"path": "/tmp/should-fail", "content": "nope"}},
	})
	if resp["error"] == nil {
		t.Fatalf("expected policy error for denied write_file")
	}

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ak := ag1.AK()
			if idx%2 == 1 {
				ak = ag2.AK()
			}
			c, r := mcpPost(t, ts.URL+"/mcp", "test-api-token-123", "", map[string]any{
				"jsonrpc": "2.0", "id": 100 + idx, "method": "tools/call",
				"params": map[string]any{"name": "run_bash", "arguments": map[string]any{"agent_ak": ak, "command": "echo concurrent"}},
			})
			if c != 200 || r["error"] != nil {
				t.Errorf("concurrent call %d failed: %d %+v", idx, c, r)
			}
		}(i)
	}
	wg.Wait()
}

type mockSubMCPProvider struct{ tools []protocol.ToolDef }

func (m *mockSubMCPProvider) Tools() []protocol.ToolDef { return m.tools }
func (m *mockSubMCPProvider) CallTool(_ context.Context, group, name string, args map[string]any, _ string, _ protocol.TraceContext) (protocol.ToolResultPayload, error) {
	return protocol.ToolResultPayload{Content: []protocol.ContentBlock{{Type: "text", Text: fmt.Sprintf("ok:%s:%s:%v", group, name, args["id"])}}}, nil
}
func (m *mockSubMCPProvider) Close() error { return nil }

func TestToolGroupingDescribeToolsAndPolicyLeakPrevention(t *testing.T) {
	var mockTools []protocol.ToolDef
	for i := 0; i < 15; i++ {
		name := fmt.Sprintf("list_resource_%02d", i)
		if i == 14 {
			name = "delete_resource_danger"
		}
		mockTools = append(mockTools, protocol.ToolDef{
			Name:        name,
			Group:       "inventory",
			Description: fmt.Sprintf("Manage cloud inventory resource #%02d with pagination, filtering, and tagging support.", i),
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":          map[string]any{"type": "string", "description": "Unique resource identifier UUID"},
					"region":      map[string]any{"type": "string", "description": "Cloud region identifier"},
					"page_size":   map[string]any{"type": "integer", "description": "Maximum number of items per page"},
					"page_token":  map[string]any{"type": "string", "description": "Opaque cursor returned by previous call"},
					"label_query": map[string]any{"type": "string", "description": "Comma-separated key=value label filter"},
				},
				"required": []string{"id"},
			},
			Annotations: &protocol.ToolAnnotations{ReadOnlyHint: protocol.BoolPtr(i != 14)},
		})
	}

	polCfg := policy.DefaultConfig()
	polCfg.Agents["inv-host"] = &policy.AgentPolicy{DeniedTools: []string{"inventory:delete_*"}}
	eng, _ := policy.NewEngine(polCfg)

	gw, _ := NewServer(Config{APIToken: "tok-m2", PolicyEngine: eng, DefaultGrouped: true})
	ts := httptest.NewServer(gw)
	defer ts.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ag, _ := agent.New(agent.Config{
		GatewayWSURL: "ws" + strings.TrimPrefix(ts.URL, "http") + "/agent/ws",
		AgentID:      "inv-host",
		StateDir:     t.TempDir(),
	})
	defer ag.Close()
	ag.SetSubMCPProvider(&mockSubMCPProvider{tools: mockTools})

	go func() { _ = ag.Run(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(gw.Hub().AllAgents()) == 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	_, groupedResp := mcpPost(t, ts.URL+"/mcp?toolsets=inventory&grouped=true", "tok-m2", "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
	_, flatResp := mcpPost(t, ts.URL+"/mcp?toolsets=inventory&grouped=false", "tok-m2", "", map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})

	groupedBytes, _ := json.Marshal(groupedResp["result"])
	flatBytes, _ := json.Marshal(flatResp["result"])
	if len(groupedBytes) >= len(flatBytes)/3 {
		t.Fatalf("expected tool grouping compression: grouped=%d flat=%d", len(groupedBytes), len(flatBytes))
	}
	if strings.Contains(string(groupedBytes), "delete_resource_danger") {
		t.Fatal("policy-denied tool leaked into grouped tool description!")
	}

	_, descResp := mcpPost(t, ts.URL+"/mcp", "tok-m2", "", map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{"name": "describe_tools", "arguments": map[string]any{"group": "inventory", "query": "delete"}},
	})
	if int(descResp["result"].(map[string]any)["structuredContent"].(map[string]any)["count"].(float64)) != 0 {
		t.Fatal("denied tool leaked via describe_tools")
	}

	_, callOK := mcpPost(t, ts.URL+"/mcp", "tok-m2", "", map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "tools/call",
		"params": map[string]any{"name": "mcp_inventory", "arguments": map[string]any{"agent_ak": ag.AK(), "tool": "list_resource_01", "arguments": map[string]any{"id": "res-123"}}},
	})
	if callOK["error"] != nil || callOK["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string) != "ok:inventory:list_resource_01:res-123" {
		t.Fatalf("mcp_inventory allowed call failed: %+v", callOK)
	}

	_, callDeny := mcpPost(t, ts.URL+"/mcp", "tok-m2", "", map[string]any{
		"jsonrpc": "2.0", "id": 6, "method": "tools/call",
		"params": map[string]any{"name": "mcp_inventory", "arguments": map[string]any{"agent_ak": ag.AK(), "tool": "delete_resource_danger", "arguments": map[string]any{"id": "res-123"}}},
	})
	if callDeny["error"] == nil {
		t.Fatal("expected server-side policy denial on grouped inner tool")
	}

	_, coreDeny := mcpPost(t, ts.URL+"/mcp?toolsets=inventory", "tok-m2", "", map[string]any{
		"jsonrpc": "2.0", "id": 7, "method": "tools/call",
		"params": map[string]any{"name": "run_bash", "arguments": map[string]any{"agent_ak": ag.AK(), "command": "echo hi"}},
	})
	if coreDeny["error"] == nil {
		t.Fatal("expected ?toolsets=inventory to block run_bash")
	}
}
