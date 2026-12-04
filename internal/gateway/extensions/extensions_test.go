package extensions

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mcp-tunnel/mcp-tunnel/internal/agent"
	agentskills "github.com/mcp-tunnel/mcp-tunnel/internal/agent/skills"
	"github.com/mcp-tunnel/mcp-tunnel/internal/gateway"
	"github.com/mcp-tunnel/mcp-tunnel/internal/gateway/audit"
	"github.com/mcp-tunnel/mcp-tunnel/internal/gateway/hub"
	"github.com/mcp-tunnel/mcp-tunnel/internal/gateway/tasks"
	"github.com/mcp-tunnel/mcp-tunnel/pkg/policy"
	"github.com/mcp-tunnel/mcp-tunnel/pkg/protocol"
)

func mcpPost(t *testing.T, url, token string, body map[string]any) map[string]any {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("MCP-Protocol-Version", "2026-07-28")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("http post: %v", err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return out
}

func TestExtensionsSkillsDiscoverTasksMRTRAndTrace(t *testing.T) {
	skillRoot := t.TempDir()
	for _, s := range []struct{ dir, name, desc, body string }{
		{"ops-guide", "ops-guide", "Operations runbook", "# Ops Guide\nCheck health first.\n"},
		{"secret-skill", "secret-skill", "Restricted skill", "# Secret\n"},
	} {
		d := filepath.Join(skillRoot, s.dir)
		_ = os.MkdirAll(filepath.Join(d, "refs"), 0755)
		_ = os.WriteFile(filepath.Join(d, "SKILL.md"), []byte("---\nname: "+s.name+"\ndescription: "+s.desc+"\n---\n"+s.body), 0644)
		_ = os.WriteFile(filepath.Join(d, "refs", "checklist.txt"), []byte("1. Verify metrics\n"), 0644)
	}

	polCfg := policy.DefaultConfig()
	polCfg.Agents["m3-host"] = &policy.AgentPolicy{AllowedSkills: []string{"ops-*"}}
	eng, _ := policy.NewEngine(polCfg)

	dataDir := t.TempDir()
	tasksMgr, _ := tasks.NewManager(dataDir, 150*time.Millisecond)
	auditStore := audit.NewStore(dataDir, 100)

	gw, _ := gateway.NewServer(gateway.Config{APIToken: "tok-m3", PolicyEngine: eng, DefaultGrouped: true})
	Install(gw, tasksMgr, auditStore)

	ts := httptest.NewServer(gw)
	defer ts.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ag, _ := agent.New(agent.Config{
		GatewayWSURL: "ws" + strings.TrimPrefix(ts.URL, "http") + "/agent/ws",
		AgentID:      "m3-host",
		StateDir:     t.TempDir(),
	})
	defer ag.Close()

	sp, _ := agentskills.NewLocalProvider([]string{skillRoot})
	ag.SetSkillProvider(sp)

	go func() { _ = ag.Run(ctx) }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(gw.Hub().AllAgents()) == 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Stateless 2026-07-28 server/discover
	reqBody, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "server/discover"})
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", bytes.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer tok-m3")
	req.Header.Set("MCP-Protocol-Version", "2026-07-28")
	req.Header.Set("Mcp-Method", "server/discover")
	tc := protocol.NewTraceContext()
	req.Header.Set("traceparent", tc.String())

	httpResp, err := http.DefaultClient.Do(req)
	if err != nil || httpResp.StatusCode != 200 || httpResp.Header.Get("traceparent") != tc.String() {
		t.Fatalf("discover failed: err=%v", err)
	}
	var discResp map[string]any
	_ = json.NewDecoder(httpResp.Body).Decode(&discResp)
	httpResp.Body.Close()
	if discResp["result"].(map[string]any)["stateless"] != true || int(discResp["result"].(map[string]any)["skillsCount"].(float64)) != 1 {
		t.Fatalf("unexpected discover result: %+v", discResp)
	}

	// SEP-2640 skills/list, skills/get, resources/read, resources/directory/read
	skList := mcpPost(t, ts.URL+"/mcp", "tok-m3", map[string]any{"jsonrpc": "2.0", "id": 2, "method": "skills/list"})
	skItems := skList["result"].(map[string]any)["skills"].([]any)
	if len(skItems) != 1 || skItems[0].(map[string]any)["name"] != "ops-guide" {
		t.Fatalf("expected only ops-guide, got %+v", skItems)
	}
	skillURI := skItems[0].(map[string]any)["uri"].(string)

	skGet := mcpPost(t, ts.URL+"/mcp", "tok-m3", map[string]any{"jsonrpc": "2.0", "id": 3, "method": "skills/get", "params": map[string]any{"uri": skillURI}})
	if skGet["error"] != nil || !strings.Contains(skGet["result"].(map[string]any)["skill"].(map[string]any)["content"].(string), "Check health first") {
		t.Fatalf("skills/get failed: %+v", skGet)
	}

	resRead := mcpPost(t, ts.URL+"/mcp", "tok-m3", map[string]any{"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": map[string]any{"uri": skillURI + "/refs/checklist.txt"}})
	if resRead["error"] != nil || !strings.Contains(resRead["result"].(map[string]any)["contents"].([]any)[0].(map[string]any)["text"].(string), "Verify metrics") {
		t.Fatalf("resources/read failed: %+v", resRead)
	}

	if skDeny := mcpPost(t, ts.URL+"/mcp", "tok-m3", map[string]any{"jsonrpc": "2.0", "id": 6, "method": "skills/get", "params": map[string]any{"name": "secret-skill"}}); skDeny["error"] == nil {
		t.Fatal("expected secret-skill denied")
	}

	// MRTR gate
	tmpVictim := filepath.Join(t.TempDir(), "victim")
	_ = os.MkdirAll(tmpVictim, 0755)
	mrtrResp := mcpPost(t, ts.URL+"/mcp/"+ag.AK(), "tok-m3", map[string]any{
		"jsonrpc": "2.0", "id": 8, "method": "tools/call",
		"params": map[string]any{"name": "run_bash", "arguments": map[string]any{"command": "rm -rf " + tmpVictim}},
	})
	confirmTok := mrtrResp["result"].(map[string]any)["inputRequired"].(map[string]any)["token"].(string)
	mrtrOK := mcpPost(t, ts.URL+"/mcp/"+ag.AK(), "tok-m3", map[string]any{
		"jsonrpc": "2.0", "id": 9, "method": "tools/call",
		"params": map[string]any{"name": "run_bash", "arguments": map[string]any{"command": "rm -rf " + tmpVictim, "_mrtr_confirm_token": confirmTok}},
	})
	if mrtrOK["error"] != nil || mrtrOK["result"].(map[string]any)["status"] == "input_required" {
		t.Fatalf("confirmed MRTR call failed: %+v", mrtrOK)
	}

	// MCP Tasks promotion + persistence across restart + caller isolation + cancel
	taskResp := mcpPost(t, ts.URL+"/mcp/"+ag.AK(), "tok-m3", map[string]any{
		"jsonrpc": "2.0", "id": 10, "method": "tools/call",
		"params": map[string]any{"name": "run_bash", "arguments": map[string]any{"command": "sleep 0.35 && echo task-finished"}},
	})
	taskID := taskResp["result"].(map[string]any)["task"].(map[string]any)["taskId"].(string)
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); {
		if g := mcpPost(t, ts.URL+"/mcp", "tok-m3", map[string]any{"jsonrpc": "2.0", "id": 11, "method": "tasks/get", "params": map[string]any{"taskId": taskID}}); g["result"].(map[string]any)["status"] == tasks.StatusCompleted {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	resResp := mcpPost(t, ts.URL+"/mcp", "tok-m3", map[string]any{"jsonrpc": "2.0", "id": 12, "method": "tasks/result", "params": map[string]any{"taskId": taskID}})
	if !strings.Contains(resResp["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string), "task-finished") {
		t.Fatalf("unexpected task result: %+v", resResp)
	}

	restartedTM, _ := tasks.NewManager(dataDir, 8*time.Second)
	if rec, err := restartedTM.Get(hub.CallerContext{Subject: "api-user"}, taskID); err != nil || rec.Status != tasks.StatusCompleted {
		t.Fatalf("persisted task missing after restart")
	}
	if _, err := restartedTM.Get(hub.CallerContext{Subject: "other-user"}, taskID); err == nil {
		t.Fatal("task isolation violated")
	}

	longResp := mcpPost(t, ts.URL+"/mcp/"+ag.AK(), "tok-m3", map[string]any{
		"jsonrpc": "2.0", "id": 13, "method": "tools/call",
		"params": map[string]any{"name": "run_bash", "arguments": map[string]any{"command": "sleep 30"}},
	})
	longID := longResp["result"].(map[string]any)["task"].(map[string]any)["taskId"].(string)
	cancelResp := mcpPost(t, ts.URL+"/mcp", "tok-m3", map[string]any{"jsonrpc": "2.0", "id": 14, "method": "tasks/cancel", "params": map[string]any{"taskId": longID}})
	if cancelResp["result"].(map[string]any)["status"] != tasks.StatusCancelled {
		t.Fatalf("expected cancelled task, got %+v", cancelResp)
	}

	for _, e := range auditStore.Query("", "", "", 50) {
		if e.AgentAK != "" && e.AgentAK == ag.AK() {
			t.Fatalf("unredacted AgentAK leaked into audit log: %q", e.AgentAK)
		}
	}
}
