package policy

import (
	"sync"
	"testing"

	"github.com/mcp-tunnel/mcp-tunnel/pkg/protocol"
)

func TestPolicyToolAndPathScope(t *testing.T) {
	eng, err := NewEngine(&Config{
		Default: &AgentPolicy{
			AllowedTools: []string{"read_file", "list_files", "run_cli", "github:*"},
			DeniedTools:  []string{"github:delete_*"},
			Scope: PathScope{
				AllowedPaths: []string{"/workspace"},
				BlockedPaths: []string{"/workspace/.secrets", "/etc"},
			},
			WorkDir:      "/workspace",
			CLIAllowlist: DefaultCLIAllowlist(),
		},
		Agents: map[string]*AgentPolicy{
			"prod-box": {
				DeniedTools:   []string{"run_bash"},
				AllowedSkills: []string{"ops-*"},
			},
		},
	})
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}

	// Tool allow/deny precedence
	if err := eng.CheckToolCall("dev-box", "read_file", "", map[string]any{"path": "/workspace/main.go"}); err != nil {
		t.Fatalf("expected read_file allowed, got: %v", err)
	}
	if err := eng.CheckToolCall("dev-box", "write_file", "", map[string]any{"path": "/workspace/main.go"}); err == nil {
		t.Fatal("expected write_file denied (not in allowed_tools)")
	}
	if err := eng.CheckToolCall("dev-box", "get_issue", "github", nil); err != nil {
		t.Fatalf("expected github:get_issue allowed, got: %v", err)
	}
	if err := eng.CheckToolCall("dev-box", "delete_repo", "github", nil); err == nil {
		t.Fatal("expected github:delete_repo denied by deny precedence")
	}

	// Path scope & traversal prevention
	if err := eng.CheckToolCall("dev-box", "read_file", "", map[string]any{"path": "/workspace/../etc/passwd"}); err == nil {
		t.Fatal("expected path traversal to /etc/passwd blocked")
	}
	if err := eng.CheckToolCall("dev-box", "read_file", "", map[string]any{"path": "/workspace/.secrets/key.pem"}); err == nil {
		t.Fatal("expected blocked subpath denied")
	}
	if err := eng.CheckToolCall("dev-box", "read_file", "", map[string]any{"path": "sub/file.txt"}); err != nil {
		t.Fatalf("expected relative path inside work_dir allowed, got: %v", err)
	}

	// Skill allowlist
	if err := eng.CheckSkill("prod-box", "ops-runbook"); err != nil {
		t.Fatalf("expected ops-runbook allowed: %v", err)
	}
	if err := eng.CheckSkill("prod-box", "dev-secret"); err == nil {
		t.Fatal("expected dev-secret skill denied for prod-box")
	}
}

func TestPolicyCLIAllowlist(t *testing.T) {
	eng, err := NewEngine(DefaultConfig())
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}

	if err := eng.CheckToolCall("box1", "run_cli", "", map[string]any{
		"argv": []any{"git", "status", "--short"},
	}); err != nil {
		t.Fatalf("expected git status allowed: %v", err)
	}
	if err := eng.CheckToolCall("box1", "run_cli", "", map[string]any{
		"argv": []any{"git", "push", "origin", "main"},
	}); err == nil {
		t.Fatal("expected git push denied")
	}
	if err := eng.CheckToolCall("box1", "run_cli", "", map[string]any{
		"argv": []any{"git", "log", "-c", "core.pager=sh"},
	}); err == nil {
		t.Fatal("expected denied flag -c rejected")
	}
	if err := eng.CheckToolCall("box1", "run_cli", "", map[string]any{
		"argv": []any{"/bin/sh", "-c", "id"},
	}); err == nil {
		t.Fatal("expected path binary rejected")
	}
}

func TestPolicyMRTRAndConcurrentReload(t *testing.T) {
	eng, err := NewEngine(DefaultConfig())
	if err != nil {
		t.Fatalf("new engine: %v", err)
	}

	if m := eng.MatchMRTR("a1", "run_bash", "", nil, map[string]any{"command": "ls -la"}); m != nil {
		t.Fatalf("unexpected MRTR match for ls: %+v", m)
	}
	if m := eng.MatchMRTR("a1", "run_bash", "", nil, map[string]any{"command": "rm -rf /tmp/foo"}); m == nil {
		t.Fatal("expected MRTR match for rm -rf")
	}
	if m := eng.MatchMRTR("a1", "drop_db", "pg", &protocol.ToolAnnotations{DestructiveHint: protocol.BoolPtr(true)}, nil); m == nil {
		t.Fatal("expected MRTR match for destructiveHint:true")
	}

	// Concurrent reads and reloads under -race
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%4 == 0 {
				_ = eng.UpdateConfig(DefaultConfig())
			} else {
				_ = eng.CheckToolCall("a1", "read_file", "", map[string]any{"path": "/tmp/x"})
				_ = eng.MatchMRTR("a1", "run_bash", "", nil, map[string]any{"command": "kubectl delete pod x"})
			}
		}(i)
	}
	wg.Wait()
}
