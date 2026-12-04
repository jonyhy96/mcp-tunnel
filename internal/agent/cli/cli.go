package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"time"

	"github.com/mcp-tunnel/mcp-tunnel/internal/agent/bash"
	"github.com/mcp-tunnel/mcp-tunnel/internal/agent/files"
	"github.com/mcp-tunnel/mcp-tunnel/pkg/policy"
	"github.com/mcp-tunnel/mcp-tunnel/pkg/protocol"
)

// ToolDef returns the MCP tool definition for the controlled argv-only read-only CLI tool (`run_cli`).
func ToolDef() protocol.ToolDef {
	return protocol.ToolDef{
		Name:        "run_cli",
		Description: "Execute an allowlisted read-only CLI command via direct argv (never invokes a shell). Examples: ['git','status'], ['kubectl','get','pods'], ['docker','ps'].",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"argv": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Command and arguments array executed directly without a shell.",
				},
				"cwd":     map[string]any{"type": "string", "description": "Optional working directory."},
				"timeout": map[string]any{"type": "integer", "description": "Timeout in seconds (default 20, max 120)."},
			},
			"required": []string{"argv"},
		},
		Annotations: &protocol.ToolAnnotations{
			ReadOnlyHint:    protocol.BoolPtr(true),
			DestructiveHint: protocol.BoolPtr(false),
			IdempotentHint:  protocol.BoolPtr(true),
		},
	}
}

// Execute validates argv against allowlist and executes the binary directly without a shell.
func Execute(ctx context.Context, call protocol.ToolCallPayload, allowlist []policy.CLIRule, defaultWorkDir string, filter func(cmd, out string) string) protocol.ToolResultPayload {
	if len(allowlist) == 0 {
		allowlist = policy.DefaultCLIAllowlist()
	}
	argv, err := toStringSlice(call.Arguments["argv"])
	if err != nil {
		return errorResult("run_cli invalid argv: " + err.Error())
	}
	if err := policy.ValidateCLIArgv(argv, allowlist); err != nil {
		return errorResult(err.Error())
	}

	cwd, _ := call.Arguments["cwd"].(string)
	if cwd == "" {
		cwd = call.WorkDir
	}
	if cwd == "" {
		cwd = defaultWorkDir
	}
	if cwd != "" {
		if err := policy.ValidatePathScope(cwd, call.WorkDir, call.AllowedPaths, call.BlockedPaths); err != nil {
			return errorResult(err.Error())
		}
	}

	timeoutSec := files.IntArg(call.Arguments, "timeout", 20)
	if timeoutSec <= 0 {
		timeoutSec = 20
	}
	if timeoutSec > 120 {
		timeoutSec = 120
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	if cwd != "" {
		cmd.Dir = cwd
	}
	var outBuf bytes.Buffer
	cmd.Stdout = bash.NewLimitedWriter(&outBuf, bash.MaxSyncOutputBytes)
	cmd.Stderr = bash.NewLimitedWriter(&outBuf, bash.MaxSyncOutputBytes)

	err = cmd.Run()
	exitCode := 0
	isErr := false
	if err != nil {
		isErr = true
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return errorResult(fmt.Sprintf("run_cli exec failed: %v", err))
		}
	}

	output := outBuf.String()
	if filter != nil {
		output = filter(argv[0], output)
	}
	payload := map[string]any{
		"argv":      argv,
		"exit_code": exitCode,
		"output":    output,
	}
	b, _ := json.MarshalIndent(payload, "", "  ")
	return protocol.ToolResultPayload{
		Content:           []protocol.ContentBlock{{Type: "text", Text: string(b)}},
		IsError:           isErr,
		StructuredContent: payload,
	}
}

func errorResult(msg string) protocol.ToolResultPayload {
	return protocol.ToolResultPayload{
		Content: []protocol.ContentBlock{{Type: "text", Text: msg}},
		IsError: true,
	}
}

func toStringSlice(v any) ([]string, error) {
	switch tv := v.(type) {
	case []string:
		return tv, nil
	case []any:
		out := make([]string, 0, len(tv))
		for _, item := range tv {
			s, ok := item.(string)
			if !ok {
				return nil, errors.New("all argv items must be strings")
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, errors.New("argv must be a non-empty array of strings")
	}
}
