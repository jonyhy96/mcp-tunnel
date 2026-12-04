package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/mcp-tunnel/mcp-tunnel/pkg/protocol"
)

// PathScope constrains filesystem access for an agent.
type PathScope struct {
	AllowedPaths []string `json:"allowed_paths,omitempty"`
	BlockedPaths []string `json:"blocked_paths,omitempty"`
}

// CLIRule defines a permitted read-only command template for run_cli (argv-only, no shell).
type CLIRule struct {
	Binary          string   `json:"binary"`
	Subcommands     []string `json:"subcommands,omitempty"`      // e.g. ["status", "log", "diff"]
	AllowedFlags    []string `json:"allowed_flags,omitempty"`    // optional whitelist; empty allows non-denied flags
	DeniedFlags     []string `json:"denied_flags,omitempty"`     // e.g. ["-o", "--exec"]
	AllowPositional bool     `json:"allow_positional,omitempty"` // allow non-flag args after subcommand
	MaxArgs         int      `json:"max_args,omitempty"`
}

// MRTRRule triggers human-in-the-loop confirmation (Elicitation input_required).
type MRTRRule struct {
	Name                 string   `json:"name"`
	Tools                []string `json:"tools,omitempty"` // glob patterns, e.g. "run_bash", "mcp_k8s:*"
	CommandRegex         string   `json:"command_regex,omitempty"`
	RequireOnDestructive bool     `json:"require_on_destructive,omitempty"`
	Message              string   `json:"message,omitempty"`

	compiled *regexp.Regexp
}

// AgentPolicy configures server-side authorization rules for an agent_id.
type AgentPolicy struct {
	AllowedTools  []string   `json:"allowed_tools,omitempty"`
	DeniedTools   []string   `json:"denied_tools,omitempty"`
	Scope         PathScope  `json:"scope,omitempty"`
	WorkDir       string     `json:"work_dir,omitempty"`
	AllowedSkills []string   `json:"allowed_skills,omitempty"`
	CLIAllowlist  []CLIRule  `json:"cli_allowlist,omitempty"`
	MRTRRules     []MRTRRule `json:"mrtr_rules,omitempty"`
}

// Config is the root policy document loaded by Gateway and editable in /admin.
type Config struct {
	Default *AgentPolicy            `json:"default,omitempty"`
	Agents  map[string]*AgentPolicy `json:"agents,omitempty"`
}

// MRTRMatch describes why a tool call requires human confirmation.
type MRTRMatch struct {
	RuleName string
	Message  string
}

// DefaultCLIAllowlist returns a curated read-only CLI allowlist for run_cli.
func DefaultCLIAllowlist() []CLIRule {
	return []CLIRule{
		{
			Binary:          "git",
			Subcommands:     []string{"status", "log", "diff", "show", "branch", "rev-parse", "tag"},
			DeniedFlags:     []string{"--exec", "--upload-pack", "--receive-pack", "-c", "--config-env", "--output"},
			AllowPositional: true,
			MaxArgs:         32,
		},
		{
			Binary:          "kubectl",
			Subcommands:     []string{"get", "describe", "logs", "top", "version", "cluster-info"},
			DeniedFlags:     []string{"--kubeconfig", "--token", "--password"},
			AllowPositional: true,
			MaxArgs:         32,
		},
		{
			Binary:          "docker",
			Subcommands:     []string{"ps", "logs", "images", "inspect", "stats", "info", "version"},
			AllowPositional: true,
			MaxArgs:         24,
		},
	}
}

// DefaultConfig returns a safe baseline policy with destructive MRTR guard enabled.
func DefaultConfig() *Config {
	return &Config{
		Default: &AgentPolicy{
			CLIAllowlist: DefaultCLIAllowlist(),
			MRTRRules: []MRTRRule{
				{
					Name:                 "destructive-tool-annotation",
					RequireOnDestructive: true,
					Message:              "This tool is marked destructive and requires explicit confirmation.",
				},
				{
					Name:         "dangerous-shell-pattern",
					Tools:        []string{"run_bash"},
					CommandRegex: `(?i)(^|[;&|]\s*)(rm\s+-[a-z]*r[a-z]*f|rm\s+-rf|mkfs\.|dd\s+if=|shutdown\b|reboot\b|kubectl\s+delete\b|terraform\s+destroy\b|drop\s+table\b|drop\s+database\b)`,
					Message:      "Potentially destructive shell command detected; human confirmation required.",
				},
			},
		},
		Agents: map[string]*AgentPolicy{},
	}
}

// Engine evaluates server-side policies safely across concurrent goroutines.
type Engine struct {
	mu  sync.RWMutex
	cfg *Config
}

// NewEngine creates a policy Engine from cfg (or DefaultConfig if nil).
func NewEngine(cfg *Config) (*Engine, error) {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	compiled, err := cloneAndCompile(cfg)
	if err != nil {
		return nil, err
	}
	return &Engine{cfg: compiled}, nil
}

// LoadFile loads a JSON policy config from disk.
func LoadFile(filePath string) (*Engine, error) {
	b, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse policy json: %w", err)
	}
	return NewEngine(&cfg)
}

// UpdateConfig atomically replaces the active policy after compiling regex rules.
func (e *Engine) UpdateConfig(cfg *Config) error {
	if cfg == nil {
		return errors.New("policy config cannot be nil")
	}
	compiled, err := cloneAndCompile(cfg)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.cfg = compiled
	e.mu.Unlock()
	return nil
}

// GetConfig returns a deep copy of the current policy Config.
func (e *Engine) GetConfig() *Config {
	e.mu.RLock()
	defer e.mu.RUnlock()
	b, _ := json.Marshal(e.cfg)
	var cp Config
	_ = json.Unmarshal(b, &cp)
	return &cp
}

func cloneAndCompile(cfg *Config) (*Config, error) {
	b, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	var cp Config
	if err := json.Unmarshal(b, &cp); err != nil {
		return nil, err
	}
	if cp.Agents == nil {
		cp.Agents = map[string]*AgentPolicy{}
	}
	if cp.Default != nil {
		if err := compileAgentPolicy(cp.Default); err != nil {
			return nil, fmt.Errorf("default policy: %w", err)
		}
	}
	for id, ap := range cp.Agents {
		if ap == nil {
			continue
		}
		if err := compileAgentPolicy(ap); err != nil {
			return nil, fmt.Errorf("agent %q policy: %w", id, err)
		}
	}
	return &cp, nil
}

func compileAgentPolicy(ap *AgentPolicy) error {
	for i := range ap.MRTRRules {
		r := &ap.MRTRRules[i]
		if r.CommandRegex != "" {
			re, err := regexp.Compile(r.CommandRegex)
			if err != nil {
				return fmt.Errorf("mrtr rule %q invalid regex: %w", r.Name, err)
			}
			r.compiled = re
		}
	}
	return nil
}

// EffectivePolicy resolves the merged policy for agentID (agent-specific overrides default).
func (e *Engine) EffectivePolicy(agentID string) *AgentPolicy {
	e.mu.RLock()
	defer e.mu.RUnlock()

	var merged AgentPolicy
	if e.cfg.Default != nil {
		merged = *e.cfg.Default
	}
	if wild, ok := e.cfg.Agents["*"]; ok && wild != nil {
		mergeInto(&merged, wild)
	}
	if ap, ok := e.cfg.Agents[agentID]; ok && ap != nil {
		mergeInto(&merged, ap)
	}
	return &merged
}

func mergeInto(dst, src *AgentPolicy) {
	if len(src.AllowedTools) > 0 {
		dst.AllowedTools = src.AllowedTools
	}
	if len(src.DeniedTools) > 0 {
		dst.DeniedTools = append(append([]string(nil), dst.DeniedTools...), src.DeniedTools...)
	}
	if len(src.Scope.AllowedPaths) > 0 {
		dst.Scope.AllowedPaths = src.Scope.AllowedPaths
	}
	if len(src.Scope.BlockedPaths) > 0 {
		dst.Scope.BlockedPaths = append(append([]string(nil), dst.Scope.BlockedPaths...), src.Scope.BlockedPaths...)
	}
	if src.WorkDir != "" {
		dst.WorkDir = src.WorkDir
	}
	if len(src.AllowedSkills) > 0 {
		dst.AllowedSkills = src.AllowedSkills
	}
	if len(src.CLIAllowlist) > 0 {
		dst.CLIAllowlist = src.CLIAllowlist
	}
	if len(src.MRTRRules) > 0 {
		dst.MRTRRules = append(append([]MRTRRule(nil), dst.MRTRRules...), src.MRTRRules...)
	}
}

// CheckToolAllowed checks if toolName (and optional group) is allowed for agentID.
func (e *Engine) CheckToolAllowed(agentID, toolName, group string) error {
	ap := e.EffectivePolicy(agentID)
	candidates := []string{toolName}
	if group != "" {
		candidates = append(candidates, group+":"+toolName, "mcp_"+group, group+"/*")
	}

	// Deny always takes precedence.
	for _, pattern := range ap.DeniedTools {
		for _, c := range candidates {
			if matchGlob(pattern, c) {
				return fmt.Errorf("policy denied tool %q for agent %q (matched deny rule %q)", toolName, agentID, pattern)
			}
		}
	}

	// If AllowedTools is non-empty, tool must match at least one allow pattern.
	if len(ap.AllowedTools) > 0 {
		allowed := false
		for _, pattern := range ap.AllowedTools {
			for _, c := range candidates {
				if matchGlob(pattern, c) {
					allowed = true
					break
				}
			}
			if allowed {
				break
			}
		}
		if !allowed {
			return fmt.Errorf("policy denied tool %q for agent %q (not in allowed_tools)", toolName, agentID)
		}
	}
	return nil
}

// CheckPath validates targetPath against the agent's Scope (BlockedPaths & AllowedPaths).
func (e *Engine) CheckPath(agentID, targetPath string) error {
	ap := e.EffectivePolicy(agentID)
	return ValidatePathScope(targetPath, ap.WorkDir, ap.Scope.AllowedPaths, ap.Scope.BlockedPaths)
}

// ValidatePathScope checks a path against optional workDir, allowedPaths, and blockedPaths.
// Can be called on both Gateway and Agent for defense-in-depth.
func ValidatePathScope(targetPath, workDir string, allowedPaths, blockedPaths []string) error {
	if strings.TrimSpace(targetPath) == "" {
		return nil
	}
	if len(allowedPaths) == 0 && len(blockedPaths) == 0 {
		return nil
	}

	resolved := normalizeScopePath(targetPath, workDir)

	// Blocked paths always win.
	for _, bp := range blockedPaths {
		if bp == "" {
			continue
		}
		cleanBP := normalizeScopePath(bp, workDir)
		if isPathWithin(resolved, cleanBP) {
			return fmt.Errorf("policy denied path %q (blocked by %q)", targetPath, bp)
		}
	}

	if len(allowedPaths) > 0 {
		ok := false
		for _, ap := range allowedPaths {
			if ap == "" {
				continue
			}
			cleanAP := normalizeScopePath(ap, workDir)
			if isPathWithin(resolved, cleanAP) {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("policy denied path %q (outside allowed_paths)", targetPath)
		}
	}
	return nil
}

func normalizeScopePath(p, workDir string) string {
	if !filepath.IsAbs(p) && workDir != "" {
		p = filepath.Join(workDir, p)
	}
	clean := filepath.Clean(p)
	if eval, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(eval)
	}
	return clean
}

func isPathWithin(target, base string) bool {
	target = filepath.Clean(target)
	base = filepath.Clean(base)
	if base == "/" {
		return strings.HasPrefix(target, "/")
	}
	if target == base {
		return true
	}
	return strings.HasPrefix(target, base+string(filepath.Separator))
}

// CheckSkill verifies whether skillName is permitted for agentID.
func (e *Engine) CheckSkill(agentID, skillName string) error {
	ap := e.EffectivePolicy(agentID)
	if len(ap.AllowedSkills) == 0 {
		return nil
	}
	for _, pattern := range ap.AllowedSkills {
		if matchGlob(pattern, skillName) {
			return nil
		}
	}
	return fmt.Errorf("policy denied skill %q for agent %q", skillName, agentID)
}

// CheckCLI verifies an argv slice against the agent's CLIAllowlist (for run_cli).
func (e *Engine) CheckCLI(agentID string, argv []string) error {
	ap := e.EffectivePolicy(agentID)
	return ValidateCLIArgv(argv, ap.CLIAllowlist)
}

// ValidateCLIArgv checks argv against a list of allowed read-only CLI rules.
func ValidateCLIArgv(argv []string, rules []CLIRule) error {
	if len(argv) == 0 {
		return errors.New("run_cli requires a non-empty argv array")
	}
	bin := argv[0]
	if strings.ContainsAny(bin, "/\\ \t\n;|&`$()") {
		return fmt.Errorf("run_cli binary %q must be a bare executable name without path or shell metacharacters", bin)
	}
	if len(rules) == 0 {
		return fmt.Errorf("run_cli denied: no cli_allowlist configured for binary %q", bin)
	}

	var matchedRule *CLIRule
	for i := range rules {
		if rules[i].Binary == bin {
			matchedRule = &rules[i]
			break
		}
	}
	if matchedRule == nil {
		return fmt.Errorf("run_cli denied: binary %q is not in cli_allowlist", bin)
	}

	args := argv[1:]
	if matchedRule.MaxArgs > 0 && len(args) > matchedRule.MaxArgs {
		return fmt.Errorf("run_cli denied: argument count %d exceeds max_args %d", len(args), matchedRule.MaxArgs)
	}

	rest := args
	if len(matchedRule.Subcommands) > 0 {
		if len(args) == 0 {
			return fmt.Errorf("run_cli denied: binary %q requires an allowed subcommand", bin)
		}
		sub := args[0]
		subOK := false
		for _, allowedSub := range matchedRule.Subcommands {
			if sub == allowedSub {
				subOK = true
				break
			}
		}
		if !subOK {
			return fmt.Errorf("run_cli denied: subcommand %q is not allowed for %q", sub, bin)
		}
		rest = args[1:]
	}

	for _, arg := range rest {
		if strings.HasPrefix(arg, "-") {
			flagName := arg
			if idx := strings.IndexByte(flagName, '='); idx > 0 {
				flagName = flagName[:idx]
			}
			for _, denied := range matchedRule.DeniedFlags {
				if flagName == denied || arg == denied {
					return fmt.Errorf("run_cli denied: flag %q is blocked for %q", arg, bin)
				}
			}
			if len(matchedRule.AllowedFlags) > 0 {
				allowed := false
				for _, af := range matchedRule.AllowedFlags {
					if flagName == af || arg == af {
						allowed = true
						break
					}
				}
				if !allowed {
					return fmt.Errorf("run_cli denied: flag %q is not in allowed_flags for %q", arg, bin)
				}
			}
		} else if !matchedRule.AllowPositional {
			return fmt.Errorf("run_cli denied: positional argument %q is not permitted for %q", arg, bin)
		}
	}
	return nil
}

var pathArgKeys = []string{"path", "cwd", "file", "file_path", "dir", "directory", "root_dir", "target", "workspace"}

// CheckToolCall runs complete server-side policy checks on a tool invocation:
// tool allow/deny, path scope on path-like args, skill allowlist, and run_cli argv allowlist.
func (e *Engine) CheckToolCall(agentID, toolName, group string, args map[string]any) error {
	if err := e.CheckToolAllowed(agentID, toolName, group); err != nil {
		return err
	}

	// Check path arguments against scope.
	for _, key := range pathArgKeys {
		if raw, ok := args[key]; ok {
			if s, ok := raw.(string); ok && s != "" {
				if err := e.CheckPath(agentID, s); err != nil {
					return err
				}
			}
		}
	}

	// Special checks for built-in controlled tools.
	switch toolName {
	case "run_cli":
		argv, err := extractStringSlice(args["argv"])
		if err != nil {
			return fmt.Errorf("run_cli invalid argv: %w", err)
		}
		if err := e.CheckCLI(agentID, argv); err != nil {
			return err
		}
	case "load_skill":
		if name, ok := args["name"].(string); ok && name != "" {
			if err := e.CheckSkill(agentID, name); err != nil {
				return err
			}
		}
	}

	return nil
}

// MatchMRTR evaluates whether the tool call requires human-in-the-loop confirmation.
func (e *Engine) MatchMRTR(agentID, toolName, group string, annotations *protocol.ToolAnnotations, args map[string]any) *MRTRMatch {
	ap := e.EffectivePolicy(agentID)
	for _, rule := range ap.MRTRRules {
		if rule.RequireOnDestructive && annotations != nil && annotations.IsDestructive() {
			msg := rule.Message
			if msg == "" {
				msg = fmt.Sprintf("Tool %q is marked destructive and requires confirmation.", toolName)
			}
			return &MRTRMatch{RuleName: rule.Name, Message: msg}
		}

		if len(rule.Tools) > 0 {
			matchedTool := false
			for _, pat := range rule.Tools {
				if matchGlob(pat, toolName) || (group != "" && matchGlob(pat, group+":"+toolName)) {
					matchedTool = true
					break
				}
			}
			if !matchedTool {
				continue
			}
		}

		if rule.compiled != nil {
			inspect := extractCommandText(args)
			if inspect != "" && rule.compiled.MatchString(inspect) {
				msg := rule.Message
				if msg == "" {
					msg = fmt.Sprintf("Tool %q matched confirmation rule %q.", toolName, rule.Name)
				}
				return &MRTRMatch{RuleName: rule.Name, Message: msg}
			}
		} else if len(rule.Tools) > 0 && !rule.RequireOnDestructive {
			msg := rule.Message
			if msg == "" {
				msg = fmt.Sprintf("Tool %q requires confirmation by rule %q.", toolName, rule.Name)
			}
			return &MRTRMatch{RuleName: rule.Name, Message: msg}
		}
	}
	return nil
}

func extractCommandText(args map[string]any) string {
	if args == nil {
		return ""
	}
	for _, k := range []string{"command", "cmd", "script", "sql", "query"} {
		if s, ok := args[k].(string); ok && s != "" {
			return s
		}
	}
	if argv, err := extractStringSlice(args["argv"]); err == nil && len(argv) > 0 {
		return strings.Join(argv, " ")
	}
	return ""
}

func extractStringSlice(v any) ([]string, error) {
	switch tv := v.(type) {
	case []string:
		return tv, nil
	case []any:
		out := make([]string, 0, len(tv))
		for _, item := range tv {
			s, ok := item.(string)
			if !ok {
				return nil, errors.New("expected array of strings")
			}
			out = append(out, s)
		}
		return out, nil
	default:
		return nil, errors.New("expected array of strings")
	}
}

func matchGlob(pattern, value string) bool {
	if pattern == "*" {
		return true
	}
	ok, err := path.Match(pattern, value)
	if err != nil {
		return pattern == value
	}
	return ok
}
