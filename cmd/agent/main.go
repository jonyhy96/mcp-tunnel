package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jonyhy96/mcp-tunnel/internal/agent"
	"github.com/jonyhy96/mcp-tunnel/internal/agent/bash"
	"github.com/jonyhy96/mcp-tunnel/internal/agent/lsp"
	agentskills "github.com/jonyhy96/mcp-tunnel/internal/agent/skills"
	"github.com/jonyhy96/mcp-tunnel/internal/agent/submcp"
	"github.com/jonyhy96/mcp-tunnel/pkg/policy"
	"github.com/jonyhy96/mcp-tunnel/pkg/protocol"
)

func main() {
	gatewayWS := flag.String("gateway", envOr("MCP_TUNNEL_GATEWAY", "ws://127.0.0.1:8080/agent/ws"), "Gateway reverse WebSocket URL")
	agentID := flag.String("agent-id", os.Getenv("MCP_TUNNEL_AGENT_ID"), "Logical agent_id name (defaults to hostname)")
	stateDir := flag.String("state-dir", os.Getenv("MCP_TUNNEL_STATE_DIR"), "State directory for AK, jobs, and mcp_servers.json")
	workDir := flag.String("work-dir", os.Getenv("MCP_TUNNEL_WORK_DIR"), "Default working directory")
	ownerToken := flag.String("owner-token", "", "Agent owner token (or MCP_TUNNEL_OWNER_TOKEN env)")
	subMCPCfg := flag.String("sub-mcp-config", os.Getenv("MCP_TUNNEL_SUB_MCP_CONFIG"), "Path to mcp_servers.json (defaults to <state-dir>/mcp_servers.json)")
	skillDirs := flag.String("skill-dirs", os.Getenv("MCP_TUNNEL_SKILL_DIRS"), "Comma-separated local directories scanned for SEP-2640 SKILL.md files")
	enableLSP := flag.Bool("enable-lsp", strings.EqualFold(os.Getenv("MCP_TUNNEL_ENABLE_LSP"), "true"), "Enable optional LSP semantic code tools")
	lspBudget := flag.Duration("lsp-cold-start-budget", lsp.DefaultColdStartBudget, "LSP cold-start initialization timeout budget")
	outputFilter := flag.String("output-filter", envOr("MCP_TUNNEL_OUTPUT_FILTER", "builtin"), "Output filter mode: builtin, none, or external command name (e.g. rtk)")
	caCertPath := flag.String("ca-cert", os.Getenv("MCP_TUNNEL_CA_CERT"), "Optional PEM CA/self-signed certificate path to trust for wss:// gateway")
	insecureTLS := flag.Bool("insecure-skip-verify", strings.EqualFold(os.Getenv("MCP_TUNNEL_INSECURE_TLS"), "true"), "Skip TLS certificate verification (dev/self-signed only; prefer --ca-cert)")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()
	if *showVersion {
		log.New(os.Stdout, "", 0).Printf("mcp-tunnel-agent %s (commit=%s built=%s)", protocol.Version, protocol.Commit, protocol.BuildDate)
		return
	}

	logger := log.New(os.Stderr, "[agent] ", log.LstdFlags)

	var tlsCfg *tls.Config
	if *caCertPath != "" || *insecureTLS {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: *insecureTLS}
		if *caCertPath != "" {
			pemBytes, err := os.ReadFile(*caCertPath)
			if err != nil {
				logger.Fatalf("read --ca-cert %s: %v", *caCertPath, err)
			}
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if !pool.AppendCertsFromPEM(pemBytes) {
				logger.Fatalf("no valid PEM certificate found in %s", *caCertPath)
			}
			tlsCfg.RootCAs = pool
		}
	}

	var parsedSkillDirs []string
	for _, d := range strings.Split(*skillDirs, ",") {
		if t := strings.TrimSpace(d); t != "" {
			parsedSkillDirs = append(parsedSkillDirs, t)
		}
	}

	ag, err := agent.New(agent.Config{
		GatewayWSURL: *gatewayWS,
		AgentID:      *agentID,
		StateDir:     *stateDir,
		WorkDir:      *workDir,
		OwnerToken:   *ownerToken,
		SkillDirs:    parsedSkillDirs,
		SubMCPConfig: *subMCPCfg,
		EnableLSP:    *enableLSP,
		TLSConfig:    tlsCfg,
		Logger:       logger,
	})
	if err != nil {
		logger.Fatalf("init agent: %v", err)
	}
	defer ag.Close()

	switch strings.ToLower(strings.TrimSpace(*outputFilter)) {
	case "", "none", "off":
	case "builtin", "regex":
		ag.SetOutputFilter(bash.NewRegexDenoiserFilter())
	default:
		ag.SetOutputFilter(&bash.ExternalCommandFilter{Binary: strings.TrimSpace(*outputFilter)})
	}

	ag.RegisterCLITool(policy.DefaultCLIAllowlist())
	ag.RegisterCodeModeTool()

	if *enableLSP {
		lspMgr := lsp.NewManager(*lspBudget)
		defer lspMgr.Close()
		ag.RegisterLSPTools(lspMgr)
	}

	if len(parsedSkillDirs) > 0 {
		sp, err := agentskills.NewLocalProvider(parsedSkillDirs)
		if err != nil {
			logger.Printf("warning: failed scanning skill dirs: %v", err)
		} else {
			ag.SetSkillProvider(sp)
			logger.Printf("indexed %d local skill(s) from %d directory(s)", len(sp.ListSummaries()), len(parsedSkillDirs))
		}
	}

	cfgPath := *subMCPCfg
	if cfgPath == "" {
		cfgPath = submcp.DefaultConfigPath(*stateDir)
	}
	subMgr, err := submcp.NewManager(cfgPath, logger)
	if err != nil {
		logger.Printf("warning: failed loading sub-MCP config %s: %v", cfgPath, err)
	} else {
		ag.SetSubMCPProvider(subMgr)
	}

	logger.Printf("starting mcp-tunnel agent %s (agent_id=%s ak=%s gateway=%s lsp=%v)",
		agent.Version(), ag.AgentID(), protocol.RedactSecret(ag.AK()), *gatewayWS, *enableLSP)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	if len(parsedSkillDirs) > 0 {
		go func() {
			ticker := time.NewTicker(60 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					_ = ag.NotifyToolsUpdated()
				}
			}
		}()
	}

	if err := ag.Run(ctx); err != nil && err != context.Canceled {
		logger.Fatalf("agent exited: %v", err)
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
