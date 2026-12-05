package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jonyhy96/mcp-tunnel/install"
	"github.com/jonyhy96/mcp-tunnel/internal/gateway"
	"github.com/jonyhy96/mcp-tunnel/internal/gateway/audit"
	"github.com/jonyhy96/mcp-tunnel/internal/gateway/controlplane"
	"github.com/jonyhy96/mcp-tunnel/internal/gateway/extensions"
	"github.com/jonyhy96/mcp-tunnel/internal/gateway/tasks"
	"github.com/jonyhy96/mcp-tunnel/pkg/mcpauth"
	"github.com/jonyhy96/mcp-tunnel/pkg/policy"
	"github.com/jonyhy96/mcp-tunnel/pkg/protocol"
)

func main() {
	listenAddr := flag.String("listen", envOr("MCP_TUNNEL_LISTEN", ":8080"), "HTTP listen address")
	dataDir := flag.String("data-dir", envOr("MCP_TUNNEL_DATA_DIR", ".mcp-tunnel-data"), "Directory for persisted tasks, tokens, audit logs, and Ed25519 keys")
	publicURL := flag.String("public-url", envOr("MCP_TUNNEL_PUBLIC_URL", "http://127.0.0.1:8080"), "Public base URL for OAuth metadata & install scripts")
	authMode := flag.String("auth-mode", envOr("MCP_TUNNEL_AUTH_MODE", "token"), "Authentication mode: 'token' or 'oauth'")
	requireAgentAuth := flag.Bool("require-agent-auth", strings.EqualFold(os.Getenv("MCP_TUNNEL_REQUIRE_AGENT_AUTH"), "true"), "Require agents on /agent/ws to present a valid owner_token or HUB_KEY (always enabled in oauth mode)")
	apiToken := flag.String("api-token", os.Getenv("MCP_TUNNEL_API_TOKEN"), "Simple bearer API token (for token mode)")
	adminToken := flag.String("admin-token", os.Getenv("MCP_TUNNEL_ADMIN_TOKEN"), "Static admin bearer token (for token mode)")
	policyPath := flag.String("policy", os.Getenv("MCP_TUNNEL_POLICY"), "Path to policy JSON file")
	grouped := flag.Bool("grouped", true, "Enable sub-MCP tool grouping + describe_tools by default")
	taskSyncBudget := flag.Duration("task-sync-budget", tasks.DefaultSyncBudget, "Sync budget before tool calls auto-promote to MCP background Tasks")

	idpType := flag.String("idp", envOr("MCP_TUNNEL_IDP", "local"), "Identity provider: local, oidc, github")
	localAdminUser := flag.String("admin-user", envOr("MCP_TUNNEL_ADMIN_USER", "admin"), "Local IdP admin username")
	localAdminPass := flag.String("admin-password", os.Getenv("MCP_TUNNEL_ADMIN_PASSWORD"), "Local IdP admin password")
	oidcIssuer := flag.String("oidc-issuer", os.Getenv("MCP_TUNNEL_OIDC_ISSUER"), "OIDC Issuer URL")
	oidcClientID := flag.String("oidc-client-id", os.Getenv("MCP_TUNNEL_OIDC_CLIENT_ID"), "OIDC Client ID")
	oidcClientSecret := flag.String("oidc-client-secret", os.Getenv("MCP_TUNNEL_OIDC_CLIENT_SECRET"), "OIDC Client Secret")
	ghClientID := flag.String("github-client-id", os.Getenv("MCP_TUNNEL_GITHUB_CLIENT_ID"), "GitHub OAuth Client ID")
	ghClientSecret := flag.String("github-client-secret", os.Getenv("MCP_TUNNEL_GITHUB_CLIENT_SECRET"), "GitHub OAuth Client Secret")
	adminIdentities := flag.String("admin-identities", os.Getenv("MCP_TUNNEL_ADMIN_IDENTITIES"), "Comma-separated admin emails (OIDC) or logins (GitHub)")
	showVersion := flag.Bool("version", false, "Print version and exit")
	flag.Parse()
	if *showVersion {
		log.New(os.Stdout, "", 0).Printf("mcp-tunnel-gateway %s (commit=%s built=%s)", protocol.Version, protocol.Commit, protocol.BuildDate)
		return
	}

	logger := log.New(os.Stderr, "[gateway] ", log.LstdFlags)
	if err := os.MkdirAll(*dataDir, 0700); err != nil {
		logger.Fatalf("create data dir %s: %v", *dataDir, err)
	}

	var eng *policy.Engine
	var err error
	if *policyPath != "" {
		eng, err = policy.LoadFile(*policyPath)
	} else {
		eng, err = policy.NewEngine(nil)
	}
	if err != nil {
		logger.Fatalf("init policy: %v", err)
	}

	strictOAuth := strings.EqualFold(*authMode, "oauth")
	srv, err := gateway.NewServer(gateway.Config{
		APIToken:             *apiToken,
		AdminToken:           *adminToken,
		AllowUnauthenticated: !strictOAuth && *apiToken == "",
		PublicBaseURL:        *publicURL,
		PolicyEngine:         eng,
		Logger:               logger,
		DefaultGrouped:       *grouped,
	})
	if err != nil {
		logger.Fatalf("init gateway: %v", err)
	}

	if *requireAgentAuth || strictOAuth {
		srv.Hub().SetRequireAgentAuth(true)
	}
	if err := srv.Hub().SetRegistryDir(*dataDir); err != nil {
		logger.Fatalf("init agent registry: %v", err)
	}

	taskMgr, err := tasks.NewManager(*dataDir, *taskSyncBudget)
	if err != nil {
		logger.Fatalf("init task manager: %v", err)
	}
	auditStore := audit.NewStore(*dataDir, 5000)
	extensions.Install(srv, taskMgr, auditStore)

	km, err := mcpauth.LoadOrCreateKeyManager(filepath.Join(*dataDir, "ed25519.pem"))
	if err != nil {
		logger.Fatalf("init ed25519 key manager: %v", err)
	}

	var idp mcpauth.IdentityProvider
	switch strings.ToLower(strings.TrimSpace(*idpType)) {
	case "oidc":
		idp = mcpauth.NewOIDCProvider(mcpauth.OIDCConfig{
			IssuerURL:    *oidcIssuer,
			ClientID:     *oidcClientID,
			ClientSecret: *oidcClientSecret,
			AdminEmails:  splitCSV(*adminIdentities),
		})
	case "github":
		idp = mcpauth.NewGitHubProvider(mcpauth.GitHubConfig{
			ClientID:     *ghClientID,
			ClientSecret: *ghClientSecret,
			AdminLogins:  splitCSV(*adminIdentities),
		})
	default:
		lp := mcpauth.NewLocalProvider()
		adminPass := *localAdminPass
		if adminPass == "" {
			adminPass = protocol.RandomHex(12)
			logger.Printf("generated ephemeral local admin password for user %q (set MCP_TUNNEL_ADMIN_PASSWORD in production)", *localAdminUser)
		}
		lp.AddUser(*localAdminUser, adminPass, *localAdminUser+"@example.com", true)
		idp = lp
	}

	var cp *controlplane.Service
	oauthSrv, err := mcpauth.NewServer(mcpauth.ServerConfig{
		Issuer:           *publicURL,
		Resource:         strings.TrimRight(*publicURL, "/") + "/mcp",
		KeyManager:       km,
		IdentityProvider: idp,
		StatePath:        filepath.Join(*dataDir, "oauth_state.json"),
		SessionIdentity: func(r *http.Request) (*mcpauth.Identity, bool) {
			if cp == nil {
				return nil, false
			}
			return cp.SessionIdentity(r)
		},
	})
	if err != nil {
		logger.Fatalf("init oauth server: %v", err)
	}

	cp, err = controlplane.New(controlplane.Config{
		Gateway:       srv,
		OAuth:         oauthSrv,
		Tasks:         taskMgr,
		Audit:         auditStore,
		DataDir:       *dataDir,
		PublicBaseURL: *publicURL,
		StrictOAuth:   strictOAuth,
		InstallScript: install.AgentScript,
	})
	if err != nil {
		logger.Fatalf("init control plane: %v", err)
	}

	httpSrv := &http.Server{
		Addr:              *listenAddr,
		Handler:           srv,
		ReadHeaderTimeout: 15 * time.Second,
	}

	logger.Printf("mcp-tunnel gateway %s listening on %s (mode=%s idp=%s api_token=%s portal=%s/portal)",
		gateway.Version(), *listenAddr, *authMode, idp.Name(), protocol.RedactSecret(*apiToken), strings.TrimRight(*publicURL, "/"))

	errCh := make(chan error, 1)
	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case sig := <-sigCh:
		logger.Printf("received %s, shutting down...", sig)
	case err := <-errCh:
		logger.Fatalf("server error: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func splitCSV(raw string) []string {
	var out []string
	for _, s := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	return out
}
