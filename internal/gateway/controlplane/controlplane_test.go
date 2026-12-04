package controlplane

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mcp-tunnel/mcp-tunnel/internal/agent"
	"github.com/mcp-tunnel/mcp-tunnel/internal/gateway"
	"github.com/mcp-tunnel/mcp-tunnel/internal/gateway/audit"
	"github.com/mcp-tunnel/mcp-tunnel/internal/gateway/extensions"
	"github.com/mcp-tunnel/mcp-tunnel/internal/gateway/tasks"
	"github.com/mcp-tunnel/mcp-tunnel/pkg/mcpauth"
	"github.com/mcp-tunnel/mcp-tunnel/pkg/protocol"
)

type mockSubMCP struct{ tools []protocol.ToolDef }

func (m *mockSubMCP) Tools() []protocol.ToolDef { return m.tools }
func (m *mockSubMCP) CallTool(_ context.Context, group, name string, args map[string]any, _ string, _ protocol.TraceContext) (protocol.ToolResultPayload, error) {
	return protocol.ToolResultPayload{Content: []protocol.ContentBlock{{Type: "text", Text: fmt.Sprintf("ok:%s:%s", group, name)}}}, nil
}
func (m *mockSubMCP) Close() error { return nil }

func mcpPost(t *testing.T, url, token string, body map[string]any) map[string]any {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("MCP-Protocol-Version", "2025-11-25")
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

func TestPortalAdminCSRFTokenHashingSharingAndInstallCode(t *testing.T) {
	dataDir := t.TempDir()
	lp := mcpauth.NewLocalProvider()
	lp.AddUser("alice", "alice-pw", "alice@example.com", true)
	lp.AddUser("bob", "bob-pw", "bob@example.com", false)

	gw, _ := gateway.NewServer(gateway.Config{DefaultGrouped: true})
	tm, _ := tasks.NewManager(dataDir, 8*time.Second)
	au := audit.NewStore(dataDir, 100)
	extensions.Install(gw, tm, au)

	ts := httptest.NewServer(gw)
	defer ts.Close()

	oauthSrv, _ := mcpauth.NewServer(mcpauth.ServerConfig{
		Issuer:           ts.URL,
		Resource:         ts.URL + "/mcp",
		IdentityProvider: lp,
	})
	if _, err := New(Config{
		Gateway:       gw,
		OAuth:         oauthSrv,
		Tasks:         tm,
		Audit:         au,
		DataDir:       dataDir,
		PublicBaseURL: ts.URL,
		StrictOAuth:   true,
		InstallScript: "#!/usr/bin/env bash\necho INSTALL_OK $DEFAULT_AGENT_ID\n",
	}); err != nil {
		t.Fatalf("controlplane.New: %v", err)
	}

	for _, p := range []string{"/portal", "/admin"} {
		resp, err := http.Get(ts.URL + p)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("GET %s failed: %v %d", p, err, resp.StatusCode)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if strings.Contains(strings.ToLower(string(b)), "onclick=") {
			t.Fatalf("%s HTML contains forbidden inline onclick handler", p)
		}
	}

	// Missing CSRF header -> 403
	noCSRFReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/login", strings.NewReader(`{"username":"alice","password":"alice-pw"}`))
	if r, _ := http.DefaultClient.Do(noCSRFReq); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF header, got %d", r.StatusCode)
	} else {
		r.Body.Close()
	}

	// Cross-origin Origin -> 403
	badOrig, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/login", strings.NewReader(`{"username":"alice","password":"alice-pw"}`))
	badOrig.Header.Set("X-MCP-Tunnel-CSRF", "1")
	badOrig.Header.Set("Origin", "https://evil.example.com")
	if r, _ := http.DefaultClient.Do(badOrig); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", r.StatusCode)
	} else {
		r.Body.Close()
	}

	login := func(user, pass string) *http.Client {
		jar, _ := cookiejar.New(nil)
		cl := &http.Client{Jar: jar}
		body, _ := json.Marshal(map[string]string{"username": user, "password": pass})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/login", bytes.NewReader(body))
		req.Header.Set("X-MCP-Tunnel-CSRF", "1")
		req.Header.Set("Content-Type", "application/json")
		resp, err := cl.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("login %s failed: %v %d", user, err, resp.StatusCode)
		}
		sc := resp.Header.Get("Set-Cookie")
		if !strings.Contains(sc, "HttpOnly") || !strings.Contains(sc, "SameSite=Lax") {
			t.Fatalf("session cookie missing HttpOnly/SameSite=Lax: %q", sc)
		}
		resp.Body.Close()
		return cl
	}

	aliceClient := login("alice", "alice-pw")
	bobClient := login("bob", "bob-pw")

	if r, _ := bobClient.Get(ts.URL + "/api/admin/overview"); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-admin, got %d", r.StatusCode)
	} else {
		r.Body.Close()
	}

	issueTok := func(cl *http.Client, kind, label string) string {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/portal/tokens", strings.NewReader(`{"kind":"`+kind+`","label":"`+label+`"}`))
		req.Header.Set("X-MCP-Tunnel-CSRF", "1")
		resp, _ := cl.Do(req)
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		return out["token"].(string)
	}

	aliceOwnerTok := issueTok(aliceClient, "agent_owner", "alice-laptop")
	aliceMCPTok := issueTok(aliceClient, "mcp", "alice-mcp")
	bobMCPTok := issueTok(bobClient, "mcp", "bob-mcp")

	diskRaw, _ := os.ReadFile(filepath.Join(dataDir, "control_plane.json"))
	for _, secret := range []string{aliceOwnerTok, aliceMCPTok, bobMCPTok} {
		if strings.Contains(string(diskRaw), secret) {
			t.Fatal("plaintext token persisted to control_plane.json!")
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ag, _ := agent.New(agent.Config{
		GatewayWSURL: "ws" + strings.TrimPrefix(ts.URL, "http") + "/agent/ws",
		AgentID:      "alice-mac",
		StateDir:     t.TempDir(),
		OwnerToken:   aliceOwnerTok,
	})
	defer ag.Close()
	ag.SetSubMCPProvider(&mockSubMCP{tools: []protocol.ToolDef{
		{Name: "list_issues", Group: "github", Description: "List issues", Annotations: &protocol.ToolAnnotations{ReadOnlyHint: protocol.BoolPtr(true)}},
	}})
	go func() { _ = ag.Run(ctx) }()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); {
		if len(gw.Hub().AllAgents()) == 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	// Before share: Bob sees 0 agents
	bobList := mcpPost(t, ts.URL+"/mcp", bobMCPTok, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "list_agents", "arguments": map[string]any{}}})
	if len(bobList["result"].(map[string]any)["structuredContent"].(map[string]any)["agents"].([]any)) != 0 {
		t.Fatal("bob should not see unshared agent")
	}

	// Share github group with bob
	shReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/portal/shares", strings.NewReader(`{"agent_ak":"`+ag.AK()+`","target_sub":"local:bob","groups":["github"]}`))
	shReq.Header.Set("X-MCP-Tunnel-CSRF", "1")
	if r, _ := aliceClient.Do(shReq); r.StatusCode != http.StatusCreated {
		t.Fatalf("share failed: %d", r.StatusCode)
	} else {
		r.Body.Close()
	}

	if r := mcpPost(t, ts.URL+"/mcp", bobMCPTok, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{"name": "mcp_github", "arguments": map[string]any{"agent_ak": ag.AK(), "tool": "list_issues", "arguments": map[string]any{}}}}); r["error"] != nil {
		t.Fatalf("bob shared github call failed: %+v", r)
	}
	if r := mcpPost(t, ts.URL+"/mcp", bobMCPTok, map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{"name": "run_bash", "arguments": map[string]any{"agent_ak": ag.AK(), "command": "id"}}}); r["error"] == nil {
		t.Fatal("bob must not call core run_bash on shared-group-only agent")
	}

	// One-time install code: 200 then 410
	icReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/portal/install-code", strings.NewReader(`{"agent_id":"new-edge"}`))
	icReq.Header.Set("X-MCP-Tunnel-CSRF", "1")
	icResp, _ := aliceClient.Do(icReq)
	var icOut map[string]any
	_ = json.NewDecoder(icResp.Body).Decode(&icOut)
	icResp.Body.Close()

	dl1, _ := http.Get(icOut["url"].(string))
	b1, _ := io.ReadAll(dl1.Body)
	dl1.Body.Close()
	if dl1.StatusCode != 200 || !strings.Contains(string(b1), `DEFAULT_AGENT_ID="new-edge"`) {
		t.Fatalf("install download 1 failed: %d %s", dl1.StatusCode, b1)
	}
	dl2, _ := http.Get(icOut["url"].(string))
	dl2.Body.Close()
	if dl2.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 Gone on reuse, got %d", dl2.StatusCode)
	}

	// Non-owner (Bob) cannot revoke Alice's agent AK (403); Owner (Alice) CAN revoke it (200) and disconnect it!
	bobRevReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/portal/agents/revoke", strings.NewReader(`{"agent_ak":"`+ag.AK()+`"}`))
	bobRevReq.Header.Set("X-MCP-Tunnel-CSRF", "1")
	if r, _ := bobClient.Do(bobRevReq); r.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when non-owner revokes agent, got %d", r.StatusCode)
	} else {
		r.Body.Close()
	}

	aliceRevReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/portal/agents/revoke", strings.NewReader(`{"agent_ak":"`+ag.AK()+`"}`))
	aliceRevReq.Header.Set("X-MCP-Tunnel-CSRF", "1")
	if r, _ := aliceClient.Do(aliceRevReq); r.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 when owner revokes agent, got %d", r.StatusCode)
	} else {
		r.Body.Close()
	}
	if _, online := gw.Hub().GetAgent(ag.AK()); online {
		t.Fatal("revoked agent should be disconnected immediately")
	}
}

func TestPortalExternalOIDCSSOFlow(t *testing.T) {
	// Mock upstream OIDC provider
	var oidcSrv *httptest.Server
	oidcSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"authorization_endpoint": oidcSrv.URL + "/auth",
				"token_endpoint":         oidcSrv.URL + "/token",
				"userinfo_endpoint":      oidcSrv.URL + "/userinfo",
			})
		case "/auth":
			// Simulate user approving login on upstream IdP and redirecting back to Gateway /oauth/callback
			redir := r.URL.Query().Get("redirect_uri")
			state := r.URL.Query().Get("state")
			http.Redirect(w, r, redir+"?code=upstream-ok-code&state="+state, http.StatusFound)
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]string{"access_token": "up-at-123"})
		case "/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"sub":                "oidc-u-1",
				"email":              "sso-admin@example.com",
				"preferred_username": "sso-admin",
			})
		}
	}))
	defer oidcSrv.Close()

	gw, _ := gateway.NewServer(gateway.Config{DefaultGrouped: true})
	ts := httptest.NewServer(gw)
	defer ts.Close()

	oidcIdP := mcpauth.NewOIDCProvider(mcpauth.OIDCConfig{
		IssuerURL:    oidcSrv.URL,
		ClientID:     "portal-cid",
		ClientSecret: "portal-sec",
		AdminEmails:  []string{"sso-admin@example.com"},
	})
	oauthSrv, _ := mcpauth.NewServer(mcpauth.ServerConfig{
		Issuer:           ts.URL,
		Resource:         ts.URL + "/mcp",
		IdentityProvider: oidcIdP,
		StatePath:        filepath.Join(t.TempDir(), "oauth_state.json"),
	})
	if _, err := New(Config{
		Gateway:       gw,
		OAuth:         oauthSrv,
		DataDir:       t.TempDir(),
		PublicBaseURL: ts.URL,
		StrictOAuth:   true,
	}); err != nil {
		t.Fatalf("controlplane.New: %v", err)
	}

	// 1. /api/auth/providers reports oidc with supports_password=false
	provResp, err := http.Get(ts.URL + "/api/auth/providers")
	if err != nil || provResp.StatusCode != 200 {
		t.Fatalf("GET /api/auth/providers failed: %v %d", err, provResp.StatusCode)
	}
	var prov map[string]any
	_ = json.NewDecoder(provResp.Body).Decode(&prov)
	provResp.Body.Close()
	if prov["idp"] != "oidc" || prov["supports_password"] != false {
		t.Fatalf("unexpected providers response: %+v", prov)
	}

	// 2. Full browser redirect flow with CookieJar: /api/auth/sso -> OIDC /auth -> /oauth/callback -> /portal
	jar, _ := cookiejar.New(nil)
	browser := &http.Client{Jar: jar}
	resp, err := browser.Get(ts.URL + "/api/auth/sso?return_to=/portal")
	if err != nil || resp.StatusCode != 200 || resp.Request.URL.Path != "/portal" {
		t.Fatalf("SSO flow did not land on /portal: err=%v status=%d path=%v", err, resp.StatusCode, resp.Request.URL.Path)
	}
	resp.Body.Close()

	// 3. /api/auth/me now returns the authenticated OIDC admin user!
	meResp, err := browser.Get(ts.URL + "/api/auth/me")
	if err != nil || meResp.StatusCode != 200 {
		t.Fatalf("/api/auth/me after SSO failed: %v %d", err, meResp.StatusCode)
	}
	var me map[string]any
	_ = json.NewDecoder(meResp.Body).Decode(&me)
	meResp.Body.Close()
	if me["sub"] != "oidc:oidc-u-1" || me["is_admin"] != true {
		t.Fatalf("unexpected SSO identity: %+v", me)
	}

	// 4. Login CSRF check: direct call to /oauth/callback without the HttpOnly state cookie MUST fail!
	noCookie := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r1, _ := noCookie.Get(ts.URL + "/api/auth/sso")
	loc := r1.Header.Get("Location")
	r1.Body.Close()
	// Follow upstream OIDC /auth without keeping Gateway's state cookie
	r2, _ := noCookie.Get(loc)
	cbURL := r2.Header.Get("Location")
	r2.Body.Close()
	r3, _ := noCookie.Get(cbURL)
	r3.Body.Close()
	if r3.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on Portal SSO callback missing Login CSRF cookie, got %d", r3.StatusCode)
	}
}
