package controlplane

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/jonyhy96/mcp-tunnel/internal/gateway"
	"github.com/jonyhy96/mcp-tunnel/internal/gateway/audit"
	"github.com/jonyhy96/mcp-tunnel/internal/gateway/hub"
	"github.com/jonyhy96/mcp-tunnel/internal/gateway/tasks"
	"github.com/jonyhy96/mcp-tunnel/internal/web"
	"github.com/jonyhy96/mcp-tunnel/pkg/mcpauth"
	"github.com/jonyhy96/mcp-tunnel/pkg/policy"
	"github.com/jonyhy96/mcp-tunnel/pkg/protocol"
)

const (
	sessionCookieName = "mcp_tunnel_session"
	csrfHeaderName    = "X-MCP-Tunnel-CSRF"
	installCodeTTL    = 30 * time.Minute
)

// IssuedToken stores metadata + SHA-256 hash of a personal MCP or Agent Owner token.
// Plaintext tokens are NEVER persisted.
type IssuedToken struct {
	ID        string `json:"id"`
	OwnerSub  string `json:"owner_sub"`
	IsAdmin   bool   `json:"is_admin,omitempty"`
	Kind      string `json:"kind"` // "mcp" or "agent_owner"
	Label     string `json:"label"`
	Hint      string `json:"hint"`
	TokenHash string `json:"token_hash"`
	CreatedAt string `json:"created_at"`
	Revoked   bool   `json:"revoked,omitempty"`
}

// GroupShare grants another user access to specific sub-MCP tool groups on an owned agent.
type GroupShare struct {
	ID        string   `json:"id"`
	AgentAK   string   `json:"agent_ak"`
	OwnerSub  string   `json:"owner_sub"`
	TargetSub string   `json:"target_sub"`
	Groups    []string `json:"groups"`
	CreatedAt string   `json:"created_at"`
}

type diskState struct {
	Tokens []IssuedToken `json:"tokens"`
	Shares []GroupShare  `json:"shares"`
}

type portalSession struct {
	ID        string
	Identity  mcpauth.Identity
	ExpiresAt time.Time
}

type pendingInstallCode struct {
	CodeHash   string
	OwnerSub   string
	AgentID    string
	OwnerToken string
	ExpiresAt  time.Time
}

// Config configures the Portal/Admin & OAuth 2.1 control plane.
type Config struct {
	Gateway       *gateway.Server
	OAuth         *mcpauth.Server
	Tasks         *tasks.Manager
	Audit         *audit.Store
	DataDir       string
	PublicBaseURL string
	StrictOAuth   bool
	InstallScript string
}

// Service manages Portal/Admin authentication, hashed personal/owner tokens,
// sub-MCP group sharing, one-time install codes, and OAuth 2.1 integration.
type Service struct {
	gw            *gateway.Server
	oauth         *mcpauth.Server
	tasks         *tasks.Manager
	audit         *audit.Store
	storePath     string
	publicBaseURL string
	strictOAuth   bool
	installScript string

	mu           sync.RWMutex
	tokens       map[string]*IssuedToken
	tokensByHash map[string]*IssuedToken
	shares       map[string]*GroupShare
	sessions     map[string]*portalSession
	installCodes map[string]*pendingInstallCode
}

// New constructs and wires the ControlPlane Service onto Gateway.
func New(cfg Config) (*Service, error) {
	if cfg.Gateway == nil {
		return nil, errors.New("gateway server is required")
	}
	var storePath string
	if cfg.DataDir != "" {
		if err := os.MkdirAll(cfg.DataDir, 0700); err != nil {
			return nil, err
		}
		storePath = filepath.Join(cfg.DataDir, "control_plane.json")
	}
	s := &Service{
		gw:            cfg.Gateway,
		oauth:         cfg.OAuth,
		tasks:         cfg.Tasks,
		audit:         cfg.Audit,
		storePath:     storePath,
		publicBaseURL: strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/"),
		strictOAuth:   cfg.StrictOAuth,
		installScript: cfg.InstallScript,
		tokens:        make(map[string]*IssuedToken),
		tokensByHash:  make(map[string]*IssuedToken),
		shares:        make(map[string]*GroupShare),
		sessions:      make(map[string]*portalSession),
		installCodes:  make(map[string]*pendingInstallCode),
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	if cfg.DataDir != "" {
		if err := cfg.Gateway.Hub().SetRegistryDir(cfg.DataDir); err != nil {
			return nil, err
		}
	}
	if cfg.StrictOAuth {
		cfg.Gateway.Hub().SetRequireAgentAuth(true)
	}
	s.wireGateway()
	s.registerRoutes(cfg.Gateway.Mux())
	return s, nil
}

func (s *Service) load() error {
	if s.storePath == "" {
		return nil
	}
	b, err := os.ReadFile(s.storePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var st diskState
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	for i := range st.Tokens {
		t := st.Tokens[i]
		s.tokens[t.ID] = &t
		if !t.Revoked {
			s.tokensByHash[t.TokenHash] = &t
		}
	}
	for i := range st.Shares {
		sh := st.Shares[i]
		s.shares[sh.ID] = &sh
	}
	return nil
}

func (s *Service) persistLocked() error {
	if s.storePath == "" {
		return nil
	}
	st := diskState{
		Tokens: make([]IssuedToken, 0, len(s.tokens)),
		Shares: make([]GroupShare, 0, len(s.shares)),
	}
	for _, t := range s.tokens {
		st.Tokens = append(st.Tokens, *t)
	}
	for _, sh := range s.shares {
		st.Shares = append(st.Shares, *sh)
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.storePath + ".tmp." + protocol.RandomHex(4)
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, s.storePath)
}

func (s *Service) wireGateway() {
	s.gw.Hub().SetOwnerTokenResolver(func(token string) (string, bool) {
		h := protocol.HashSecret(token)
		s.mu.RLock()
		tok, ok := s.tokensByHash[h]
		s.mu.RUnlock()
		if !ok || tok.Revoked || tok.Kind != "agent_owner" {
			return "", false
		}
		return tok.OwnerSub, true
	})

	s.gw.Hub().SetShareChecker(func(callerSub, agentAK string) []string {
		s.mu.RLock()
		defer s.mu.RUnlock()
		var groups []string
		for _, sh := range s.shares {
			if sh.AgentAK == agentAK && sh.TargetSub == callerSub {
				groups = append(groups, sh.Groups...)
			}
		}
		return groups
	})

	if s.oauth != nil {
		s.oauth.SetPortalSSOCallback(func(w http.ResponseWriter, r *http.Request, id mcpauth.Identity, returnTo string) {
			s.issueSessionCookie(w, r, id)
			if returnTo == "" || !strings.HasPrefix(returnTo, "/") || strings.HasPrefix(returnTo, "//") {
				returnTo = "/portal"
			}
			http.Redirect(w, r, returnTo, http.StatusFound)
		})
		s.oauth.RegisterRoutes(s.gw.Mux())
		s.gw.SetWWWAuthenticate(s.oauth.WWWAuthenticateHeader())
		s.gw.SetDelegationMinter(func(caller hub.CallerContext, agentAK, group string) (string, error) {
			return s.oauth.MintDelegationToken(caller.Subject, agentAK, group, 60*time.Second)
		})
	}

	gwCfg := s.gw.Config()
	s.gw.SetAuthFunc(func(r *http.Request) (hub.CallerContext, error) {
		bearer := gateway.ExtractBearer(r)
		hubKey := strings.TrimSpace(r.Header.Get("X-Hub-Key"))
		var hubKeyHash string
		if hubKey != "" {
			if len(hubKey) < 16 {
				return hub.CallerContext{}, errors.New("hub_key must be >=16 chars")
			}
			hubKeyHash = protocol.HashSecret(hubKey)
		}

		if bearer != "" {
			if s.oauth != nil {
				if claims, err := s.oauth.VerifyAccessToken(bearer); err == nil {
					return hub.CallerContext{
						Subject:    claims.Subject,
						IsAdmin:    claims.IsAdmin,
						HubKeyHash: hubKeyHash,
						Scopes:     strings.Fields(claims.Scope),
						AuthMethod: "oauth",
					}, nil
				}
			}
			h := protocol.HashSecret(bearer)
			s.mu.RLock()
			ptok, ok := s.tokensByHash[h]
			s.mu.RUnlock()
			if ok && !ptok.Revoked && ptok.Kind == "mcp" {
				return hub.CallerContext{
					Subject:    ptok.OwnerSub,
					IsAdmin:    ptok.IsAdmin,
					HubKeyHash: hubKeyHash,
					AuthMethod: "portal_token",
				}, nil
			}
			if !s.strictOAuth {
				if gwCfg.AdminToken != "" && subtle.ConstantTimeCompare([]byte(bearer), []byte(gwCfg.AdminToken)) == 1 {
					return hub.CallerContext{Subject: "admin", IsAdmin: true, HubKeyHash: hubKeyHash, AuthMethod: "admin_token"}, nil
				}
				if gwCfg.APIToken != "" && subtle.ConstantTimeCompare([]byte(bearer), []byte(gwCfg.APIToken)) == 1 {
					return hub.CallerContext{Subject: "api-user", HubKeyHash: hubKeyHash, AuthMethod: "api_token"}, nil
				}
			}
			return hub.CallerContext{}, errors.New("invalid bearer token")
		}

		if !s.strictOAuth && hubKeyHash != "" {
			return hub.CallerContext{Subject: "hub-user", HubKeyHash: hubKeyHash, AuthMethod: "hub_key"}, nil
		}
		if !s.strictOAuth && gwCfg.AllowUnauthenticated && gwCfg.APIToken == "" {
			return hub.CallerContext{Subject: "anonymous", AuthMethod: "anonymous"}, nil
		}
		return hub.CallerContext{}, errors.New("authentication required")
	})
}

func (s *Service) registerRoutes(mux *http.ServeMux) {
	mux.Handle("/portal", web.PortalHandler())
	mux.Handle("/admin", web.AdminHandler())

	mux.HandleFunc("/api/auth/providers", s.handleAuthProviders)
	mux.HandleFunc("/api/auth/sso", s.handleAuthSSO)
	mux.HandleFunc("/api/auth/login", s.handleLogin)
	mux.HandleFunc("/api/auth/logout", s.handleLogout)
	mux.HandleFunc("/api/auth/me", s.handleMe)

	mux.HandleFunc("/api/portal/overview", s.handlePortalOverview)
	mux.HandleFunc("/api/portal/tokens", s.handlePortalTokens)
	mux.HandleFunc("/api/portal/tokens/", s.handlePortalTokenDelete)
	mux.HandleFunc("/api/portal/shares", s.handlePortalShares)
	mux.HandleFunc("/api/portal/shares/", s.handlePortalShareDelete)
	mux.HandleFunc("/api/portal/install-code", s.handlePortalInstallCode)
	mux.HandleFunc("/api/portal/agents/revoke", s.handlePortalAgentRevoke)

	mux.HandleFunc("/api/admin/overview", s.handleAdminOverview)
	mux.HandleFunc("/api/admin/policy", s.handleAdminPolicy)
	mux.HandleFunc("/api/admin/jobs", s.handleAdminJobs)
	mux.HandleFunc("/api/admin/jobs/cancel", s.handleAdminJobCancel)
	mux.HandleFunc("/api/admin/tasks/cancel", s.handleAdminTaskCancel)
	mux.HandleFunc("/api/admin/agents/revoke", s.handleAdminAgentRevoke)
	mux.HandleFunc("/api/admin/audit", s.handleAdminAudit)

	mux.HandleFunc("/install/agent.sh", s.handleInstallScript)
}

func (s *Service) SessionIdentity(r *http.Request) (*mcpauth.Identity, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return nil, false
	}
	h := protocol.HashSecret(c.Value)
	s.mu.RLock()
	sess, ok := s.sessions[h]
	s.mu.RUnlock()
	if !ok || time.Now().After(sess.ExpiresAt) {
		return nil, false
	}
	id := sess.Identity
	return &id, true
}

func (s *Service) verifyCSRFAndOrigin(r *http.Request) error {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return nil
	}
	if r.Header.Get(csrfHeaderName) == "" {
		return fmt.Errorf("missing required CSRF header %s", csrfHeaderName)
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin != "" {
		u, err := url.Parse(origin)
		if err != nil {
			return errors.New("invalid Origin header")
		}
		if !strings.EqualFold(u.Host, r.Host) {
			if s.publicBaseURL != "" {
				if pub, err := url.Parse(s.publicBaseURL); err == nil && strings.EqualFold(u.Host, pub.Host) {
					return nil
				}
			}
			return fmt.Errorf("cross-origin request rejected (origin=%s host=%s)", u.Host, r.Host)
		}
	}
	return nil
}

func (s *Service) isSecureRequest(r *http.Request) bool {
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		return true
	}
	return strings.HasPrefix(strings.ToLower(s.publicBaseURL), "https://")
}

func (s *Service) issueSessionCookie(w http.ResponseWriter, r *http.Request, id mcpauth.Identity) {
	rawCookie := "sess_" + protocol.RandomHex(24)
	now := time.Now()
	s.mu.Lock()
	for k, v := range s.sessions {
		if now.After(v.ExpiresAt) {
			delete(s.sessions, k)
		}
	}
	s.sessions[protocol.HashSecret(rawCookie)] = &portalSession{
		ID:        protocol.RandomHex(8),
		Identity:  id,
		ExpiresAt: now.Add(24 * time.Hour),
	}
	s.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    rawCookie,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isSecureRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   86400,
	})
}

func (s *Service) handleAuthProviders(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if s.oauth == nil || s.oauth.IdentityProvider() == nil {
		writeAPIJSON(w, http.StatusOK, map[string]any{"idp": "none", "supports_password": false})
		return
	}
	idp := s.oauth.IdentityProvider()
	writeAPIJSON(w, http.StatusOK, map[string]any{
		"idp":               idp.Name(),
		"supports_password": idp.SupportsPassword(),
		"sso_url":           "/api/auth/sso",
	})
}

func (s *Service) handleAuthSSO(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.oauth == nil {
		http.Error(w, "oauth server not configured", http.StatusServiceUnavailable)
		return
	}
	returnTo := r.URL.Query().Get("return_to")
	s.oauth.StartPortalSSO(w, r, returnTo)
}

func (s *Service) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.verifyCSRFAndOrigin(r); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	if s.oauth == nil || s.oauth.IdentityProvider() == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "identity provider not configured")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid json")
		return
	}
	id, err := s.oauth.IdentityProvider().AuthenticateLocal(strings.TrimSpace(req.Username), req.Password)
	if err != nil {
		writeAPIError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	s.issueSessionCookie(w, r, *id)
	writeAPIJSON(w, http.StatusOK, id)
}

func (s *Service) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.verifyCSRFAndOrigin(r); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	if c, err := r.Cookie(sessionCookieName); err == nil {
		s.mu.Lock()
		delete(s.sessions, protocol.HashSecret(c.Value))
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isSecureRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	writeAPIJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Service) handleMe(w http.ResponseWriter, r *http.Request) {
	id, ok := s.SessionIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "not signed in")
		return
	}
	writeAPIJSON(w, http.StatusOK, id)
}

func (s *Service) handlePortalOverview(w http.ResponseWriter, r *http.Request) {
	id, ok := s.SessionIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "not signed in")
		return
	}

	accesses := s.gw.Hub().VisibleAgents(hub.CallerContext{Subject: id.Subject}, nil)
	agents := make([]map[string]any, 0, len(accesses))
	for _, acc := range accesses {
		if acc.Session.OwnerSub != id.Subject {
			continue
		}
		agents = append(agents, map[string]any{
			"agent_id":     acc.Session.AgentID,
			"agent_ak":     acc.Session.AgentAK,
			"os":           acc.Session.OS,
			"arch":         acc.Session.Arch,
			"groups":       acc.Session.Groups(),
			"skills_count": len(acc.Session.SnapshotSkills()),
		})
	}

	s.mu.RLock()
	var tokens []map[string]any
	for _, t := range s.tokens {
		if t.OwnerSub == id.Subject && !t.Revoked {
			tokens = append(tokens, map[string]any{
				"id":         t.ID,
				"kind":       t.Kind,
				"label":      t.Label,
				"hint":       t.Hint,
				"created_at": t.CreatedAt,
			})
		}
	}
	var shares []GroupShare
	for _, sh := range s.shares {
		if sh.OwnerSub == id.Subject {
			shares = append(shares, *sh)
		}
	}
	s.mu.RUnlock()

	writeAPIJSON(w, http.StatusOK, map[string]any{"agents": agents, "tokens": tokens, "shares": shares})
}

func (s *Service) handlePortalTokens(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.verifyCSRFAndOrigin(r); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	id, ok := s.SessionIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "not signed in")
		return
	}
	var req struct {
		Label string `json:"label"`
		Kind  string `json:"kind"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid json")
		return
	}
	if req.Kind != "mcp" && req.Kind != "agent_owner" {
		writeAPIError(w, http.StatusBadRequest, "kind must be 'mcp' or 'agent_owner'")
		return
	}
	if strings.TrimSpace(req.Label) == "" {
		req.Label = req.Kind + "-token"
	}

	plain, rec, err := s.IssueUserToken(id.Subject, id.IsAdmin, req.Kind, strings.TrimSpace(req.Label))
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeAPIJSON(w, http.StatusCreated, map[string]any{
		"id":         rec.ID,
		"kind":       rec.Kind,
		"label":      rec.Label,
		"hint":       rec.Hint,
		"token":      plain,
		"created_at": rec.CreatedAt,
	})
}

func (s *Service) IssueUserToken(ownerSub string, isAdmin bool, kind, label string) (string, IssuedToken, error) {
	prefix := "mcpt_"
	if kind == "agent_owner" {
		prefix = "mcpo_"
	}
	plain := prefix + protocol.RandomHex(24)
	rec := IssuedToken{
		ID:        "tok-" + protocol.RandomHex(8),
		OwnerSub:  ownerSub,
		IsAdmin:   isAdmin,
		Kind:      kind,
		Label:     label,
		Hint:      protocol.RedactSecret(plain),
		TokenHash: protocol.HashSecret(plain),
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	s.mu.Lock()
	s.tokens[rec.ID] = &rec
	s.tokensByHash[rec.TokenHash] = &rec
	err := s.persistLocked()
	s.mu.Unlock()
	return plain, rec, err
}

func (s *Service) handlePortalTokenDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.verifyCSRFAndOrigin(r); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	id, ok := s.SessionIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "not signed in")
		return
	}
	tokID := strings.TrimPrefix(r.URL.Path, "/api/portal/tokens/")
	s.mu.Lock()
	tok, exists := s.tokens[tokID]
	if !exists || (tok.OwnerSub != id.Subject && !id.IsAdmin) {
		s.mu.Unlock()
		writeAPIError(w, http.StatusNotFound, "token not found")
		return
	}
	tok.Revoked = true
	delete(s.tokensByHash, tok.TokenHash)
	_ = s.persistLocked()
	s.mu.Unlock()
	writeAPIJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (s *Service) handlePortalShares(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.verifyCSRFAndOrigin(r); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	id, ok := s.SessionIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "not signed in")
		return
	}
	var req struct {
		AgentAK   string   `json:"agent_ak"`
		TargetSub string   `json:"target_sub"`
		Groups    []string `json:"groups"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.AgentAK = strings.TrimSpace(req.AgentAK)
	req.TargetSub = strings.TrimSpace(req.TargetSub)
	if req.AgentAK == "" || req.TargetSub == "" || len(req.Groups) == 0 {
		writeAPIError(w, http.StatusBadRequest, "agent_ak, target_sub, and non-empty groups are required")
		return
	}
	if sess, ok := s.gw.Hub().GetAgent(req.AgentAK); ok && sess.OwnerSub != "" && sess.OwnerSub != id.Subject && !id.IsAdmin {
		writeAPIError(w, http.StatusForbidden, "you do not own this agent")
		return
	}
	sh := GroupShare{
		ID:        "shr-" + protocol.RandomHex(8),
		AgentAK:   req.AgentAK,
		OwnerSub:  id.Subject,
		TargetSub: req.TargetSub,
		Groups:    req.Groups,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	s.mu.Lock()
	s.shares[sh.ID] = &sh
	_ = s.persistLocked()
	s.mu.Unlock()
	writeAPIJSON(w, http.StatusCreated, sh)
}

func (s *Service) handlePortalShareDelete(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.verifyCSRFAndOrigin(r); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	id, ok := s.SessionIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "not signed in")
		return
	}
	shID := strings.TrimPrefix(r.URL.Path, "/api/portal/shares/")
	s.mu.Lock()
	sh, exists := s.shares[shID]
	if !exists || (sh.OwnerSub != id.Subject && !id.IsAdmin) {
		s.mu.Unlock()
		writeAPIError(w, http.StatusNotFound, "share not found")
		return
	}
	delete(s.shares, shID)
	_ = s.persistLocked()
	s.mu.Unlock()
	writeAPIJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Service) handlePortalInstallCode(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.verifyCSRFAndOrigin(r); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	id, ok := s.SessionIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "not signed in")
		return
	}
	var req struct {
		AgentID string `json:"agent_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	agentID := strings.TrimSpace(req.AgentID)
	if agentID == "" {
		agentID = "host-" + protocol.RandomHex(3)
	}

	ownerTok, _, err := s.IssueUserToken(id.Subject, id.IsAdmin, "agent_owner", "install-"+agentID)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}

	code := "inst_" + protocol.RandomHex(16)
	now := time.Now().UTC()
	exp := now.Add(installCodeTTL)
	s.mu.Lock()
	for k, v := range s.installCodes {
		if now.After(v.ExpiresAt) {
			delete(s.installCodes, k)
		}
	}
	s.installCodes[protocol.HashSecret(code)] = &pendingInstallCode{
		CodeHash:   protocol.HashSecret(code),
		OwnerSub:   id.Subject,
		AgentID:    agentID,
		OwnerToken: ownerTok,
		ExpiresAt:  exp,
	}
	s.mu.Unlock()

	base := s.publicBaseURL
	if base == "" {
		scheme := "http"
		if s.isSecureRequest(r) {
			scheme = "https"
		}
		base = scheme + "://" + r.Host
	}
	installURL := fmt.Sprintf("%s/install/agent.sh?code=%s", base, url.QueryEscape(code))
	writeAPIJSON(w, http.StatusCreated, map[string]any{
		"code":       code,
		"agent_id":   agentID,
		"expires_at": exp.Format(time.RFC3339),
		"url":        installURL,
		"command":    fmt.Sprintf("curl -fsSL %q | bash", installURL),
	})
}

func (s *Service) handleInstallScript(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	base := s.publicBaseURL
	if base == "" {
		scheme := "http"
		if s.isSecureRequest(r) {
			scheme = "https"
		}
		base = scheme + "://" + r.Host
	}
	wsBase := strings.Replace(strings.Replace(base, "https://", "wss://", 1), "http://", "ws://", 1)

	releaseBase := strings.TrimSpace(os.Getenv("MCP_TUNNEL_RELEASE_BASE"))
	if releaseBase == "" {
		releaseBase = "https://github.com/jonyhy96/mcp-tunnel/releases"
	}

	var injected strings.Builder
	injected.WriteString("#!/usr/bin/env bash\n")
	injected.WriteString(fmt.Sprintf("DEFAULT_GATEWAY_URL=%q\n", wsBase+"/agent/ws"))
	injected.WriteString(fmt.Sprintf("DEFAULT_RELEASE_BASE=%q\n", releaseBase))

	if code := strings.TrimSpace(r.URL.Query().Get("code")); code != "" {
		h := protocol.HashSecret(code)
		s.mu.Lock()
		entry, ok := s.installCodes[h]
		if ok {
			delete(s.installCodes, h)
		}
		s.mu.Unlock()
		if !ok || time.Now().After(entry.ExpiresAt) {
			http.Error(w, "install code is invalid, already consumed, or expired", http.StatusGone)
			return
		}
		injected.WriteString(fmt.Sprintf("DEFAULT_AGENT_ID=%q\n", entry.AgentID))
		injected.WriteString(fmt.Sprintf("DEFAULT_OWNER_TOKEN=%q\n", entry.OwnerToken))
	}

	body := s.installScript
	if body == "" {
		body = "echo 'install script template not loaded'\nexit 1\n"
	}
	if strings.HasPrefix(body, "#!") {
		if idx := strings.IndexByte(body, '\n'); idx >= 0 {
			body = body[idx+1:]
		}
	}

	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(injected.String() + body))
}

func (s *Service) requireAdmin(w http.ResponseWriter, r *http.Request) (*mcpauth.Identity, bool) {
	id, ok := s.SessionIdentity(r)
	if !ok || !id.IsAdmin {
		writeAPIError(w, http.StatusForbidden, "admin privileges required")
		return nil, false
	}
	return id, true
}

func (s *Service) handleAdminOverview(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	sessions := s.gw.Hub().AllAgents()
	agents := make([]map[string]any, 0, len(sessions))
	for _, sess := range sessions {
		var skillNames []string
		for _, sk := range sess.SnapshotSkills() {
			skillNames = append(skillNames, sk.Name)
		}
		agents = append(agents, map[string]any{
			"agent_id":          sess.AgentID,
			"agent_ak_redacted": protocol.RedactSecret(sess.AgentAK),
			"owner_sub":         sess.OwnerSub,
			"os":                sess.OS,
			"arch":              sess.Arch,
			"groups":            sess.Groups(),
			"skills":            skillNames,
			"active_jobs":       sess.ActiveJobs,
			"connected_at":      sess.ConnectedAt.Format(time.RFC3339),
		})
	}

	var taskList []tasks.Record
	if s.tasks != nil {
		taskList = s.tasks.List(hub.CallerContext{IsAdmin: true})
	}
	var auditList []audit.Entry
	if s.audit != nil {
		auditList = s.audit.Query("", "", "", 100)
	}

	writeAPIJSON(w, http.StatusOK, map[string]any{
		"agents": agents,
		"policy": s.gw.Policy().GetConfig(),
		"tasks":  taskList,
		"audit":  auditList,
	})
}

func (s *Service) handleAdminPolicy(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	if r.Method == http.MethodGet {
		writeAPIJSON(w, http.StatusOK, s.gw.Policy().GetConfig())
		return
	}
	if r.Method != http.MethodPut {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.verifyCSRFAndOrigin(r); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	var cfg policy.Config
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid policy JSON: "+err.Error())
		return
	}
	if err := s.gw.Policy().UpdateConfig(&cfg); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeAPIJSON(w, http.StatusOK, map[string]bool{"updated": true})
}

func (s *Service) handleAdminJobs(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var allJobs []protocol.JobSummary
	for _, sess := range s.gw.Hub().AllAgents() {
		if jobs, err := s.gw.Hub().ListJobs(r.Context(), sess); err == nil {
			allJobs = append(allJobs, jobs...)
		}
	}
	writeAPIJSON(w, http.StatusOK, map[string]any{"jobs": allJobs})
}

func (s *Service) handleAdminJobCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.verifyCSRFAndOrigin(r); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		AgentAK string `json:"agent_ak"`
		JobID   string `json:"job_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid json")
		return
	}
	sess, ok := s.gw.Hub().GetAgent(req.AgentAK)
	if !ok {
		writeAPIError(w, http.StatusNotFound, "agent not connected")
		return
	}
	cancelled, err := s.gw.Hub().CancelJob(r.Context(), sess, req.JobID)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeAPIJSON(w, http.StatusOK, map[string]bool{"cancelled": cancelled})
}

func (s *Service) handleAdminTaskCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.verifyCSRFAndOrigin(r); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		TaskID string `json:"taskId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || s.tasks == nil {
		writeAPIError(w, http.StatusBadRequest, "invalid request")
		return
	}
	rec, err := s.tasks.Cancel(hub.CallerContext{IsAdmin: true}, req.TaskID)
	if err != nil {
		writeAPIError(w, http.StatusNotFound, err.Error())
		return
	}
	writeAPIJSON(w, http.StatusOK, rec)
}

func (s *Service) handlePortalAgentRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.verifyCSRFAndOrigin(r); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	id, ok := s.SessionIdentity(r)
	if !ok {
		writeAPIError(w, http.StatusUnauthorized, "not signed in")
		return
	}
	var req struct {
		AgentAK string `json:"agent_ak"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.AgentAK) == "" {
		writeAPIError(w, http.StatusBadRequest, "agent_ak is required")
		return
	}
	owner := s.gw.Hub().AgentOwner(req.AgentAK)
	if !id.IsAdmin && (owner == "" || owner != id.Subject) {
		writeAPIError(w, http.StatusForbidden, "you do not own this agent")
		return
	}
	if err := s.gw.Hub().RevokeAgent(req.AgentAK); err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeAPIJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (s *Service) handleAdminAgentRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeAPIError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := s.verifyCSRFAndOrigin(r); err != nil {
		writeAPIError(w, http.StatusForbidden, err.Error())
		return
	}
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var req struct {
		AgentAK string `json:"agent_ak"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.AgentAK) == "" {
		writeAPIError(w, http.StatusBadRequest, "agent_ak is required")
		return
	}
	if err := s.gw.Hub().RevokeAgent(req.AgentAK); err != nil {
		writeAPIError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeAPIJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func (s *Service) handleAdminAudit(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	var entries []audit.Entry
	if s.audit != nil {
		q := r.URL.Query()
		entries = s.audit.Query(q.Get("trace_id"), q.Get("tool"), q.Get("status"), 200)
	}
	writeAPIJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func writeAPIJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, status int, msg string) {
	writeAPIJSON(w, status, map[string]string{"error": msg})
}
